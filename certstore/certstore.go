package certstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/platform/env"
	"github.com/go-acme/lego/v5/providers/dns"

	"github.com/fgouteroux/acme-manager/config"
	"github.com/fgouteroux/acme-manager/metrics"
	"github.com/fgouteroux/acme-manager/models"
	"github.com/fgouteroux/acme-manager/ring"
	"github.com/fgouteroux/acme-manager/storage/vault"
	"github.com/fgouteroux/acme-manager/utils"
)

var (
	AmCertificateRingKey = "collectors/certificate"
	AmChallengeRingKey   = "collectors/challenge"
	AmTokenRingKey       = "collectors/token"
	AmStore              *CertStore
)

type CertStore struct {
	RingConfig ring.AcmeManagerRing
	Logger     log.Logger
}

// RevokeCertificateWithVerification revokes a certificate and handles common error cases.
// Returns (safeToDestroy bool, error):
//   - (true, nil): Certificate already revoked/expired in previous cycle - safe to destroy
//   - (false, nil): Certificate freshly revoked this cycle - wait for next cycle before destroying
//   - (false, error): Revocation failed - do not proceed with destruction
func RevokeCertificateWithVerification(ctx context.Context, logger log.Logger, issuerAcmeClient *lego.Client, certBytes []byte, issuer, owner, domain, name string, version *int) (bool, error) {
	versionStr := ""
	if version != nil {
		versionStr = fmt.Sprintf(", version=%d", *version)
	}

	err := issuerAcmeClient.Certificate.Revoke(ctx, certBytes)
	switch {
	case err == nil:
		_ = level.Info(logger).Log("msg", "certificate revoked successfully, will destroy in next cleanup cycle"+versionStr, "domain", domain, "issuer", issuer, "name", name, "owner", owner)
		metrics.IncRevokedCertificate(issuer, owner, domain, name)
		return false, nil // Freshly revoked, wait for next cycle
	case strings.Contains(err.Error(), "Certificate is expired"):
		// No revocation happened here, so nothing is counted.
		_ = level.Info(logger).Log("msg", "certificate already expired"+versionStr, "domain", domain, "issuer", issuer, "name", name, "owner", owner)
		return true, nil // Already expired, safe to destroy
	case strings.Contains(err.Error(), "urn:ietf:params:acme:error:alreadyRevoked"):
		// This is the verification pass of a revocation already counted in the
		// previous cycle: counting it again would double every retired version.
		_ = level.Info(logger).Log("msg", "certificate already revoked in previous cycle"+versionStr, "domain", domain, "issuer", issuer, "name", name, "owner", owner)
		return true, nil // Already revoked, safe to destroy now
	default:
		_ = level.Error(logger).Log("msg", "failed to revoke certificate"+versionStr, "domain", domain, "issuer", issuer, "name", name, "owner", owner, "err", err)
		metrics.IncRevokedCertificateErrors(issuer, owner, domain, name)
		return false, err // Failed, don't proceed
	}
}

func SaveResource(logger log.Logger, filepath string, certRes *certificate.Resource) {
	if len(certRes.Domains) == 0 {
		_ = level.Error(logger).Log("msg", "unable to save certificate: resource has no domain")
		return
	}
	domain, err := utils.SanitizedDomain(logger, certRes.Domains[0])
	if err != nil {
		_ = level.Error(logger).Log("msg", "unable to save certificate: invalid domain", "domain", certRes.Domains[0], "err", err)
		return
	}
	err = os.WriteFile(filepath+domain+".crt", certRes.Certificate, 0600)
	if err != nil {
		_ = level.Error(logger).Log("msg", "unable to save certificate", "domain", domain, "err", err)
	}

	if certRes.IssuerCertificate != nil {
		err = os.WriteFile(filepath+domain+".issuer.crt", certRes.IssuerCertificate, 0600)
		if err != nil {
			_ = level.Error(logger).Log("msg", "unable to save issuer certificate", "domain", domain, "err", err)
		}
	}
}

func CreateRemoteCertificateResource(ctx context.Context, certData *models.Certificate, logger log.Logger) (*models.Certificate, error) {
	vaultSecretPath := GenerateCertificatePath(config.GlobalConfig.Storage.Vault.CertPrefix, certData.Owner, certData.Issuer, certData.Name, certData.Domain)
	domain, err := utils.SanitizedDomain(logger, certData.Domain)
	if err != nil {
		return certData, fmt.Errorf("invalid domain %q: %w", certData.Domain, err)
	}

	baseCertificateFilePath := GenerateCertificatePath(config.GlobalConfig.Common.RootPathCertificate, certData.Owner, certData.Issuer, certData.Name, domain) + "/"
	err = utils.CreateNonExistingFolder(baseCertificateFilePath, 0750)
	if err != nil {
		return certData, err
	}

	csrDecoded, err := base64.StdEncoding.DecodeString(certData.Csr)
	if err != nil {
		return certData, err
	}

	csr, err := certcrypto.PemDecodeTox509CSR([]byte(csrDecoded))
	if err != nil {
		return certData, err
	}

	request := certificate.ObtainForCSRRequest{
		CSR:     csr,
		Bundle:  certData.Bundle,
		Profile: certData.Profile,
	}

	if certData.Days != 0 {
		request.NotAfter = time.Now().Add(time.Duration(certData.Days) * 24 * time.Hour)
	}

	// Create a fresh client for this request to avoid challenge provider pollution
	issuerAcmeClient, err := NewAcmeClientForIssuer(logger, certData.Issuer)
	if err != nil {
		return certData, fmt.Errorf("could not create certificate domain %s, issuer %s: %w", certData.Domain, certData.Issuer, err)
	}

	var dnsChallenge, httpChallenge string
	if certData.DnsChallenge != "" {
		dnsChallenge = certData.DnsChallenge
	}

	if certData.HttpChallenge != "" {
		httpChallenge = certData.HttpChallenge
	}

	// set challenge from issuer config
	if dnsChallenge == "" && httpChallenge == "" {
		dnsChallenge = config.GlobalConfig.Issuer[certData.Issuer].DNSChallenge
		httpChallenge = config.GlobalConfig.Issuer[certData.Issuer].HTTPChallenge
	}

	var challengeType string
	if dnsChallenge != "" && httpChallenge != "" {
		// this should not happen
		return certData, fmt.Errorf("both DNS (%s) and HTTP (%s) challenges are configured for domain %s", dnsChallenge, httpChallenge, certData.Domain)
	} else if dnsChallenge != "" {
		challengeType = "dns"
	} else if httpChallenge != "" {
		challengeType = "http"
	} else {
		return certData, fmt.Errorf("no challenge method  domain %s, issuer %s", certData.Domain, certData.Issuer)
	}

	// Log the selected challenge
	_ = level.Info(logger).Log(
		"msg", "challenge method selected",
		"challenge_type", challengeType,
		"provider", map[string]string{"dns": dnsChallenge, "http": httpChallenge}[challengeType],
		"domain", certData.Domain,
		"issuer", certData.Issuer,
		"owner", certData.Owner,
	)

	if challengeType == "dns" {
		dnsProvider, err := dns.NewDNSChallengeProviderByName(dnsChallenge)
		if err != nil {
			_ = level.Error(logger).Log("msg", "failed to create DNS challenge provider", "provider", dnsChallenge, "err", err)
			return certData, err
		}

		dnsResolvers := os.Getenv("ACME_MANAGER_DNS_RESOLVERS")
		dnsPropagationDisableANS := env.GetOrDefaultBool("ACME_MANAGER_DNS_PROPAGATIONDISABLEANS", false)
		dnsPropagationRNS := env.GetOrDefaultBool("ACME_MANAGER_DNS_PROPAGATIONRNS", false)
		dnsPropagationWait := env.GetOrDefaultInt("ACME_MANAGER_DNS_PROPAGATIONWAIT", 0)
		dnsTimeout := env.GetOrDefaultInt("ACME_MANAGER_DNS_TIMEOUT", 10)

		wait := time.Duration(dnsPropagationWait) * time.Second
		if wait < 0 {
			err := fmt.Errorf("env var'ACME_MANAGER_DNS_PROPAGATIONWAIT' cannot be negative")
			_ = level.Error(logger).Log("msg", "invalid DNS propagation wait value", "err", err)
			return certData, err
		}

		err = checkPropagationExclusiveOptions(dnsPropagationDisableANS, dnsPropagationRNS, wait)
		if err != nil {
			_ = level.Error(logger).Log("msg", "invalid DNS propagation options", "err", err)
			return certData, err
		}

		// Configure DNS client options (nameservers and timeout)
		dnsClientOpts := &dns01.Options{
			Timeout: time.Duration(dnsTimeout) * time.Second,
		}
		if dnsResolvers != "" {
			dnsClientOpts.RecursiveNameservers = parseNameservers(strings.Split(dnsResolvers, ","))
		}
		dns01.SetDefaultClient(dns01.NewClient(dnsClientOpts))

		err = issuerAcmeClient.Challenge.SetDNS01Provider(withDetachedCleanup(dnsProvider, dnsCleanupTimeout),
			dns01.CondOptions(dnsPropagationDisableANS,
				dns01.DisableAuthoritativeNssPropagationRequirement(),
			),
			dns01.CondOptions(wait > 0,
				dns01.PropagationWait(wait, true),
			),
			// lego requires recursive NS propagation by default since v5.5.2,
			// where it used to be opt-in. Disabling it unless
			// ACME_MANAGER_DNS_PROPAGATIONRNS asks for it keeps that flag
			// meaning what it did before.
			dns01.CondOptions(!dnsPropagationRNS,
				dns01.DisableRecursiveNSsPropagationRequirement(),
			),
		)
		if err != nil {
			_ = level.Error(logger).Log("msg", "failed to set DNS01 provider", "err", err)
			return certData, err
		}
	}

	if challengeType == "http" {
		httpProvider, err := NewHTTPChallengeProviderByName(httpChallenge, "", logger)
		if err != nil {
			_ = level.Error(logger).Log("msg", "failed to create HTTP challenge provider", "provider", httpChallenge, "err", err)
			return certData, err
		}

		err = issuerAcmeClient.Challenge.SetHTTP01Provider(httpProvider)
		if err != nil {
			_ = level.Error(logger).Log("msg", "failed to set HTTP01 provider", "err", err)
			return certData, err
		}
	}

	// build all domains in order to validate each domain in plugins
	certDomains := certData.Domain
	if certData.San != "" {
		certDomains = certDomains + "," + certData.San
	}

	// exec plugins
	for _, plugin := range config.GlobalConfig.Common.Plugins {
		// Verify the plugin binary checksum at execution time (defends against
		// TOCTOU between config load and execution). Refuse to run on mismatch.
		if err = verifyPluginChecksum(plugin); err != nil {
			_ = level.Error(logger).Log("msg", "refusing to execute plugin: checksum verification failed", "plugin", plugin.Name, "path", plugin.Path, "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
			metrics.IncCertificateCreationError(certData.Issuer, certData.Owner, certData.Domain, certData.Name)
			return certData, err
		}

		err = executeCommand(logger, plugin.Path, []string{certDomains, certData.Issuer, challengeType}, plugin.Timeout, plugin.Env)
		if err != nil {
			_ = level.Error(logger).Log("msg", fmt.Sprintf("plugin command '%s' execution failed", plugin.Path), "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner)
			metrics.IncCertificateCreationError(certData.Issuer, certData.Owner, certData.Domain, certData.Name)
			return certData, err
		}
		_ = level.Info(logger).Log("msg", fmt.Sprintf("plugin command '%s' successfully executed", plugin.Path), "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner)
	}

	resource, err := issuerAcmeClient.Certificate.ObtainForCSR(ctx, request)
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to obtain certificate", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
		metrics.IncCertificateCreationError(certData.Issuer, certData.Owner, certData.Domain, certData.Name)
		return certData, err
	}

	metrics.IncCertificateCreated(certData.Issuer, certData.Owner, certData.Domain, certData.Name)

	// save in local in case of vault failure
	SaveResource(logger, baseCertificateFilePath, resource)

	x509Cert, err := certcrypto.ParsePEMCertificate(resource.Certificate)
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to parse certificate", "err", err)
		return certData, err
	}

	// Determine the key type and calculate length
	var publicKeyLength int
	switch pubKey := x509Cert.PublicKey.(type) {
	case *rsa.PublicKey:
		publicKeyLength = pubKey.N.BitLen()
	case *ecdsa.PublicKey:
		publicKeyLength = pubKey.Curve.Params().BitSize
	default:
		_ = level.Error(logger).Log("msg", "unsupported public key algorithm")
	}

	certData.Encryption = fmt.Sprintf("%s-%d", x509Cert.PublicKeyAlgorithm.String(), publicKeyLength)
	certData.Serial = x509Cert.SerialNumber.Text(16)
	certData.Expires = x509Cert.NotAfter.String()
	certData.Fingerprint = utils.GenerateFingerprint(resource.Certificate)

	renewalDays := config.GlobalConfig.Common.CertDaysRenewal
	if certData.RenewalDays != "" {
		renewalDays = certData.RenewalDays
	}
	certRenewalDays := strings.Split(renewalDays, "-")
	var certRenewalMinDays, certRenewalMaxDays int
	if len(certRenewalDays) != 2 {
		certRenewalMinDays, _ = strconv.Atoi(certRenewalDays[0])
		certRenewalMaxDays, _ = strconv.Atoi(certRenewalDays[0])
	} else {
		certRenewalMinDays, _ = strconv.Atoi(certRenewalDays[0])
		certRenewalMaxDays, _ = strconv.Atoi(certRenewalDays[1])
	}

	certData.RenewalDate = utils.RandomWeekdayBeforeExpiration(x509Cert.NotAfter, certRenewalMinDays, certRenewalMaxDays).String()

	data := models.CertMap{
		Certificate: certData,
		Cert:        string(resource.Certificate),
		CAIssuer:    string(resource.IssuerCertificate),
		URL:         resource.CertStableURL,
	}

	err = vault.GlobalClient.PutSecretWithAppRole(vaultSecretPath, utils.StructToMapInterface(data))
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to save certificate to vault", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
		return certData, err
	}
	_ = level.Info(logger).Log("msg", "certificate saved to vault", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner)

	// remove local cert once stored in vault
	err = os.RemoveAll(baseCertificateFilePath)
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to remove local certificate directory", "path", baseCertificateFilePath, "err", err)
	}

	return certData, nil
}

func DeleteRemoteCertificateResource(ctx context.Context, certData *models.Certificate, logger log.Logger) error {
	vaultSecretPath := GenerateCertificatePath(config.GlobalConfig.Storage.Vault.CertPrefix, certData.Owner, certData.Issuer, certData.Name, certData.Domain)
	data, err := vault.GlobalClient.GetSecretWithAppRole(vaultSecretPath)
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to get certificate from vault", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
		return err
	}

	if certBytes, ok := data["cert"]; ok {
		certStr, ok := certBytes.(string)
		if !ok {
			return fmt.Errorf("unexpected type %T for cert in vault secret %s", certBytes, vaultSecretPath)
		}

		var issuerAcmeClient *lego.Client
		var issuerFound bool
		if issuerAcmeClient, issuerFound = AcmeClient[certData.Issuer]; !issuerFound {
			return fmt.Errorf("could not delete certificate domain %s, issuer %s not found", certData.Domain, certData.Issuer)
		}

		_, err = RevokeCertificateWithVerification(ctx, logger, issuerAcmeClient, []byte(certStr), certData.Issuer, certData.Owner, certData.Domain, certData.Name, nil)
		if err != nil {
			return err
		}

		err = vault.GlobalClient.DeleteSecretWithAppRole(vaultSecretPath)
		if err != nil {
			_ = level.Error(logger).Log("msg", "failed to delete certificate from vault", "secret_path", vaultSecretPath, "err", err)
			return err
		}
	} else {
		_ = level.Error(logger).Log("msg", "no certificate found in vault secret", "secret_path", vaultSecretPath)
	}
	return nil
}

func CheckCertExpiration(amStore *CertStore, logger log.Logger) error {
	data, err := amStore.ListAllCertificates()
	if err != nil {
		_ = level.Error(logger).Log("msg", "failed to list certificates", "err", err)
		return err
	}

	for _, certData := range data {
		if certData.DeletedAt > 0 {
			continue
		}

		layout := "2006-01-02 15:04:05 -0700 MST"
		renewalDate, err := time.Parse(layout, certData.RenewalDate)
		if err != nil {
			_ = level.Error(logger).Log("msg", "unable to parse renewal date for certificate", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
			continue
		}

		currentDate := time.Now()
		if currentDate.After(renewalDate) || currentDate.Equal(renewalDate) {
			_ = level.Info(logger).Log("msg", "trying renewal certificate", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner)
			certData.RenewalCount++
			renewCtx, renewCancel := context.WithTimeout(context.Background(), time.Duration(config.GlobalConfig.Common.CertTimeout)*time.Second)
			cert, err := CreateRemoteCertificateResource(renewCtx, certData, logger)
			renewCancel()
			if err != nil {
				certData.RenewalCount-- // revert: Vault write did not happen
				metrics.IncCertificateRenewalError(certData.Issuer, certData.Owner, certData.Domain, certData.Name)
				_ = level.Error(logger).Log("msg", "failed to renew certificate", "domain", certData.Domain, "issuer", certData.Issuer, "name", certData.Name, "owner", certData.Owner, "err", err)
				continue
			}
			err = amStore.PutCertificate(cert)
			if err != nil {
				_ = level.Error(logger).Log("msg", "failed to store renewed certificate", "domain", cert.Domain, "issuer", cert.Issuer, "name", cert.Name, "owner", cert.Owner, "err", err)
				metrics.IncCertificateRenewalError(cert.Issuer, cert.Owner, cert.Domain, cert.Name)
				continue
			}
			metrics.SetCertificateRenewed(cert.Issuer, cert.Owner, cert.Domain, cert.Name, cert.RenewalCount)
		}
	}
	return nil
}

func MapInterfaceToCertMap(data map[string]interface{}) models.CertMap {
	val, _ := json.Marshal(data)
	var result models.CertMap
	_ = json.Unmarshal(val, &result)
	return result
}

func checkPropagationExclusiveOptions(dnsPropagationDisableANS, dnsPropagationRNS bool, dnsPropagationWait time.Duration) error {
	if dnsPropagationDisableANS && dnsPropagationWait > 0 {
		return fmt.Errorf("env var 'ACME_MANAGER_DNS_PROPAGATIONDISABLEANS' and 'ACME_MANAGER_DNS_PROPAGATIONWAIT' are mutually exclusive")
	}

	if dnsPropagationRNS && dnsPropagationWait > 0 {
		return fmt.Errorf("env var 'ACME_MANAGER_DNS_PROPAGATIONRNS' and 'ACME_MANAGER_DNS_PROPAGATIONWAIT' are mutually exclusive")
	}
	return nil
}

// verifyPluginChecksum computes the SHA-256 of the plugin binary at plugin.Path
// and compares it (constant-time, case-insensitive hex) against the configured
// checksum. When the checksum is empty it only proceeds if unverified plugins
// have been explicitly allowed, otherwise it refuses.
func verifyPluginChecksum(plugin config.Plugin) error {
	if plugin.Checksum == "" {
		if config.AllowUnverifiedPlugins {
			return nil
		}
		return fmt.Errorf("plugin '%s' has no checksum configured and unverified plugins are not allowed", plugin.Name)
	}

	data, err := os.ReadFile(plugin.Path)
	if err != nil {
		return fmt.Errorf("failed to read plugin '%s' at '%s' for checksum verification: %w", plugin.Name, plugin.Path, err)
	}

	sum := sha256.Sum256(data)
	computed := hex.EncodeToString(sum[:])
	if !utils.SecureCompare(strings.ToLower(computed), strings.ToLower(plugin.Checksum)) {
		return fmt.Errorf("plugin '%s' checksum mismatch: computed '%s' does not match configured '%s'", plugin.Name, computed, plugin.Checksum)
	}
	return nil
}

func executeCommand(logger log.Logger, cmdPath string, cmdArgs []string, cmdTimeout int, envVars map[string]string) error {
	if cmdPath == "" {
		return fmt.Errorf("cmdPath is empty")
	}

	// Set default timeout
	if cmdTimeout == 0 {
		cmdTimeout = 60
	}

	run := func(cmdPath string, cmdArgs []string, cmdTimeout int, envVars map[string]string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cmdTimeout)*time.Second)
		defer cancel()

		var out bytes.Buffer

		cmd := exec.CommandContext(ctx, cmdPath, cmdArgs...)
		cmd.Stdout = &out
		cmd.Stderr = &out

		// Set environment variables
		cmd.Env = cmd.Environ() // Inherit the current process environment
		for key, value := range envVars {
			cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", key, value))
		}

		err := cmd.Run()
		return out.String(), err
	}

	out, err := run(cmdPath, cmdArgs, cmdTimeout, envVars)
	if err != nil {
		return fmt.Errorf("command '%s %s' failed: %s. Error: %s", cmdPath, strings.Join(cmdArgs, " "), out, err.Error())
	}
	_ = level.Debug(logger).Log("msg", "command successfully executed", "command", cmdPath, "args", strings.Join(cmdArgs, " "))
	_ = level.Debug(logger).Log("msg", "command output", "output", out)

	return nil
}

// parseNameservers ensures all nameservers have a port number.
func parseNameservers(servers []string) []string {
	var resolvers []string
	for _, resolver := range servers {
		resolver = strings.TrimSpace(resolver)
		if resolver == "" {
			continue
		}
		// ensure all servers have a port number
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			resolvers = append(resolvers, net.JoinHostPort(resolver, "53"))
		} else {
			resolvers = append(resolvers, resolver)
		}
	}
	return resolvers
}
