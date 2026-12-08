package client

import (
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/prometheus/common/model"

	cfg "github.com/fgouteroux/acme-manager/config"
	"github.com/fgouteroux/acme-manager/models"
	"github.com/fgouteroux/acme-manager/utils"
)

type CertConfig struct {
	Domain        string `yaml:"domain"`
	Issuer        string `yaml:"issuer"`
	Name          string `yaml:"name,omitempty"`
	Bundle        bool   `yaml:"bundle,omitempty"`
	San           string `yaml:"san,omitempty"`
	Days          int32  `yaml:"days,omitempty"`
	RenewalDays   string `yaml:"renewal_days,omitempty"`
	DNSChallenge  string `yaml:"dns_challenge,omitempty"`
	HTTPChallenge string `yaml:"http_challenge,omitempty"`
	KeyType       string `yaml:"key_type,omitempty"`
	Labels        string `yaml:"labels,omitempty"`
	Profile       string `yaml:"profile,omitempty"`
}

// Convert to models.Certificate
func (cc CertConfig) ToModelsCertificate() models.Certificate {
	return models.Certificate{
		Domain:        cc.Domain,
		Issuer:        cc.Issuer,
		Name:          cc.Name,
		Bundle:        cc.Bundle,
		San:           cc.San,
		Days:          cc.Days,
		RenewalDays:   cc.RenewalDays,
		DnsChallenge:  cc.DNSChallenge,
		HttpChallenge: cc.HTTPChallenge,
		KeyType:       cc.KeyType,
		Labels:        cc.Labels,
		Profile:       cc.Profile,
	}
}

// DefaultKeyType is the key type of a new certificate when neither the
// certificate nor common sets key_type. It follows the lego CLI default.
const DefaultKeyType = "ec384"

// Config represents certificate config.
type Config struct {
	Common      Common       `yaml:"common"`
	Certificate []CertConfig `yaml:"certificate"`
	Storage     cfg.Storage  `yaml:"storage"`
}

// Common represents common config.
type Common struct {
	CertDays          int         `yaml:"cert_days"`
	CertDaysRenewal   string      `yaml:"cert_days_renewal"`
	CertBackup        bool        `yaml:"certificate_backup"`
	CertDeploy        bool        `yaml:"certificate_deploy"`
	CertDir           string      `yaml:"certificate_dir"`
	CertDirPerm       fs.FileMode `yaml:"certificate_dir_perm"`
	CertFilePerm      fs.FileMode `yaml:"certificate_file_perm"`
	CertKeyFilePerm   fs.FileMode `yaml:"certificate_keyfile_perm"`
	CertFileExt       string      `yaml:"certificate_file_ext"`
	CertKeyFileExt    string      `yaml:"certificate_keyfile_ext"`
	CertCAFileExt     string      `yaml:"certificate_ca_file_ext"`
	CertKeyFileNoGen  bool        `yaml:"certificate_keyfile_no_generate"`
	CertTimeout       int         `yaml:"certificate_timeout"`
	CmdEnabled        bool        `yaml:"cmd_enabled"`
	PreCmdRun         string      `yaml:"pre_cmd_run"`
	PreCmdTimeout     int         `yaml:"pre_cmd_timeout"`
	PostCmdRun        string      `yaml:"post_cmd_run"`
	PostCmdTimeout    int         `yaml:"post_cmd_timeout"`
	RevokeOnUpdate    bool        `yaml:"revoke_on_update"`
	RevokeOnDelete    bool        `yaml:"revoke_on_delete"`
	DelayBeforeDelete string      `yaml:"delay_before_delete"`
	KeyType           string      `yaml:"key_type"`

	HTTPClientRetryMax        int   `yaml:"http_client_retry_max"`
	HTTPClientRetryWaitMin    int   `yaml:"http_client_retry_wait_min"`
	HTTPClientRetryWaitMax    int   `yaml:"http_client_retry_wait_max"`
	HTTPClientRetryStatusCode []int `yaml:"http_client_retry_status_code"`
	HTTPClientDebug           bool  `yaml:"http_client_debug"`
}

// UnmarshalYAML implements the yaml.Unmarshaler interface.
func (s *Config) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain Config
	if err := unmarshal((*plain)(s)); err != nil {
		return err
	}

	if s.Common.CertDaysRenewal == "" {
		s.Common.CertDaysRenewal = "20-30"
	} else if _, _, err := utils.ValidateRenewalDays(s.Common.CertDaysRenewal); err != nil {
		return err
	}

	if s.Common.CertDirPerm == 0 {
		s.Common.CertDirPerm = 0700
	}

	if s.Common.CertFilePerm == 0 {
		s.Common.CertFilePerm = 0600
	}

	if s.Common.CertKeyFilePerm == 0 {
		s.Common.CertKeyFilePerm = 0600
	}

	if s.Common.CertTimeout == 0 {
		// Must exceed the server's cert_timeout (default 240s) so the client
		// waits long enough to receive the response and save the private key.
		s.Common.CertTimeout = 270
	}

	if s.Common.CertFileExt == "" {
		s.Common.CertFileExt = ".crt"
	}

	if s.Common.CertKeyFileExt == "" {
		s.Common.CertKeyFileExt = ".key"
	}

	if s.Common.CertCAFileExt == "" {
		s.Common.CertCAFileExt = ".ca.crt"
	}

	if s.Common.KeyType == "" {
		s.Common.KeyType = DefaultKeyType
	} else if _, err := utils.GetKeyType(s.Common.KeyType); err != nil {
		return fmt.Errorf("invalid 'key_type' in common: %w", err)
	}

	if s.Common.DelayBeforeDelete != "" {
		if _, err := model.ParseDuration(s.Common.DelayBeforeDelete); err != nil {
			return fmt.Errorf("invalid duration in 'delay_before_delete': %v", err)
		}
	}

	// Validate uniqueness: named certs are identified by name alone (issuer is mutable);
	// unnamed certs are identified by issuer+domain.
	domains := map[string]struct{}{}
	for _, cert := range s.Certificate {
		var k string
		if cert.Name != "" {
			k = cert.Name
		} else {
			k = cert.Issuer + "/" + cert.Domain
		}
		if _, ok := domains[k]; ok {
			if cert.Name != "" {
				return fmt.Errorf("found multiple certificate config with name '%s'", cert.Name)
			}
			return fmt.Errorf("found multiple certificate config with issuer '%s' and domain '%s'", cert.Issuer, cert.Domain)
		}
		domains[k] = struct{}{}
	}

	for _, cert := range s.Certificate {
		if cert.KeyType != "" {
			_, err := utils.GetKeyType(cert.KeyType)
			if err != nil {
				return err
			}
		}

		if cert.Labels != "" {
			err := utils.ValidateLabels(cert.Labels)
			if len(err) != 0 {
				return fmt.Errorf("%s", err)
			}
		}
	}

	// Create base certificate directory if it doesn't exist and certificate_deploy is enabled
	if s.Common.CertDeploy && s.Common.CertDir != "" {
		if err := utils.CreateNonExistingFolder(s.Common.CertDir, s.Common.CertDirPerm); err != nil {
			return fmt.Errorf("failed to create certificate directory '%s': %v", s.Common.CertDir, err)
		}
	}

	return nil
}

// ValidateConfigPath checks that the certificate directory is not the same as the config file directory.
func (s *Config) ValidateConfigPath(configPath string) error {
	if s.Common.CertDir == "" {
		return nil
	}

	configDir := filepath.Dir(configPath)

	absConfigDir, err := filepath.Abs(configDir)
	if err != nil {
		return fmt.Errorf("failed to resolve config directory path: %v", err)
	}

	absCertDir, err := filepath.Abs(s.Common.CertDir)
	if err != nil {
		return fmt.Errorf("failed to resolve certificate directory path: %v", err)
	}

	absConfigDir = filepath.Clean(absConfigDir)
	absCertDir = filepath.Clean(absCertDir)

	if absConfigDir == absCertDir {
		return fmt.Errorf("certificate_dir '%s' must not be the same as config file directory '%s'", absCertDir, absConfigDir)
	}

	return nil
}
