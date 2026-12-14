package certstore

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/fgouteroux/acme-manager/config"
	"github.com/fgouteroux/acme-manager/models"
)

// ErrChallengeBusy is returned when another order already uses one of the
// DNS-01 challenge records needed by a certificate.
var ErrChallengeBusy = errors.New("another order is using the same DNS-01 challenge record")

// challengeLocks serializes orders that share a DNS-01 challenge record.
//
// The record name only depends on the domain (_acme-challenge.<domain>), not
// on the owner, the issuer or the ACME account, so two orders for the same
// domain write to the same record. Some providers (ns1 for instance) delete
// the whole record on cleanup, which drops the value of the other order
// while it is still being validated.
//
// Write operations are forwarded to the ring leader, so an in-process lock
// is enough.
type challengeLocks struct {
	mu   sync.Mutex
	held map[string]string // challenge domain -> certificate key holding it
}

var dnsChallengeLocks = &challengeLocks{held: map[string]string{}}

// tryLock takes every name or none, so it cannot deadlock. It returns the
// first conflicting name and its holder when one of them is already taken.
func (l *challengeLocks) tryLock(holder string, names []string) (release func(), busyName, busyHolder string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for _, name := range names {
		if h, taken := l.held[name]; taken {
			return nil, name, h, false
		}
	}
	for _, name := range names {
		l.held[name] = holder
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, name := range names {
				delete(l.held, name)
			}
		})
	}, "", "", true
}

// challengeDomains returns the distinct domains whose _acme-challenge record
// is used to validate a certificate. A wildcard shares the record of its
// base domain.
func challengeDomains(domain, san string) []string {
	candidates := []string{domain}
	if san != "" {
		candidates = append(candidates, strings.Split(san, ",")...)
	}

	seen := make(map[string]struct{}, len(candidates))
	names := make([]string, 0, len(candidates))
	for _, c := range candidates {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c)), ".")
		name = strings.TrimPrefix(name, "*.")
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}

	return names
}

// resolveChallenges returns the challenge providers of a certificate,
// falling back to the issuer configuration.
func resolveChallenges(certData *models.Certificate) (dnsChallenge, httpChallenge string) {
	dnsChallenge = certData.DnsChallenge
	httpChallenge = certData.HttpChallenge

	if dnsChallenge == "" && httpChallenge == "" {
		issuerConf := config.GlobalConfig.Issuer[certData.Issuer]
		dnsChallenge = issuerConf.DNSChallenge
		httpChallenge = issuerConf.HTTPChallenge
	}

	return dnsChallenge, httpChallenge
}

// LockDNSChallenge reserves the DNS-01 challenge records of a certificate
// until release is called. It returns ErrChallengeBusy without waiting when
// another order holds one of them: an order stuck at the CA can keep them
// for several minutes, longer than clients wait for an answer. Certificates
// that do not use DNS-01 get a no-op release.
func LockDNSChallenge(certData *models.Certificate) (release func(), err error) {
	dnsChallenge, _ := resolveChallenges(certData)
	if dnsChallenge == "" {
		return func() {}, nil
	}

	holder := GenerateCertificateKey(certData.Owner, certData.Issuer, certData.Name, certData.Domain)
	release, busyName, busyHolder, ok := dnsChallengeLocks.tryLock(holder, challengeDomains(certData.Domain, certData.San))
	if !ok {
		return nil, fmt.Errorf("%w: _acme-challenge.%s is held by %s", ErrChallengeBusy, busyName, busyHolder)
	}

	return release, nil
}
