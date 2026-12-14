package certstore

import (
	"context"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
)

// dnsCleanupTimeout bounds a DNS-01 cleanup once it has been detached from
// the order context.
const dnsCleanupTimeout = 30 * time.Second

// detachedCleanupProvider runs CleanUp on a context that survives the
// cancellation of the order. When an agent drops its HTTP request, the
// order context is canceled and the provider cannot even resolve the zone,
// which leaves the _acme-challenge TXT record behind.
type detachedCleanupProvider struct {
	challenge.Provider
	timeout time.Duration
}

func (p *detachedCleanupProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
	defer cancel()

	return p.Provider.CleanUp(cleanupCtx, domain, token, keyAuth)
}

// Timeout keeps the propagation settings of the wrapped provider, or lego's
// defaults when it has none.
func (p *detachedCleanupProvider) Timeout() (time.Duration, time.Duration) {
	if pt, ok := p.Provider.(challenge.ProviderTimeout); ok {
		return pt.Timeout()
	}

	return dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
}

type sequentialProvider interface {
	Sequential() time.Duration
}

// sequentialDetachedCleanupProvider is used for providers that ask lego to
// solve challenges one at a time: lego only checks that the method exists.
type sequentialDetachedCleanupProvider struct {
	*detachedCleanupProvider
	sequential sequentialProvider
}

func (p *sequentialDetachedCleanupProvider) Sequential() time.Duration {
	return p.sequential.Sequential()
}

// withDetachedCleanup wraps a DNS-01 provider so that its CleanUp is not
// aborted by the cancellation of the order context.
func withDetachedCleanup(provider challenge.Provider, timeout time.Duration) challenge.Provider {
	wrapped := &detachedCleanupProvider{Provider: provider, timeout: timeout}

	if seq, ok := provider.(sequentialProvider); ok {
		return &sequentialDetachedCleanupProvider{detachedCleanupProvider: wrapped, sequential: seq}
	}

	return wrapped
}
