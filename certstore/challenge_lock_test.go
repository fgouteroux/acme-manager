package certstore

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fgouteroux/acme-manager/config"
	"github.com/fgouteroux/acme-manager/models"
)

func TestChallengeDomains(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		san    string
		want   []string
	}{
		{name: "single domain", domain: "a.example.com", want: []string{"a.example.com"}},
		{name: "case and trailing dot", domain: "A.Example.COM.", want: []string{"a.example.com"}},
		{name: "wildcard shares its base record", domain: "*.example.com", san: "example.com", want: []string{"example.com"}},
		{name: "san with spaces and duplicates", domain: "a.example.com", san: " b.example.com ,a.example.com,,B.example.com", want: []string{"a.example.com", "b.example.com"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, challengeDomains(tt.domain, tt.san))
		})
	}
}

func TestChallengeLocksTryLock(t *testing.T) {
	locks := &challengeLocks{held: map[string]string{}}

	releaseA, _, _, ok := locks.tryLock("owner-a", []string{"a.example.com", "b.example.com"})
	require.True(t, ok)

	_, busyName, busyHolder, ok := locks.tryLock("owner-b", []string{"c.example.com", "b.example.com"})
	assert.False(t, ok)
	assert.Equal(t, "b.example.com", busyName)
	assert.Equal(t, "owner-a", busyHolder)

	// All or nothing: the free name of a refused set must not stay taken.
	releaseC, _, _, ok := locks.tryLock("owner-c", []string{"c.example.com"})
	require.True(t, ok)
	releaseC()

	releaseA()
	releaseA() // a second release must not drop a lock taken by someone else

	releaseB, _, _, ok := locks.tryLock("owner-b", []string{"c.example.com", "b.example.com"})
	require.True(t, ok)
	releaseA()
	_, _, _, ok = locks.tryLock("owner-d", []string{"b.example.com"})
	assert.False(t, ok, "a stale release must not free a lock taken afterwards")
	releaseB()

	assert.Empty(t, locks.held)
}

func TestChallengeLocksSingleWinner(t *testing.T) {
	locks := &challengeLocks{held: map[string]string{}}

	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 50 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if _, _, _, ok := locks.tryLock(string(rune('a'+i%26)), []string{"same.example.com"}); ok {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), wins.Load())
}

func TestLockDNSChallenge(t *testing.T) {
	previous := config.GlobalConfig.Issuer
	t.Cleanup(func() { config.GlobalConfig.Issuer = previous })
	config.GlobalConfig.Issuer = map[string]config.Issuer{
		"sectigo": {DNSChallenge: "ns1"},
		"pebble":  {HTTPChallenge: "kvring"},
	}

	dc1 := &models.Certificate{Owner: "dc1", Issuer: "sectigo", Domain: "app.example.com"}
	release, err := LockDNSChallenge(dc1)
	require.NoError(t, err)

	t.Run("same domain from another owner is busy", func(t *testing.T) {
		_, err := LockDNSChallenge(&models.Certificate{Owner: "dc2", Issuer: "sectigo", Domain: "app.example.com"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrChallengeBusy))
		assert.Contains(t, err.Error(), "_acme-challenge.app.example.com")
	})

	t.Run("record name ignores the issuer", func(t *testing.T) {
		_, err := LockDNSChallenge(&models.Certificate{Owner: "dc2", Issuer: "letsencrypt", Domain: "x.example.com", San: "*.app.example.com", DnsChallenge: "ns1"})
		assert.True(t, errors.Is(err, ErrChallengeBusy))
	})

	t.Run("other domain is free", func(t *testing.T) {
		releaseOther, err := LockDNSChallenge(&models.Certificate{Owner: "dc2", Issuer: "sectigo", Domain: "other.example.com"})
		require.NoError(t, err)
		releaseOther()
	})

	t.Run("http-01 certificates are not locked", func(t *testing.T) {
		releaseHTTP, err := LockDNSChallenge(&models.Certificate{Owner: "dc2", Issuer: "pebble", Domain: "app.example.com"})
		require.NoError(t, err)
		releaseHTTP()
	})

	release()

	releaseAgain, err := LockDNSChallenge(&models.Certificate{Owner: "dc2", Issuer: "sectigo", Domain: "app.example.com"})
	require.NoError(t, err)
	releaseAgain()
}
