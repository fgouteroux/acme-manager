package certstore

import (
	"context"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ctxKey struct{}

type recordingProvider struct {
	presentErr  error
	cleanupErr  error
	cleanupCtx  context.Context
	presentCtx  context.Context
	cleanupArgs []string
	// state of the cleanup context while CleanUp runs
	cleanupCtxErr      error
	cleanupHasDeadline bool
}

func (p *recordingProvider) Present(ctx context.Context, _, _, _ string) error {
	p.presentCtx = ctx
	return p.presentErr
}

func (p *recordingProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	p.cleanupCtx = ctx
	p.cleanupCtxErr = ctx.Err()
	_, p.cleanupHasDeadline = ctx.Deadline()
	p.cleanupArgs = []string{domain, token, keyAuth}
	return p.cleanupErr
}

type timeoutProvider struct{ recordingProvider }

func (p *timeoutProvider) Timeout() (time.Duration, time.Duration) {
	return 5 * time.Minute, 10 * time.Second
}

type sequentialTestProvider struct{ recordingProvider }

func (p *sequentialTestProvider) Sequential() time.Duration { return 42 * time.Second }

func TestDetachedCleanupSurvivesCanceledOrder(t *testing.T) {
	inner := &recordingProvider{}
	provider := withDetachedCleanup(inner, time.Minute)

	orderCtx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "kept"))
	cancel()

	require.NoError(t, provider.CleanUp(orderCtx, "app.example.com", "token", "keyauth"))

	require.NotNil(t, inner.cleanupCtx)
	require.NoError(t, inner.cleanupCtxErr, "cleanup must not inherit the order cancellation")
	assert.True(t, inner.cleanupHasDeadline, "detached cleanup must stay bounded")
	assert.Equal(t, "kept", inner.cleanupCtx.Value(ctxKey{}), "context values must be kept")
	assert.Equal(t, []string{"app.example.com", "token", "keyauth"}, inner.cleanupArgs)
}

func TestDetachedCleanupKeepsPresentAndErrors(t *testing.T) {
	inner := &recordingProvider{presentErr: assert.AnError, cleanupErr: assert.AnError}
	provider := withDetachedCleanup(inner, time.Minute)

	orderCtx, cancel := context.WithCancel(context.Background())
	cancel()

	require.ErrorIs(t, provider.Present(orderCtx, "app.example.com", "token", "keyauth"), assert.AnError)
	assert.Same(t, orderCtx, inner.presentCtx, "Present must keep the order context")
	require.ErrorIs(t, provider.CleanUp(orderCtx, "app.example.com", "token", "keyauth"), assert.AnError)
}

func TestDetachedCleanupTimeout(t *testing.T) {
	withTimeout, ok := withDetachedCleanup(&timeoutProvider{}, time.Minute).(challenge.ProviderTimeout)
	require.True(t, ok)
	timeout, interval := withTimeout.Timeout()
	assert.Equal(t, 5*time.Minute, timeout)
	assert.Equal(t, 10*time.Second, interval)

	withDefaults, ok := withDetachedCleanup(&recordingProvider{}, time.Minute).(challenge.ProviderTimeout)
	require.True(t, ok)
	timeout, interval = withDefaults.Timeout()
	assert.Equal(t, dns01.DefaultPropagationTimeout, timeout)
	assert.Equal(t, dns01.DefaultPollingInterval, interval)
}

func TestDetachedCleanupSequential(t *testing.T) {
	seq, ok := withDetachedCleanup(&sequentialTestProvider{}, time.Minute).(sequentialProvider)
	require.True(t, ok, "sequential providers must stay sequential")
	assert.Equal(t, 42*time.Second, seq.Sequential())

	_, ok = withDetachedCleanup(&recordingProvider{}, time.Minute).(sequentialProvider)
	assert.False(t, ok, "non-sequential providers must not become sequential")
}
