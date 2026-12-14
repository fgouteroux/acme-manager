package certstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fgouteroux/acme-manager/config"
)

func TestWithOrderTimeout(t *testing.T) {
	previous := config.GlobalConfig.Common.CertTimeout
	t.Cleanup(func() { config.GlobalConfig.Common.CertTimeout = previous })

	tests := []struct {
		name        string
		certTimeout int
		want        time.Duration
	}{
		{name: "configured", certTimeout: 30, want: 30 * time.Second},
		{name: "unset falls back to the default", certTimeout: 0, want: defaultOrderTimeout},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config.GlobalConfig.Common.CertTimeout = tt.certTimeout

			start := time.Now()
			ctx, cancel := WithOrderTimeout(context.Background())
			defer cancel()

			deadline, ok := ctx.Deadline()
			require.True(t, ok)
			assert.WithinDuration(t, start.Add(tt.want), deadline, time.Second)
		})
	}

	t.Run("parent cancellation is kept", func(t *testing.T) {
		config.GlobalConfig.Common.CertTimeout = 30
		parent, cancelParent := context.WithCancel(context.Background())
		ctx, cancel := WithOrderTimeout(parent)
		defer cancel()

		cancelParent()
		<-ctx.Done()
		require.ErrorIs(t, ctx.Err(), context.Canceled)
	})
}
