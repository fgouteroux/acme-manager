package certstore

import (
	"context"
	"time"

	"github.com/fgouteroux/acme-manager/config"
)

// defaultOrderTimeout matches the cert_timeout default.
const defaultOrderTimeout = 240 * time.Second

// WithOrderTimeout bounds a certificate order by cert_timeout. Without it an
// order left pending by the CA keeps polling for as long as lego allows
// (100 x Retry-After), well after the client gave up, and holds the
// certificate and challenge locks in the meantime.
func WithOrderTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := time.Duration(config.GlobalConfig.Common.CertTimeout) * time.Second
	if timeout <= 0 {
		timeout = defaultOrderTimeout
	}
	return context.WithTimeout(parent, timeout)
}
