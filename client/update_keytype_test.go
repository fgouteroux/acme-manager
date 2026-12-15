package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-kit/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fgouteroux/acme-manager/models"
	"github.com/fgouteroux/acme-manager/restclient"
	"github.com/fgouteroux/acme-manager/utils"
)

// fakeServer serves the certificate metadata of one ec256 certificate and
// answers updates with updateStatus.
func fakeServer(t *testing.T, existing models.Certificate, updateStatus int, updates *[]models.CertificateParams) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/certificate/metadata":
			w.Header().Set("Content-Type", "application/json")
			require.NoError(t, json.NewEncoder(w).Encode([]models.Certificate{existing}))
		case r.Method == http.MethodPut && r.URL.Path == "/certificate":
			var params models.CertificateParams
			require.NoError(t, json.NewDecoder(r.Body).Decode(&params))
			*updates = append(*updates, params)
			if updateStatus != http.StatusOK {
				http.Error(w, `{"error":"order failed"}`, updateStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			require.NoError(t, json.NewEncoder(w).Encode(models.CertMap{
				Certificate: &models.Certificate{Domain: params.Domain, Issuer: params.Issuer, Csr: params.Csr, KeyType: params.KeyType},
				Cert:        "NEW CERTIFICATE",
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestKeyTypeChangeKeepsLocalFiles(t *testing.T) {
	const domain = "keytype.example.com"

	tests := []struct {
		name         string
		updateStatus int
	}{
		{name: "failed update keeps the served files", updateStatus: http.StatusBadRequest},
		{name: "successful update replaces them with a key of the new type", updateStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previousConfig := GlobalConfig
			t.Cleanup(func() { GlobalConfig = previousConfig })

			certDir := filepath.Join(t.TempDir(), "certs")
			configPath := filepath.Join(t.TempDir(), "config.yml")
			require.NoError(t, os.WriteFile(configPath, []byte(fmt.Sprintf(`
common:
  certificate_dir: %s
  certificate_deploy: true
  key_type: ec256
certificate:
  - domain: %s
    issuer: sectigo
    key_type: ec384
`, certDir, domain)), 0o600))

			// local files of the certificate currently served, issued with an ec256 key
			oldCert, oldKey := selfSignedPair(t, domain)
			GlobalConfig.Common.CertDir = certDir
			GlobalConfig.Common.CertFileExt = ".crt"
			GlobalConfig.Common.CertKeyFileExt = ".key"
			certPath := certLocalPath(certDir, "sectigo", "", domain, ".crt")
			keyPath := certLocalPath(certDir, "sectigo", "", domain, ".key")
			require.NoError(t, os.MkdirAll(filepath.Dir(certPath), 0o700))
			require.NoError(t, os.WriteFile(certPath, []byte(oldCert), 0o600))
			require.NoError(t, os.WriteFile(keyPath, oldKey, 0o600))

			var updates []models.CertificateParams
			server := fakeServer(t, models.Certificate{
				Domain:      domain,
				Issuer:      "sectigo",
				KeyType:     "ec256",
				Csr:         "old-csr",
				Fingerprint: utils.GenerateFingerprint([]byte(oldCert)),
			}, tt.updateStatus, &updates)

			acmeClient, err := restclient.NewClient(server.URL, "token", "", "", "", false, nil, restclient.RetryConfig{RetryMax: 1})
			require.NoError(t, err)

			CheckCertificate(log.NewNopLogger(), configPath, acmeClient)

			require.Len(t, updates, 1, "the key_type change must trigger one update")
			assert.Equal(t, "ec384", updates[0].KeyType)
			assert.NotEqual(t, "old-csr", updates[0].Csr, "a new CSR must be sent")

			gotCert, err := os.ReadFile(certPath)
			require.NoError(t, err)
			gotKey, err := os.ReadFile(keyPath)
			require.NoError(t, err)

			if tt.updateStatus != http.StatusOK {
				assert.Equal(t, oldCert, string(gotCert), "certificate must still be served")
				assert.Equal(t, oldKey, gotKey, "private key must still be served")
				return
			}

			assert.Equal(t, "NEW CERTIFICATE", string(gotCert))
			match, err := utils.PrivateKeyMatchesKeyType(gotKey, "ec384")
			require.NoError(t, err)
			assert.True(t, match, "the new private key must be ec384")
		})
	}
}
