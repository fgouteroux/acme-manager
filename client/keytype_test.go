package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/fgouteroux/acme-manager/models"
)

func TestResolveKeyType(t *testing.T) {
	testCases := []struct {
		name       string
		configured string
		existing   *models.Certificate
		want       string
	}{
		{
			name: "new certificate without key_type gets the default",
			want: DefaultKeyType,
		},
		{
			name:     "existing certificate without key_type keeps its type",
			existing: &models.Certificate{KeyType: "ec256"},
			want:     "ec256",
		},
		{
			name:     "existing certificate with no recorded type gets the default",
			existing: &models.Certificate{},
			want:     DefaultKeyType,
		},
		{
			name:       "explicit key_type wins on a new certificate",
			configured: "rsa2048",
			want:       "rsa2048",
		},
		{
			name:       "explicit key_type wins over the existing type",
			configured: "ec384",
			existing:   &models.Certificate{KeyType: "ec256"},
			want:       "ec384",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolveKeyType(tc.configured, tc.existing, DefaultKeyType))
		})
	}
}

func TestCommonKeyType(t *testing.T) {
	testCases := []struct {
		name    string
		yaml    string
		want    string
		wantErr bool
	}{
		{
			name: "defaults to ec384",
			yaml: "common: {}\n",
			want: "ec384",
		},
		{
			name: "keeps a configured value",
			yaml: "common:\n  key_type: ec256\n",
			want: "ec256",
		},
		{
			name:    "rejects an unsupported value",
			yaml:    "common:\n  key_type: ed25519\n",
			wantErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			err := yaml.Unmarshal([]byte(tc.yaml), &cfg)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Common.KeyType)
		})
	}
}
