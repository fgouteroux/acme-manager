package utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.example.com.crt")

	require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	require.NoError(t, WriteFileAtomic(path, []byte("new"), 0o600))

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(content))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file must be left behind")
}

func TestWriteFileAtomicKeepsFileOnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.example.com.crt")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))

	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	// a read-only directory makes the temporary file creation fail
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { require.NoError(t, os.Chmod(dir, 0o700)) })

	require.Error(t, WriteFileAtomic(path, []byte("new"), 0o600))

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "old", string(content))
}

func TestPrivateKeyMatchesKeyType(t *testing.T) {
	ec256, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	require.NoError(t, err)
	ec256PEM := certcrypto.PEMEncode(ec256)

	tests := []struct {
		name    string
		keyType string
		want    bool
		wantErr bool
	}{
		{name: "same type", keyType: "ec256", want: true},
		{name: "case insensitive", keyType: "EC256", want: true},
		{name: "other curve", keyType: "ec384", want: false},
		{name: "rsa", keyType: "rsa2048", want: false},
		{name: "empty matches any key", keyType: "", want: true},
		{name: "unknown type", keyType: "ed25519", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PrivateKeyMatchesKeyType(ec256PEM, tt.keyType)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	_, err = PrivateKeyMatchesKeyType([]byte("not a key"), "ec256")
	require.Error(t, err)
}
