package utils

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/go-acme/lego/v5/certcrypto"
)

// WriteFileAtomic writes data to a temporary file in the same directory and
// renames it over path, so a reader (a proxy reload for instance) sees either
// the previous content or the new one, never a partially written file.
func WriteFileAtomic(path string, data []byte, perm fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			if rmErr := os.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
				err = errors.Join(err, rmErr)
			}
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Chmod(perm); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// PrivateKeyMatchesKeyType reports whether a PEM private key has the given
// key type (ec256, ec384, rsa2048...). An empty key type matches any key.
func PrivateKeyMatchesKeyType(keyPEM []byte, keyType string) (bool, error) {
	if keyType == "" {
		return true, nil
	}
	want, err := GetKeyType(keyType)
	if err != nil {
		return false, err
	}

	key, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return false, err
	}

	got, err := certcrypto.GetKeyType(key)
	if err != nil {
		return false, err
	}

	return got == want, nil
}
