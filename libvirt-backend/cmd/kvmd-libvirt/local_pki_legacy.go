//go:build !go1.27

package main

import (
	"errors"
	"os"
	"path/filepath"
)

func resolveLocalPKI(root, host, extraBind string, cert, key, profile, extraCert, extraKey *string) error {
	for _, name := range []string{"pki.initialized", "pki", "pki.restore", "pki.root-fence"} {
		if _, err := os.Lstat(filepath.Join(root, "private", name)); !os.IsNotExist(err) {
			return errors.New("initialized project PKI requires Go 1.27 or later")
		}
	}
	return nil
}

func currentLocalPKIStatus(root string) (managed, due, caChange bool, err error) {
	return false, false, false, errors.New("post-quantum PKI requires Go 1.27 or later")
}

func renewOwnedLocalPKI(root string) (bool, error) {
	return false, errors.New("post-quantum PKI requires Go 1.27 or later")
}

func prepareLocalExternalRenewal(root string) (string, error) {
	return "", errors.New("post-quantum PKI requires Go 1.27 or later")
}

func prepareLocalRootRollover(root string) error {
	return errors.New("post-quantum PKI requires Go 1.27 or later")
}
