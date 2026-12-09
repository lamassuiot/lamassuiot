package filesystem

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
)

// ErrInvalidName is returned for a key name or reference that is not a plain file name of the storage directory.
var ErrInvalidName = errors.New("key reference is not a file name of the storage directory")

// fileStore is the softkeys.SecretStore of the filesystem engine: one PEM file per key in the storage directory, named
// after the object id (or after the digest, for keys stored before N1). Every operation goes through an os.Root, so no
// reference, symlink included, reaches a file outside the directory. Errors name the file relative to the directory.
type fileStore struct {
	root *os.Root
}

var _ softkeys.SecretStore = (*fileStore)(nil)

func newFileStore(dir string) (*fileStore, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &fileStore{root: root}, nil
}

// Put creates the file with O_EXCL, so an existing key is never overwritten. The reference is the file name, relative
// to the storage directory, so that moving the directory does not break it.
func (s *fileStore) Put(_ context.Context, name string, pem []byte) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(pem)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = s.root.Remove(name) // no truncated key is left behind
		return "", err
	}
	return name, nil
}

func (s *fileStore) Get(_ context.Context, ref string) ([]byte, error) {
	if err := checkName(ref); err != nil {
		return nil, err
	}
	pem, err := s.root.ReadFile(ref)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("key file %s: %w", ref, softkeys.ErrNotFound)
	}
	return pem, err
}

// Delete removes the file. It does not wipe its bytes from the disk (journaling file systems, SSDs): the engine is SL0.
func (s *fileStore) Delete(_ context.Context, ref string) error {
	if err := checkName(ref); err != nil {
		return err
	}
	err := s.root.Remove(ref)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("key file %s: %w", ref, softkeys.ErrNotFound)
	}
	return err
}

// checkName accepts a single, local path element. os.Root already refuses to leave the directory; this also keeps keys
// out of subdirectories and turns "." and the empty name into an error instead of an operation on the directory.
func checkName(name string) error {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return ErrInvalidName
	}
	return nil
}
