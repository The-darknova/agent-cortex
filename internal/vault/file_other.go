//go:build !unix

package vault

import "os"

// OpenNoFollowRead opens path read-only.
func OpenNoFollowRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

// OpenNoFollowAppend opens or creates path for append.
func OpenNoFollowAppend(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, mode)
}

// TryFileLock is a no-op lock fallback on non-Unix platforms.
func TryFileLock(lockPath string) (func(), error) {
	return func() {}, nil
}
