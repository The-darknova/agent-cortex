//go:build !unix

package harness

import "os"

func fileDevIno(info os.FileInfo) (dev uint64, ino uint64, ok bool) {
	return 0, 0, false
}
