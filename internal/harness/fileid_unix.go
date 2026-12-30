//go:build unix

package harness

import (
	"os"
	"syscall"
)

func fileDevIno(info os.FileInfo) (dev uint64, ino uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), true
}
