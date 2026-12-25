package vault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Clipboard abstracts reading a secret once from the system clipboard and clearing it immediately.
type Clipboard interface {
	ReadAndClear() (string, error)
}

// SystemClipboard supports Wayland (wl-paste / wl-copy --clear) and X11 (xclip / xsel).
type SystemClipboard struct{}

func (SystemClipboard) ReadAndClear() (string, error) {
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if _, err := exec.LookPath("wl-paste"); err == nil {
			out, err := exec.Command("wl-paste", "--no-newline").Output()
			if err != nil {
				return "", fmt.Errorf("wl-paste: %w", err)
			}
			if _, cerr := exec.LookPath("wl-copy"); cerr == nil {
				_ = exec.Command("wl-copy", "--clear").Run()
			}
			return strings.TrimRight(string(out), "\r\n"), nil
		}
	}

	if os.Getenv("DISPLAY") != "" {
		if _, err := exec.LookPath("xclip"); err == nil {
			out, err := exec.Command("xclip", "-o", "-selection", "clipboard").Output()
			if err != nil {
				return "", fmt.Errorf("xclip: %w", err)
			}
			clearCmd := exec.Command("xclip", "-i", "-selection", "clipboard")
			clearCmd.Stdin = bytes.NewReader(nil)
			_ = clearCmd.Run()
			return strings.TrimRight(string(out), "\r\n"), nil
		}
		if _, err := exec.LookPath("xsel"); err == nil {
			out, err := exec.Command("xsel", "--clipboard", "--output").Output()
			if err != nil {
				return "", fmt.Errorf("xsel: %w", err)
			}
			_ = exec.Command("xsel", "--clipboard", "--clear").Run()
			return strings.TrimRight(string(out), "\r\n"), nil
		}
	}

	return "", errors.New("no supported clipboard utility available (tried wl-paste, xclip, xsel)")
}
