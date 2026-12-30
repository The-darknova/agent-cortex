package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

const (
	KeyringService = "agent-cortex"
	KeyringAccount = "vault-master-key"
)

var (
	// ErrAuthDenied indicates vault passphrase resolution or authentication failed (exit code 3).
	ErrAuthDenied = errors.New("vault authentication denied")
	// ErrNoPassphrase indicates no passphrase was provided via env, keyring, or TTY.
	ErrNoPassphrase = fmt.Errorf("%w: no passphrase available", ErrAuthDenied)
)

// Keyring abstracts OS secret storage for unit testing.
type Keyring interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

// OSKeyring delegates to github.com/zalando/go-keyring.
type OSKeyring struct{}

func (OSKeyring) Get(service, account string) (string, error) {
	return keyring.Get(service, account)
}

func (OSKeyring) Set(service, account, value string) error {
	return keyring.Set(service, account, value)
}

func (OSKeyring) Delete(service, account string) error {
	return keyring.Delete(service, account)
}

// TTYPrompt abstracts reading no-echo passphrases from /dev/tty.
type TTYPrompt interface {
	ReadPassphrase(prompt string) ([]byte, error)
}

// DevTTYPrompt opens /dev/tty directly so stdin redirection never collides with passphrase prompts.
type DevTTYPrompt struct{}

func (DevTTYPrompt) ReadPassphrase(prompt string) ([]byte, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/tty: %w", err)
	}
	defer func() { _ = f.Close() }()

	fd := int(f.Fd())
	oldState, stateErr := term.GetState(fd)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	defer func() {
		close(doneCh)
		signal.Stop(sigCh)
	}()
	if stateErr == nil {
		go func() {
			select {
			case <-sigCh:
				_ = term.Restore(fd, oldState)
			case <-doneCh:
			}
		}()
	}

	_, _ = fmt.Fprint(f, prompt)
	pw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(f)
	if err != nil {
		return nil, err
	}
	return pw, nil
}

// PassphraseOptions configures shared passphrase resolution for vault.enc and encrypt_remote_db.
type PassphraseOptions struct {
	UnlockMethod     string
	Creating         bool
	CreateIfMissing  bool
	AllowInteractive bool
	Keyring          Keyring
	TTY              TTYPrompt
	WarnWriter       io.Writer
}

// DefaultPassphraseOptions returns production defaults for interactive CLI commands.
func DefaultPassphraseOptions(unlockMethod string) PassphraseOptions {
	return PassphraseOptions{
		UnlockMethod:     unlockMethod,
		AllowInteractive: true,
		Keyring:          OSKeyring{},
		TTY:              DevTTYPrompt{},
	}
}

// ResolvePassphrase resolves the shared vault passphrase following docs/SPEC.md §3.3 order:
// 1. CORTEX_PASSPHRASE env var
// 2. If unlock_method == "os_keyring": OS Keyring (falling back to /dev/tty if missing/unavailable)
// 3. If unlock_method == "passphrase": /dev/tty prompt
// 4. On initial setup (Creating=true): prompt /dev/tty with confirmation (never auto-generate random key)
// 5. Return ErrAuthDenied if no source is available.
func ResolvePassphrase(opts PassphraseOptions) (pw []byte, fromTTY bool, err error) {
	if env := os.Getenv("CORTEX_PASSPHRASE"); env != "" {
		return []byte(env), false, nil
	}

	warnW := opts.WarnWriter
	if warnW == nil {
		warnW = os.Stderr
	}

	// Only reuse OS keyring automatically when unlocking an existing vault.
	// On initial creation (Creating=true), prompt and confirm so a stale keyring entry is not silently reused.
	if !opts.Creating && opts.UnlockMethod == "os_keyring" && opts.Keyring != nil {
		secret, kerr := opts.Keyring.Get(KeyringService, KeyringAccount)
		if kerr == nil && secret != "" {
			return []byte(secret), false, nil
		}
		if kerr != nil && !errors.Is(kerr, keyring.ErrNotFound) {
			_, _ = fmt.Fprintf(warnW, "warning: OS keyring lookup failed: %v\n", kerr)
		}
	}

	if !opts.AllowInteractive || opts.TTY == nil {
		return nil, false, ErrNoPassphrase
	}

	if opts.Creating {
		p1, perr := opts.TTY.ReadPassphrase("New shared vault passphrase: ")
		if perr != nil || len(p1) == 0 {
			clear(p1)
			return nil, true, ErrNoPassphrase
		}
		p2, cerr := opts.TTY.ReadPassphrase("Confirm shared vault passphrase: ")
		if cerr != nil || len(p2) == 0 {
			clear(p1)
			clear(p2)
			return nil, true, ErrNoPassphrase
		}
		match := bytes.Equal(p1, p2)
		clear(p2)
		if !match {
			clear(p1)
			return nil, true, fmt.Errorf("%w: passphrases do not match", ErrAuthDenied)
		}
		if opts.UnlockMethod == "os_keyring" && opts.Keyring != nil {
			if kerr := opts.Keyring.Set(KeyringService, KeyringAccount, string(p1)); kerr != nil {
				_, _ = fmt.Fprintf(warnW, "warning: failed to save vault passphrase to OS keyring: %v\n", kerr)
			}
		}
		return p1, true, nil
	}

	p, perr := opts.TTY.ReadPassphrase("Vault passphrase: ")
	if perr != nil || len(p) == 0 {
		clear(p)
		return nil, true, ErrNoPassphrase
	}
	return p, true, nil
}

// ResolveNewPassphrase prompts twice via /dev/tty (with confirmation) for a new vault passphrase.
func ResolveNewPassphrase(tty TTYPrompt) ([]byte, error) {
	if tty == nil {
		return nil, ErrNoPassphrase
	}
	p1, perr := tty.ReadPassphrase("New shared vault passphrase: ")
	if perr != nil || len(p1) == 0 {
		clear(p1)
		return nil, ErrNoPassphrase
	}
	p2, cerr := tty.ReadPassphrase("Confirm shared vault passphrase: ")
	if cerr != nil || len(p2) == 0 {
		clear(p1)
		clear(p2)
		return nil, ErrNoPassphrase
	}
	match := bytes.Equal(p1, p2)
	clear(p2)
	if !match {
		clear(p1)
		return nil, fmt.Errorf("%w: passphrases do not match", ErrAuthDenied)
	}
	return p1, nil
}

// ResolvePassphraseSilent resolves a passphrase from CORTEX_PASSPHRASE or OS Keyring only,
// never opening /dev/tty.
func ResolvePassphraseSilent(unlockMethod string, kr Keyring) ([]byte, error) {
	pw, _, err := ResolvePassphrase(PassphraseOptions{
		UnlockMethod:     unlockMethod,
		AllowInteractive: false,
		Keyring:          kr,
	})
	return pw, err
}
