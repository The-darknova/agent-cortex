package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	MagicHeader = "CRTXV1"
	SaltSize    = 32
	NonceSize   = 12
	AADSize     = len(MagicHeader) + SaltSize // 38 bytes
	HeaderSize  = AADSize + NonceSize         // 50 bytes

	ArgonTime     uint32 = 3
	ArgonMemoryKB uint32 = 64 * 1024
	ArgonThreads  uint8  = 4
	ArgonKeyLen   uint32 = 32
)

var (
	ErrInvalidEnvelope = errors.New("invalid CRTXV1 envelope")
	ErrDecryptFailed   = errors.New("decryption failed (wrong passphrase or corrupted payload)")
)

// EnvelopeEncrypt encrypts plaintext into the CRTXV1 binary format using Argon2id + AES-256-GCM.
func EnvelopeEncrypt(plaintext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}

	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := argon2.IDKey(passphrase, salt, ArgonTime, ArgonMemoryKB, ArgonThreads, ArgonKeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	aad := make([]byte, AADSize)
	copy(aad[:len(MagicHeader)], MagicHeader)
	copy(aad[len(MagicHeader):], salt)

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, HeaderSize+len(ciphertext))
	out = append(out, aad...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// EnvelopeDecrypt verifies the CRTXV1 header and decrypts ciphertext using Argon2id + AES-256-GCM.
func EnvelopeDecrypt(blob, passphrase []byte) ([]byte, error) {
	if len(blob) < HeaderSize+16 {
		return nil, ErrInvalidEnvelope
	}
	if !bytes.Equal(blob[:len(MagicHeader)], []byte(MagicHeader)) {
		return nil, ErrInvalidEnvelope
	}
	if len(passphrase) == 0 {
		return nil, ErrDecryptFailed
	}

	aad := blob[:AADSize]
	salt := blob[len(MagicHeader):AADSize]
	nonce := blob[AADSize:HeaderSize]
	ciphertext := blob[HeaderSize:]

	key := argon2.IDKey(passphrase, salt, ArgonTime, ArgonMemoryKB, ArgonThreads, ArgonKeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}
