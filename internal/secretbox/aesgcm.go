package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

const envelopeVersion byte = 1

func Seal(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil { return nil, err }
	aead, err := cipher.NewGCM(block)
	if err != nil { return nil, err }
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil { return nil, err }
	out := make([]byte, 1, 1+len(nonce)+len(plaintext)+aead.Overhead())
	out[0] = envelopeVersion
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, []byte{envelopeVersion})
	return out, nil
}

func Open(key, envelope []byte) ([]byte, error) {
	if len(key) != 32 { return nil, errors.New("AES-256-GCM requires a 32-byte key") }
	if len(envelope) < 1 || envelope[0] != envelopeVersion {
		return nil, errors.New("unsupported or malformed encrypted credential envelope")
	}
	block, err := aes.NewCipher(key)
	if err != nil { return nil, err }
	aead, err := cipher.NewGCM(block)
	if err != nil { return nil, err }
	if len(envelope) < 1+aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("malformed encrypted credential envelope")
	}
	nonce := envelope[1:1+aead.NonceSize()]
	ciphertext := envelope[1+aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte{envelopeVersion})
	if err != nil { return nil, errors.New("unable to decrypt credential") }
	return plain, nil
}
