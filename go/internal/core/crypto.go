package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"golang.org/x/crypto/pbkdf2"
)

const (
	AESKeySize    = 32
	AESTagSize    = 16
	AESIVSize     = 12
	PBEKeySize    = 32
	PBEIterations = 1_000_000
)

var b64 = base64.RawURLEncoding

func RandomBytes(n int) []byte {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return buf
}

func GenerateIV() []byte   { return RandomBytes(AESIVSize) }
func GenerateSalt() []byte { return RandomBytes(32) }
func GenerateKey() []byte  { return RandomBytes(AESKeySize) }

func Encrypt(plain, key, iv []byte) ([]byte, error) {
	if len(key) != AESKeySize {
		return nil, BadRequest("invalid AES key length: %d", len(key))
	}
	if len(iv) != AESIVSize {
		return nil, BadRequest("invalid AES IV length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, BadRequest("%v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, BadRequest("%v", err)
	}
	// Go's Seal output is ciphertext || tag, the reference on-disk layout.
	return gcm.Seal(nil, iv, plain, nil), nil
}

func Decrypt(cdata, key, iv []byte) ([]byte, error) {
	if len(cdata) < AESTagSize {
		return nil, BadRequest("ciphertext too short")
	}
	if len(key) != AESKeySize {
		return nil, BadRequest("invalid AES key length: %d", len(key))
	}
	if len(iv) != AESIVSize {
		return nil, BadRequest("invalid AES IV length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, BadRequest("%v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, BadRequest("%v", err)
	}
	plain, err := gcm.Open(nil, iv, cdata, nil)
	if err != nil {
		return nil, NewError(CodeBadPassword, "decryption failed")
	}
	return plain, nil
}

func DerivePBEKey(password string, salt []byte, iterations int) []byte {
	return pbkdf2.Key([]byte(password), salt, iterations, PBEKeySize, sha256.New)
}

func SHA256(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func HMACSHA256(message, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

func HexLower(data []byte) string { return hex.EncodeToString(data) }

func B64(data []byte) string { return b64.EncodeToString(data) }

func B64Decode(value string) ([]byte, error) {
	out, err := b64.DecodeString(value)
	if err != nil {
		return nil, BadRequest("invalid base64url: %v", err)
	}
	return out, nil
}
