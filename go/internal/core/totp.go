package core

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func ParseOTPAuthURI(uri string) (*TotpData, error) {
	parsed, err := url.Parse(uri)
	if err != nil || !strings.EqualFold(parsed.Scheme, "otpauth") {
		return nil, BadRequest("Not an otpauth URI: %s", uri)
	}
	query := parsed.Query()
	secret := strings.TrimSpace(query.Get("secret"))
	if secret == "" {
		return nil, BadRequest("Missing secret in otpauth URI")
	}
	issuer := query.Get("issuer")
	algorithm := strings.ToUpper(query.Get("algorithm"))
	if algorithm == "" {
		algorithm = "SHA1"
	}
	digits := 6
	if value := query.Get("digits"); value != "" {
		if _, err := fmt.Sscanf(value, "%d", &digits); err != nil {
			digits = 6
		}
	}
	period := 30
	if value := query.Get("period"); value != "" {
		if _, err := fmt.Sscanf(value, "%d", &period); err != nil {
			period = 30
		}
	}
	label := strings.TrimPrefix(parsed.Path, "/")
	if decoded, err := url.PathUnescape(label); err == nil {
		label = decoded
	}
	labelIssuer, username := "", strings.TrimSpace(label)
	if before, after, ok := strings.Cut(label, ":"); ok {
		labelIssuer, username = strings.TrimSpace(before), strings.TrimSpace(after)
	}
	if issuer == "" {
		issuer = labelIssuer
	}
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	return &TotpData{Secret: &secret, Issuer: &issuer, Username: &username, Algorithm: &algorithm, Digits: digits, Period: period}, nil
}

func GetTOTP(data *TotpData) (string, error) { return GetTOTPAt(data, time.Now().Unix()) }

func GetTOTPAt(data *TotpData, unixSeconds int64) (string, error) {
	if data == nil || data.Secret == nil {
		return "", BadRequest("TOTP secret is missing.")
	}
	period := data.Period
	if period <= 0 {
		period = 30
	}
	digits := data.Digits
	if digits < 1 {
		digits = 1
	}
	if digits > 9 {
		digits = 9
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.ReplaceAll(*data.Secret, " ", "")))
	if err != nil {
		return "", BadRequest("Invalid base32 secret: %v", err)
	}
	counter := uint64(max(unixSeconds, 0) / int64(period))
	message := []byte{byte(counter >> 56), byte(counter >> 48), byte(counter >> 40), byte(counter >> 32), byte(counter >> 24), byte(counter >> 16), byte(counter >> 8), byte(counter)}
	var hash []byte
	switch strings.ToUpper(valueOr(data.Algorithm, "SHA1")) {
	case "SHA256":
		mac := hmac.New(sha256.New, key)
		mac.Write(message)
		hash = mac.Sum(nil)
	case "SHA512":
		mac := hmac.New(sha512.New, key)
		mac.Write(message)
		hash = mac.Sum(nil)
	default:
		mac := hmac.New(sha1.New, key)
		mac.Write(message)
		hash = mac.Sum(nil)
	}
	offset := int(hash[len(hash)-1] & 0x0f)
	if offset+3 >= len(hash) {
		return "", BadRequest("TOTP offset out of range")
	}
	code := (uint32(hash[offset]&0x7f) << 24) | (uint32(hash[offset+1]) << 16) | (uint32(hash[offset+2]) << 8) | uint32(hash[offset+3])
	modulus := uint32(1)
	for i := 0; i < digits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%modulus), nil
}

func valueOr(value *string, fallback string) string {
	if value == nil || *value == "" {
		return fallback
	}
	return *value
}
