package core

import (
	"crypto/rand"
	"math/big"
)

const (
	StyleAlphabetNumber       = 0
	StyleAlphabet             = 1
	StyleNumber               = 2
	StyleAlphabetNumberSymbol = 3
)

const (
	alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	numbers  = "0123456789"
	symbols  = "?!@#$%&*()-_+=[]{}<>:;,."
)

func randomChoice(pool string) byte {
	value, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	if err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return pool[value.Int64()]
}

func GeneratePassword(length, style int) (string, error) {
	if length < 4 || length > 100 {
		return "", BadRequest("Invalid length.")
	}
	if style < StyleAlphabetNumber || style > StyleAlphabetNumberSymbol {
		return "", BadRequest("Invalid style.")
	}
	pool := alphabet + numbers
	needAlpha, needNumber, needSymbol := style == StyleAlphabetNumber || style == StyleAlphabetNumberSymbol, style == StyleAlphabetNumber || style == StyleAlphabetNumberSymbol, style == StyleAlphabetNumberSymbol
	switch style {
	case StyleAlphabet:
		pool, needAlpha, needNumber = alphabet, false, false
	case StyleNumber:
		pool, needAlpha, needNumber = numbers, false, false
	case StyleAlphabetNumberSymbol:
		pool = pool + pool + pool + pool + symbols
	}
	for {
		out := make([]byte, length)
		hasAlpha, hasNumber, hasSymbol := false, false, false
		for i := range out {
			out[i] = randomChoice(pool)
			hasAlpha = hasAlpha || containsByte(alphabet, out[i])
			hasNumber = hasNumber || containsByte(numbers, out[i])
			hasSymbol = hasSymbol || containsByte(symbols, out[i])
		}
		if needAlpha && !hasAlpha || needNumber && !hasNumber || needSymbol && !hasSymbol {
			continue
		}
		return string(out), nil
	}
}

func containsByte(set string, b byte) bool {
	for i := 0; i < len(set); i++ {
		if set[i] == b {
			return true
		}
	}
	return false
}
