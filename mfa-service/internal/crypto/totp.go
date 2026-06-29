package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

type TOTPConfig struct {
	Period int
	Digits int
	Window int
}

func DefaultTOTPConfig() TOTPConfig {
	return TOTPConfig{Period: 30, Digits: 6, Window: 1}
}

func GenerateTOTP(secret string, cfg TOTPConfig) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	T := uint64(time.Now().Unix()) / uint64(cfg.Period)
	return computeOTP(key, T, cfg.Digits)
}

func VerifyTOTP(secret, code string, cfg TOTPConfig) (bool, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return false, err
	}
	T := uint64(time.Now().Unix()) / uint64(cfg.Period)
	for delta := -cfg.Window; delta <= cfg.Window; delta++ {
		expected, err := computeOTP(key, uint64(int64(T)+int64(delta)), cfg.Digits)
		if err != nil {
			return false, err
		}
		if hmac.Equal([]byte(expected), []byte(code)) {
			return true, nil
		}
	}
	return false, nil
}

func decodeSecret(secret string) ([]byte, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("invalid base32 secret: %w", err)
	}
	if len(key) < 16 {
		return nil, fmt.Errorf("secret too short: minimum 16 bytes")
	}
	return key, nil
}

func computeOTP(key []byte, counter uint64, digits int) (string, error) {
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, counter)
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	h := mac.Sum(nil)
	offset := h[len(h)-1] & 0x0F
	code := binary.BigEndian.Uint32(h[offset:offset+4]) & 0x7FFFFFFF
	otp := code % uint32(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, otp), nil
}
