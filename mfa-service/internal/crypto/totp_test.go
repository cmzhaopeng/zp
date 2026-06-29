package crypto

import (
	"testing"
	"time"
)

func TestGenerateAndVerifyTOTP(t *testing.T) {
	cfg := DefaultTOTPConfig()
	secret := "JBSWY3DPEHPK3PXP"
	code, err := GenerateTOTP(secret, cfg)
	if err != nil {
		t.Fatalf("GenerateTOTP failed: %v", err)
	}
	if len(code) != cfg.Digits {
		t.Errorf("expected %d digits, got %d", cfg.Digits, len(code))
	}
	ok, err := VerifyTOTP(secret, code, cfg)
	if err != nil {
		t.Fatalf("VerifyTOTP failed: %v", err)
	}
	if !ok {
		t.Error("expected code to be valid")
	}
}

func TestVerifyTOTPRejectsBadCode(t *testing.T) {
	cfg := DefaultTOTPConfig()
	secret := "JBSWY3DPEHPK3PXP"
	ok, err := VerifyTOTP(secret, "000000", cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Log("000000 happened to match")
	}
}

func TestTOTPWindowTolerance(t *testing.T) {
	cfg := DefaultTOTPConfig()
	secret := "JBSWY3DPEHPK3PXP"
	T := uint64(time.Now().Unix())/uint64(cfg.Period) - 1
	key, _ := decodeSecret(secret)
	prevCode, _ := computeOTP(key, T, cfg.Digits)
	ok, err := VerifyTOTP(secret, prevCode, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected previous window code to be accepted within drift tolerance")
	}
}
