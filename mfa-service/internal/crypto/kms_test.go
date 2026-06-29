package crypto

import (
	"bytes"
	"testing"
)

func TestLocalKMSRoundTrip(t *testing.T) {
	kms, err := NewLocalKMS("12345678901234567890123456789012")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("JBSWY3DPEHPK3PXP")
	encrypted, err := kms.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	decrypted, err := kms.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("plaintext mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestLocalKMSDifferentCiphertexts(t *testing.T) {
	kms, _ := NewLocalKMS("12345678901234567890123456789012")
	plaintext := []byte("secret")
	c1, _ := kms.Encrypt(plaintext)
	c2, _ := kms.Encrypt(plaintext)
	if c1 == c2 {
		t.Error("two encryptions produced identical ciphertext (nonce reuse!)")
	}
}
