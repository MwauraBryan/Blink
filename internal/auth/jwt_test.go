package auth

import "testing"

func TestPasswordHash(t *testing.T) {
	hash, err := HashPassword("correct horse")
	if err != nil {
		t.Fatalf("HashPassword returned unexpected error: %v", err)
	}

	if hash == "correct horse" {
		t.Fatal("hash must not equal the plaintext password")
	}

	if !ComparePassword("correct horse", hash) {
		t.Error("expected ComparePassword to return true for correct plaintext, got false")
	}
}
