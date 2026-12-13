package auth

import (
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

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

func TestCompare(t *testing.T) {
	hash, _ := HashPassword("Secret")

	tests := []struct {
		name     string
		hash     string
		password string
		wantErr  error
	}{

		{"wrong password", hash, "wrong", bcrypt.ErrMismatchedHashAndPassword},

		{"empty password", hash, "", bcrypt.ErrMismatchedHashAndPassword},

		{"garbage hash", "not-a-hash", "secret", bcrypt.ErrHashTooShort},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := bcrypt.CompareHashAndPassword([]byte(tc.hash), []byte(tc.password))

			if err == nil {
				t.Errorf("expected an error for case %q but got nil (comparison succeeded)", tc.name)
				return
			}

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("wrong error: got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func setJWT(t *testing.T, key []byte) {
	t.Helper()
	old := jwtKey
	jwtKey = key
	t.Cleanup(func() {
		jwtKey = old
	})
}

// checks if jwt is empty
// creates token with HS256, userID, fullName, role, expiration
func TestGenerateJWTToken_Missing(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{"nil key", nil},
		{"empty key", []byte{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setJWT(t, tc.key)

			token, err := GenerateJWTToken("1", "Jane", "admin")
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if token != "" {
				t.Errorf("expected empty token, got %q", token)
			}
		})
	}
}

func TestGenerateJWTToken_Success(t *testing.T) {

}
