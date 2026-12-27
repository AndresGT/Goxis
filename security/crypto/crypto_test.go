package crypto

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestPasswordHashersRoundTrip(t *testing.T) {
	for algorithm, hash := range map[Algorithm]func(string) (string, error){
		AlgorithmArgon2id: HashWithArgon2id, AlgorithmBcrypt: HashWithBcrypt,
		AlgorithmScrypt: HashWithScrypt, AlgorithmPBKDF2: HashWithPBKDF2,
	} {
		t.Run(string(algorithm), func(t *testing.T) {
			t.Parallel()
			// Longer than bcrypt's 72-byte input. Only the last byte differs.
			password := strings.Repeat("ñ", 50) + "a"
			encoded, err := hash(password)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := DetectAlgorithm(encoded); err != nil || got != algorithm {
				t.Fatalf("detected %q, %v", got, err)
			}
			if ok, err := VerifyPassword(password, encoded); !ok || err != nil {
				t.Fatalf("correct password: %v, %v", ok, err)
			}
			if ok, err := VerifyPassword(password[:len(password)-1]+"b", encoded); ok || err != nil {
				t.Fatalf("wrong password: %v, %v", ok, err)
			}
			if again, _ := hash(password); again == encoded {
				t.Fatal("salt was reused")
			}
			if NeedsUpgrade(encoded) != (algorithm != AlgorithmArgon2id) {
				t.Fatal("NeedsUpgrade does not match the default algorithm")
			}
			if _, err := hash(strings.Repeat("x", 1025)); !errors.Is(err, ErrPasswordTooLong) {
				t.Fatalf("long password: %v", err)
			}
		})
	}
	for _, invalid := range []string{"", "plain", "$", "$md5$x$y", "$argon2id$", "$2a$12$short"} {
		if ok, err := VerifyPassword("x", invalid); ok || err == nil {
			t.Errorf("accepted stored hash %q", invalid)
		}
	}
}

func TestAESEncryption(t *testing.T) {
	key, err := GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	encrypter, err := NewAESEncrypter(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"", "secreto ñ"} {
		sealed, err := encrypter.EncryptString(plain)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := encrypter.DecryptString(sealed); err != nil || got != plain {
			t.Fatalf("round trip: %q, %v", got, err)
		}
		if again, _ := encrypter.EncryptString(plain); again == sealed {
			t.Fatal("nonce was reused")
		}
		for i := range sealed {
			// Change one full character, avoiding the final one's unused bits.
			if i == len(sealed)-1 {
				break
			}
			replacement := "A"
			if sealed[i] == 'A' {
				replacement = "B"
			}
			if _, err := encrypter.DecryptString(sealed[:i] + replacement + sealed[i+1:]); err == nil {
				t.Fatalf("accepted a change at position %d", i)
			}
		}
	}
	sealed, _ := EncryptWithKey("x", key)
	other, _ := GenerateEncryptionKey()
	if _, err := DecryptWithKey(sealed, other); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := NewAESEncrypter(key[:16]); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("short key: %v", err)
	}
	if _, err := encrypter.Decrypt("AAAA"); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("short ciphertext: %v", err)
	}
}

func TestRandomGenerators(t *testing.T) {
	for name, tc := range map[string]struct {
		generate func() (string, error)
		pattern  string
	}{
		"string":  {func() (string, error) { return RandomString(40) }, `^[A-Za-z0-9]{40}$`},
		"hex":     {func() (string, error) { return RandomHex(16) }, `^[0-9a-f]{32}$`},
		"uuid":    {GenerateUUID, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`},
		"api key": {func() (string, error) { return GenerateAPIKey("Shop1") }, `^shop1_[0-9a-f]{64}$`},
		"otp":     {func() (string, error) { return GenerateOTP(12) }, `^[0-9]{12}$`},
	} {
		a, err := tc.generate()
		if err != nil || !regexp.MustCompile(tc.pattern).MatchString(a) {
			t.Errorf("%s: %q, %v", name, a, err)
		}
		if b, _ := tc.generate(); a == b {
			t.Errorf("%s repeated %q", name, a)
		}
	}
	if _, err := RandomBytes(0); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("zero length: %v", err)
	}
	if _, err := GenerateAPIKey("a_b"); !errors.Is(err, ErrInvalidPrefix) {
		t.Errorf("invalid prefix: %v", err)
	}
}
