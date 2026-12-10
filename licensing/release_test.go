package licensing

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestReleaseSignature(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("ab", 32)
	sig, err := SignRelease(key, "bridge", "1.6.0", sum)
	if err != nil {
		t.Fatal(err)
	}
	keys := Keyring{key.Public()}
	if err := VerifyRelease(keys, "bridge", "1.6.0", sum, sig); err != nil {
		t.Fatalf("own signature refused: %v", err)
	}
	refused := map[string]error{
		"other service":  VerifyRelease(keys, "keys-data", "1.6.0", sum, sig),
		"other version":  VerifyRelease(keys, "bridge", "1.6.1", sum, sig),
		"other sha256":   VerifyRelease(keys, "bridge", "1.6.0", "cd"+sum[2:], sig),
		"unknown key":    VerifyRelease(Keyring{other.Public()}, "bridge", "1.6.0", sum, sig),
		"no signature":   VerifyRelease(keys, "bridge", "1.6.0", sum, ReleaseSignature{}),
		"no ML-DSA half": VerifyRelease(keys, "bridge", "1.6.0", sum, ReleaseSignature{Alg: sig.Alg, KID: sig.KID, SigEC: sig.SigEC}),
		"no ECDSA half":  VerifyRelease(keys, "bridge", "1.6.0", sum, ReleaseSignature{Alg: sig.Alg, KID: sig.KID, SigPQ: sig.SigPQ}),
		"other alg":      VerifyRelease(keys, "bridge", "1.6.0", sum, ReleaseSignature{Alg: "ed25519", KID: sig.KID, SigEC: sig.SigEC, SigPQ: sig.SigPQ}),
		"line break":     VerifyRelease(keys, "bridge\n1.6.0", "x", sum, sig),
	}
	for name, err := range refused {
		if !errors.Is(err, ErrUnsignedRelease) {
			t.Errorf("%s: %v", name, err)
		}
	}
	sigEC, _ := base64.StdEncoding.DecodeString(sig.SigEC)
	sigPQ, _ := base64.StdEncoding.DecodeString(sig.SigPQ)
	if key.Public().verify(domainLicence, []byte("bridge\n1.6.0\n"+sum), sigEC, sigPQ) == nil {
		t.Error("a release signature verified as a licence signature")
	}
}
