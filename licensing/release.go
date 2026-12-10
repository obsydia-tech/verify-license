package licensing

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Release entries: every service in a release manifest is signed on its own,
// over its name, version and SHA-256, so the update server can leave out the
// services a tier does not have without breaking a signature. Release keys
// are separate from licence keys.

const domainRelease = "obsydia-release-v1"

var ErrUnsignedRelease = errors.New("release entry is not signed by a trusted release key")

// ReleaseSignature is the part of a manifest entry that signs it. The
// signatures are standard base64.
type ReleaseSignature struct {
	Alg   string `json:"alg"`
	KID   string `json:"kid"`
	SigEC string `json:"sig_ec"`
	SigPQ string `json:"sig_pq"`
}

func releasePayload(service, version, sha256 string) ([]byte, error) {
	for _, f := range []string{service, version, sha256} {
		if f == "" || strings.ContainsAny(f, "\n\r") {
			return nil, errors.New("release entry needs a service, a version and a sha256 on one line each")
		}
	}
	return []byte(service + "\n" + version + "\n" + sha256), nil
}

// SignRelease signs one manifest entry.
func SignRelease(key *PrivateKey, service, version, sha256 string) (ReleaseSignature, error) {
	payload, err := releasePayload(service, version, sha256)
	if err != nil {
		return ReleaseSignature{}, err
	}
	sigEC, sigPQ, err := key.sign(domainRelease, payload)
	if err != nil {
		return ReleaseSignature{}, err
	}
	return ReleaseSignature{
		Alg:   AlgHybrid,
		KID:   key.pub.kid,
		SigEC: base64.StdEncoding.EncodeToString(sigEC),
		SigPQ: base64.StdEncoding.EncodeToString(sigPQ),
	}, nil
}

// VerifyRelease checks that a trusted release key signed the entry. Both
// signatures must verify.
func VerifyRelease(keys Keyring, service, version, sha256 string, s ReleaseSignature) error {
	payload, err := releasePayload(service, version, sha256)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsignedRelease, err)
	}
	if s.Alg != AlgHybrid {
		return ErrUnsignedRelease
	}
	pub := keys.find(s.KID)
	if pub == nil {
		return fmt.Errorf("%w: unknown key %q", ErrUnsignedRelease, s.KID)
	}
	sigEC, err1 := base64.StdEncoding.DecodeString(s.SigEC)
	sigPQ, err2 := base64.StdEncoding.DecodeString(s.SigPQ)
	if err1 != nil || err2 != nil {
		return ErrUnsignedRelease
	}
	if pub.verify(domainRelease, payload, sigEC, sigPQ) != nil {
		return ErrUnsignedRelease
	}
	return nil
}
