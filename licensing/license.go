// Package licensing is the single implementation of the Obsydia licence
// format and update tokens. Format v3 signs the exact payload bytes with a
// hybrid ECDSA P-384 + ML-DSA-65 key; v1 and v2 licences (P-256) are rejected.
package licensing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const FormatLicenceV3 = "obsydia-licence-v3"

// License is the signed payload of a licence.
type License struct {
	TenantID       string   `json:"tenant_id"`
	Tier           string   `json:"tier"`
	NodeCount      int      `json:"node_count"`
	IssuedAt       int64    `json:"issued_at"`
	ExpiresAt      int64    `json:"expires_at"`
	Features       []string `json:"features"`
	Mode           string   `json:"mode,omitempty"`
	BridgeEndpoint string   `json:"bridge_endpoint,omitempty"`
}

// File is the licence file as stored and sent: the payload bytes exactly as
// signed, and both signatures. Embed it in a request struct to receive a
// licence next to other fields.
type File struct {
	Format  string `json:"format"`
	Alg     string `json:"alg"`
	KID     string `json:"kid"`
	Payload []byte `json:"payload"`
	SigEC   []byte `json:"sig_ec"`
	SigPQ   []byte `json:"sig_pq"`
}

// SignedLicense is a parsed licence: the decoded payload and its file.
type SignedLicense struct {
	License
	File File `json:"-"`
}

const (
	ModeSelfhosted = "selfhosted"
	ModeHosted     = "hosted"
)

var (
	ErrInvalidSignature = errors.New("invalid signature")
	ErrMalformed        = errors.New("malformed licence")
	ErrLegacyFormat     = errors.New("licence format v1/v2 is no longer accepted; request a new licence")
	ErrUnsupportedAlg   = errors.New("unsupported licence algorithm")
	ErrUnknownKey       = errors.New("licence signed by an unknown key")
)

// Issue signs lic with key. IssuedAt is set to now.
func Issue(key *PrivateKey, lic License, now time.Time) (*SignedLicense, error) {
	lic.IssuedAt = now.Unix()
	payload, err := json.Marshal(lic)
	if err != nil {
		return nil, fmt.Errorf("marshal licence: %w", err)
	}
	sigEC, sigPQ, err := key.sign(domainLicence, payload)
	if err != nil {
		return nil, fmt.Errorf("sign licence: %w", err)
	}
	return &SignedLicense{License: lic, File: File{
		Format: FormatLicenceV3, Alg: AlgHybrid, KID: key.pub.kid,
		Payload: payload, SigEC: sigEC, SigPQ: sigPQ,
	}}, nil
}

// Bytes is the licence file content.
func (sl *SignedLicense) Bytes() ([]byte, error) {
	return json.MarshalIndent(sl.File, "", "  ")
}

// Digest identifies this exact licence (both signatures); the SaaS uses it to
// detect a superseded licence.
func (sl *SignedLicense) Digest() string {
	h := sha256.New()
	h.Write(sl.File.SigEC)
	h.Write(sl.File.SigPQ)
	return hex.EncodeToString(h.Sum(nil))
}

// Parse reads a licence file without verifying it.
func Parse(data []byte) (*SignedLicense, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, ok := probe["signature"]; ok {
		return nil, ErrLegacyFormat
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return FromFile(f)
}

// FromFile decodes a received licence file without verifying it.
func FromFile(f File) (*SignedLicense, error) {
	if f.Format == "" {
		return nil, ErrLegacyFormat
	}
	if f.Format != FormatLicenceV3 {
		return nil, fmt.Errorf("%w: format %q", ErrMalformed, f.Format)
	}
	if f.Alg != AlgHybrid {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlg, f.Alg)
	}
	if f.KID == "" || len(f.Payload) == 0 || len(f.SigEC) == 0 || len(f.SigPQ) == 0 {
		return nil, fmt.Errorf("%w: missing kid, payload or signature", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(f.Payload))
	dec.DisallowUnknownFields()
	var lic License
	if err := dec.Decode(&lic); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	if lic.TenantID == "" || lic.Tier == "" || lic.ExpiresAt == 0 {
		return nil, fmt.Errorf("%w: missing tenant, tier or expiry", ErrMalformed)
	}
	return &SignedLicense{License: lic, File: f}, nil
}

// VerifySignature checks both signatures with the key the licence names.
// Expiry is a state, not an error: use StateAt.
func VerifySignature(keys Keyring, sl *SignedLicense) error {
	if sl == nil {
		return ErrMalformed
	}
	pub := keys.find(sl.File.KID)
	if pub == nil {
		return ErrUnknownKey
	}
	return pub.verify(domainLicence, sl.File.Payload, sl.File.SigEC, sl.File.SigPQ)
}

// Load parses, verifies and returns the state at now. A bad or unverifiable
// licence returns StateInvalid and an error.
func Load(keys Keyring, data []byte, now time.Time) (*SignedLicense, State, error) {
	sl, err := Parse(data)
	if err != nil {
		return nil, StateInvalid, err
	}
	return check(keys, sl, now)
}

// LoadFile is Load for a licence received as a File.
func LoadFile(keys Keyring, f File, now time.Time) (*SignedLicense, State, error) {
	sl, err := FromFile(f)
	if err != nil {
		return nil, StateInvalid, err
	}
	return check(keys, sl, now)
}

func check(keys Keyring, sl *SignedLicense, now time.Time) (*SignedLicense, State, error) {
	if err := VerifySignature(keys, sl); err != nil {
		return sl, StateInvalid, err
	}
	return sl, sl.StateAt(now), nil
}
