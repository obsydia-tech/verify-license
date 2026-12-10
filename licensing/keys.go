package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// AlgHybrid is the only signature algorithm of licence format v3 and update
// tokens v3: ECDSA P-384 with SHA-384 and ML-DSA-65 (FIPS 204) over the same
// message. Both signatures must verify.
const AlgHybrid = "ecdsa-p384-sha384+ml-dsa-65"

const (
	pemECPrivate   = "EC PRIVATE KEY"
	pemMLDSASeed   = "ML-DSA-65 SEED"
	pemECPublic    = "PUBLIC KEY"
	pemMLDSAPublic = "ML-DSA-65 PUBLIC KEY"
)

// PrivateKey is a hybrid signing key: a P-384 ECDSA key and an ML-DSA-65 key.
type PrivateKey struct {
	ec  *ecdsa.PrivateKey
	pq  *mldsa.PrivateKey
	pub *PublicKey
}

// PublicKey is a hybrid verification key. KID identifies it in licences and
// tokens: the first 8 bytes of SHA-256 over the PKIX DER of the P-384 key
// followed by the ML-DSA-65 public key encoding, hex encoded.
type PublicKey struct {
	ec  *ecdsa.PublicKey
	pq  *mldsa.PublicKey
	kid string
}

// Keyring is the set of trusted public keys; a licence or token names its key
// by KID.
type Keyring []*PublicKey

func (p *PublicKey) KID() string { return p.kid }

func (k *PrivateKey) Public() *PublicKey { return k.pub }

func (kr Keyring) find(kid string) *PublicKey {
	for _, p := range kr {
		if p != nil && p.kid == kid {
			return p
		}
	}
	return nil
}

// GenerateKey creates a new hybrid signing key.
func GenerateKey() (*PrivateKey, error) {
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-384 key: %w", err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	return newPrivateKey(ec, pq)
}

func newPrivateKey(ec *ecdsa.PrivateKey, pq *mldsa.PrivateKey) (*PrivateKey, error) {
	pub, err := newPublicKey(&ec.PublicKey, pq.PublicKey())
	if err != nil {
		return nil, err
	}
	return &PrivateKey{ec: ec, pq: pq, pub: pub}, nil
}

func newPublicKey(ec *ecdsa.PublicKey, pq *mldsa.PublicKey) (*PublicKey, error) {
	if ec == nil || ec.Curve != elliptic.P384() {
		return nil, errors.New("ECDSA key is not P-384")
	}
	if pq == nil || pq.Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("ML-DSA key is not ML-DSA-65")
	}
	der, err := x509.MarshalPKIXPublicKey(ec)
	if err != nil {
		return nil, fmt.Errorf("marshal P-384 public key: %w", err)
	}
	h := sha256.New()
	h.Write(der)
	h.Write(pq.Bytes())
	return &PublicKey{ec: ec, pq: pq, kid: hex.EncodeToString(h.Sum(nil)[:8])}, nil
}

// MarshalPrivateKey writes the key as two PEM blocks: the P-384 key and the
// 32-byte ML-DSA-65 seed.
func MarshalPrivateKey(k *PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k.ec)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: pemECPrivate, Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemMLDSASeed, Bytes: k.pq.Bytes()})...)
	return out, nil
}

// MarshalPublicKey writes the key as two PEM blocks: the PKIX P-384 key and
// the ML-DSA-65 public key encoding.
func MarshalPublicKey(p *PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(p.ec)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: pemECPublic, Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemMLDSAPublic, Bytes: p.pq.Bytes()})...)
	return out, nil
}

func pemBlocks(data []byte, want ...string) (map[string][]byte, error) {
	got := map[string][]byte{}
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if _, dup := got[b.Type]; dup {
			return nil, fmt.Errorf("duplicate PEM block %q", b.Type)
		}
		got[b.Type] = b.Bytes
	}
	for _, t := range want {
		if _, ok := got[t]; !ok {
			return nil, fmt.Errorf("missing PEM block %q", t)
		}
	}
	if len(got) != len(want) {
		return nil, fmt.Errorf("expected %d PEM blocks, found %d", len(want), len(got))
	}
	return got, nil
}

func ParsePrivateKey(data []byte) (*PrivateKey, error) {
	b, err := pemBlocks(data, pemECPrivate, pemMLDSASeed)
	if err != nil {
		return nil, err
	}
	ec, err := x509.ParseECPrivateKey(b[pemECPrivate])
	if err != nil {
		return nil, fmt.Errorf("parse P-384 private key: %w", err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[pemMLDSASeed])
	if err != nil {
		return nil, fmt.Errorf("parse ML-DSA-65 seed: %w", err)
	}
	return newPrivateKey(ec, pq)
}

func ParsePublicKey(data []byte) (*PublicKey, error) {
	b, err := pemBlocks(data, pemECPublic, pemMLDSAPublic)
	if err != nil {
		return nil, err
	}
	pk, err := x509.ParsePKIXPublicKey(b[pemECPublic])
	if err != nil {
		return nil, fmt.Errorf("parse P-384 public key: %w", err)
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an ECDSA public key")
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[pemMLDSAPublic])
	if err != nil {
		return nil, fmt.Errorf("parse ML-DSA-65 public key: %w", err)
	}
	return newPublicKey(ec, pq)
}
