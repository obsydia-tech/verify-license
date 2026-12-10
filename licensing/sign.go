package licensing

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
)

const (
	domainLicence = "obsydia-licence-v3"
	domainToken   = "obsydia-update-token-v1"
)

// message binds the domain, the algorithm and the key id to the payload, so
// a signature made for one purpose or key never verifies for another.
func message(domain, kid string, payload []byte) []byte {
	m := make([]byte, 0, len(domain)+len(AlgHybrid)+len(kid)+len(payload)+3)
	m = append(m, domain...)
	m = append(m, '\n')
	m = append(m, AlgHybrid...)
	m = append(m, '\n')
	m = append(m, kid...)
	m = append(m, '\n')
	return append(m, payload...)
}

func (k *PrivateKey) sign(domain string, payload []byte) (sigEC, sigPQ []byte, err error) {
	m := message(domain, k.pub.kid, payload)
	d := sha512.Sum384(m)
	if sigEC, err = ecdsa.SignASN1(rand.Reader, k.ec, d[:]); err != nil {
		return nil, nil, fmt.Errorf("ECDSA sign: %w", err)
	}
	if sigPQ, err = k.pq.Sign(nil, m, &mldsa.Options{Context: domain}); err != nil {
		return nil, nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	return sigEC, sigPQ, nil
}

func (p *PublicKey) verify(domain string, payload, sigEC, sigPQ []byte) error {
	if len(sigEC) == 0 || len(sigPQ) == 0 {
		return ErrInvalidSignature
	}
	m := message(domain, p.kid, payload)
	d := sha512.Sum384(m)
	ecOK := ecdsa.VerifyASN1(p.ec, d[:], sigEC)
	pqErr := mldsa.Verify(p.pq, m, sigPQ, &mldsa.Options{Context: domain})
	if !ecOK || pqErr != nil {
		return ErrInvalidSignature
	}
	return nil
}
