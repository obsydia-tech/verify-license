package licensing

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Update tokens: v3.<header>.<claims>.<sig_ec>.<sig_pq>, every part
// base64url without padding. Both signatures cover "<header>.<claims>" in the
// token domain, with the signing key of licences.

const (
	FormatTokenV1 = "obsydia-update-token-v1"
	tokenPrefix   = "v3"
)

var (
	ErrInvalidToken = errors.New("invalid update token")
	ErrTokenExpired = errors.New("update token expired")
)

type TokenClaims struct {
	JTI       string `json:"jti"`
	TenantID  string `json:"tenant_id"`
	Tier      string `json:"tier"`
	NodeCount int    `json:"node_count"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

type tokenHeader struct {
	Format string `json:"fmt"`
	Alg    string `json:"alg"`
	KID    string `json:"kid"`
}

var b64 = base64.RawURLEncoding

// IssueToken signs c, valid from now for ttl. A missing JTI is generated.
func IssueToken(key *PrivateKey, c TokenClaims, now time.Time, ttl time.Duration) (string, error) {
	if c.TenantID == "" || c.Tier == "" || ttl <= 0 {
		return "", errors.New("token needs tenant, tier and a positive lifetime")
	}
	if c.JTI == "" {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		c.JTI = hex.EncodeToString(b)
	}
	c.IssuedAt = now.Unix()
	c.ExpiresAt = now.Add(ttl).Unix()
	h, err := json.Marshal(tokenHeader{Format: FormatTokenV1, Alg: AlgHybrid, KID: key.pub.kid})
	if err != nil {
		return "", err
	}
	cl, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signed := b64.EncodeToString(h) + "." + b64.EncodeToString(cl)
	sigEC, sigPQ, err := key.sign(domainToken, []byte(signed))
	if err != nil {
		return "", err
	}
	return tokenPrefix + "." + signed + "." + b64.EncodeToString(sigEC) + "." + b64.EncodeToString(sigPQ), nil
}

// VerifyToken checks both signatures and expiry and returns the claims.
func VerifyToken(keys Keyring, token string, now time.Time) (*TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 || parts[0] != tokenPrefix {
		return nil, ErrInvalidToken
	}
	hb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var h tokenHeader
	if err := strictJSON(hb, &h); err != nil || h.Format != FormatTokenV1 || h.Alg != AlgHybrid {
		return nil, ErrInvalidToken
	}
	pub := keys.find(h.KID)
	if pub == nil {
		return nil, fmt.Errorf("%w: unknown key", ErrInvalidToken)
	}
	sigEC, err1 := b64.DecodeString(parts[3])
	sigPQ, err2 := b64.DecodeString(parts[4])
	if err1 != nil || err2 != nil {
		return nil, ErrInvalidToken
	}
	if err := pub.verify(domainToken, []byte(parts[1]+"."+parts[2]), sigEC, sigPQ); err != nil {
		return nil, ErrInvalidToken
	}
	cb, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var c TokenClaims
	if err := strictJSON(cb, &c); err != nil || c.TenantID == "" || c.ExpiresAt == 0 {
		return nil, ErrInvalidToken
	}
	if now.Unix() > c.ExpiresAt {
		return nil, ErrTokenExpired
	}
	return &c, nil
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
