package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustKey(t *testing.T) *PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t *testing.T, k *PrivateKey, exp time.Time) *SignedLicense {
	t.Helper()
	feats, err := BuildFeatures("pro", Options{Modules: []string{"federation"}, GraceDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	sl, err := Issue(k, License{TenantID: "acme", Tier: "pro", NodeCount: 6, ExpiresAt: exp.Unix(), Features: feats, Mode: ModeSelfhosted}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return sl
}

func fileBytes(t *testing.T, f File) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	k := mustKey(t)
	sl := issue(t, k, time.Now().Add(time.Hour))
	data, err := sl.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, st, err := Load(Keyring{k.Public()}, data, time.Now())
	if err != nil || st != StateActive {
		t.Fatalf("load: %v %v", st, err)
	}
	if got.TenantID != "acme" || got.NodeCount != 6 || got.FormatVersion() != FormatV3 || got.GraceDays() != 30 || !got.HasModule("federation") {
		t.Fatalf("fields: %+v", got.License)
	}
	if got.Digest() != sl.Digest() || len(sl.Digest()) != 64 {
		t.Fatal("digest")
	}
	t.Logf("licence file %d bytes", len(data))
}

func TestTampering(t *testing.T) {
	k := mustKey(t)
	other := mustKey(t)
	kr := Keyring{k.Public(), other.Public()}
	good := issue(t, k, time.Now().Add(time.Hour)).File
	foreign := issue(t, other, time.Now().Add(time.Hour)).File

	cases := map[string]func(f *File){
		"payload byte": func(f *File) {
			f.Payload = []byte(strings.Replace(string(f.Payload), `"node_count":6`, `"node_count":9`, 1))
		},
		"ec from other key": func(f *File) { f.SigEC = foreign.SigEC },
		"pq from other key": func(f *File) { f.SigPQ = foreign.SigPQ },
		"kid of other key":  func(f *File) { f.KID = foreign.KID },
		"ec flipped":        func(f *File) { f.SigEC = append([]byte{}, f.SigEC...); f.SigEC[len(f.SigEC)-1] ^= 1 },
		"pq flipped":        func(f *File) { f.SigPQ = append([]byte{}, f.SigPQ...); f.SigPQ[10] ^= 1 },
		"ec missing":        func(f *File) { f.SigEC = nil },
		"pq missing":        func(f *File) { f.SigPQ = nil },
	}
	for name, mutate := range cases {
		f := good
		mutate(&f)
		if _, st, err := LoadFile(kr, f, time.Now()); err == nil || st != StateInvalid {
			t.Errorf("%s: accepted", name)
		}
	}
	f := good
	f.Alg = "ecdsa-p256-sha256"
	if _, _, err := LoadFile(kr, f, time.Now()); !errors.Is(err, ErrUnsupportedAlg) {
		t.Errorf("alg swap: %v", err)
	}
	if _, _, err := LoadFile(Keyring{other.Public()}, good, time.Now()); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
	f = good
	f.Payload = []byte(strings.Replace(string(f.Payload), `{`, `{"extra":1,`, 1))
	if _, _, err := LoadFile(kr, f, time.Now()); !errors.Is(err, ErrMalformed) {
		t.Errorf("unknown payload field: %v", err)
	}
}

func TestDomainSeparation(t *testing.T) {
	k := mustKey(t)
	f := issue(t, k, time.Now().Add(time.Hour)).File
	if k.Public().verify(domainToken, f.Payload, f.SigEC, f.SigPQ) == nil {
		t.Fatal("a licence signature verified as a token signature")
	}
}

func TestExpiredStaysReadable(t *testing.T) {
	k := mustKey(t)
	data, _ := issue(t, k, time.Now().Add(-100*24*time.Hour)).Bytes()
	_, st, err := Load(Keyring{k.Public()}, data, time.Now())
	if err != nil || st != StateExpired || !st.AllowRead() || st.AllowWrite() {
		t.Fatalf("expired licence: %v %v", st, err)
	}
}

func TestLegacyRejected(t *testing.T) {
	old, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	v2, err := legacyIssue(old, legacyLicense{TenantID: "acme", Tier: "pro", NodeCount: 6, ExpiresAt: time.Now().Add(time.Hour).Unix(), Features: FeaturesForTier("pro")})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(v2)
	k := mustKey(t)
	if _, st, err := Load(Keyring{k.Public()}, data, time.Now()); !errors.Is(err, ErrLegacyFormat) || st != StateInvalid {
		t.Fatalf("v2 licence: %v %v", st, err)
	}
	files, _ := filepath.Glob("testdata/golden-*.json")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if _, err := Parse(b); !errors.Is(err, ErrLegacyFormat) {
			t.Errorf("%s: %v", f, err)
		}
	}
	for _, bad := range []string{`{`, `{}`, `{"format":"obsydia-licence-v4"}`, `{"format":"obsydia-licence-v3","alg":"` + AlgHybrid + `"}`} {
		if _, st, err := Load(Keyring{k.Public()}, []byte(bad), time.Now()); err == nil || st != StateInvalid {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	k := mustKey(t)
	priv, err := MarshalPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := MarshalPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if k2.Public().KID() != k.Public().KID() || p2.KID() != k.Public().KID() || len(p2.KID()) != 16 {
		t.Fatal("kid changed across marshal")
	}
	data, _ := issue(t, k2, time.Now().Add(time.Hour)).Bytes()
	if _, _, err := Load(Keyring{p2}, data, time.Now()); err != nil {
		t.Fatalf("reloaded keys: %v", err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	oldPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := ParsePublicKey(oldPub); err == nil {
		t.Fatal("P-256 public key accepted")
	}
	blocks := strings.SplitAfter(string(pub), "-----END PUBLIC KEY-----\n")
	if _, err := ParsePublicKey([]byte(blocks[0] + blocks[0])); err == nil {
		t.Fatal("duplicate block accepted")
	}
}

func TestToken(t *testing.T) {
	k := mustKey(t)
	other := mustKey(t)
	kr := Keyring{k.Public()}
	now := time.Now()
	tok, err := IssueToken(k, TokenClaims{TenantID: "acme", Tier: "pro", NodeCount: 6}, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("token %d bytes", len(tok))
	if len(tok) > 6000 {
		t.Fatalf("token too long for an HTTP header: %d", len(tok))
	}
	c, err := VerifyToken(kr, tok, now)
	if err != nil || c.TenantID != "acme" || c.NodeCount != 6 || c.JTI == "" || c.ExpiresAt-c.IssuedAt != 86400 {
		t.Fatalf("verify: %+v %v", c, err)
	}
	if _, err := VerifyToken(kr, tok, now.Add(25*time.Hour)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expiry: %v", err)
	}
	parts := strings.Split(tok, ".")
	forged := strings.Replace(string(mustDecode(t, parts[2])), `"tier":"pro"`, `"tier":"enterprise"`, 1)
	parts[2] = b64.EncodeToString([]byte(forged))
	if _, err := VerifyToken(kr, strings.Join(parts, "."), now); err == nil {
		t.Fatal("forged claims accepted")
	}
	otherTok, _ := IssueToken(other, TokenClaims{TenantID: "acme", Tier: "pro"}, now, time.Hour)
	if _, err := VerifyToken(kr, otherTok, now); err == nil {
		t.Fatal("token of an untrusted key accepted")
	}
	for _, bad := range []string{"", "a.b.c", "v3.a.b.c.d", strings.Replace(tok, "v3.", "v2.", 1)} {
		if _, err := VerifyToken(kr, bad, now); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEntries(t *testing.T) {
	f, err := BuildFeatures("professional", Options{Modules: []string{"Memory", "federation", "federation", "pii"}, GraceDays: 30, EULA: "1.2", Channel: "lts", Telemetry: "off"})
	if err != nil {
		t.Fatal(err)
	}
	want := "pii,keys,bridge,audit,export,monitoring,file_storage,federation,memory,lv:3,grace:30,eula:1.2,channel:lts,telemetry:off"
	if strings.Join(f, ",") != want {
		t.Fatalf("features:\n got %s\nwant %s", strings.Join(f, ","), want)
	}
	l := License{Features: f}
	if l.FormatVersion() != 3 || l.GraceDays() != 30 || l.EULA() != "1.2" || l.Channel() != "lts" || l.Telemetry() != "off" || l.Offline() {
		t.Fatalf("accessors: %+v", l)
	}
	if !l.HasModule("memory") || l.HasModule("lv") || l.HasModule("grace:30") {
		t.Fatal("modules")
	}
	d, _ := BuildFeatures("community", Options{})
	if strings.Join(d, ",") != "pii,keys,bridge,audit,export,lv:3" {
		t.Fatalf("defaults add only the format marker: %v", d)
	}
	off, _ := BuildFeatures("starter", Options{Offline: true})
	lo := License{Features: off}
	if !lo.Offline() || lo.Telemetry() != "off" {
		t.Fatal("offline implies telemetry off")
	}
	for _, bad := range []Options{{Modules: []string{"bad module"}}, {Modules: []string{"a:b"}}, {GraceDays: -1}, {GraceDays: 400}, {EULA: "1 0"}, {Channel: "beta"}, {Telemetry: "full"}} {
		if _, err := BuildFeatures("pro", bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	junk := License{Features: []string{"grace:abc", "grace:-3", "channel:beta", "lv:x", "unknown:1"}}
	if junk.GraceDays() != 14 || junk.Channel() != "stable" || junk.FormatVersion() != 1 || len(junk.Modules()) != 0 {
		t.Fatal("malformed settings must fall back to defaults")
	}
	if NormalizeTier("Core") != "starter" || NormalizeTier("professional") != "pro" || NormalizeTier("enterprise") != "enterprise" {
		t.Fatal("tier mapping")
	}
}

func TestStates(t *testing.T) {
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	l := License{ExpiresAt: exp.Unix()}
	cases := []struct {
		at    time.Time
		state State
		write bool
	}{
		{exp.Add(-time.Hour), StateActive, true},
		{exp, StateActive, true},
		{exp.Add(time.Second), StateGrace, true},
		{exp.Add(14 * 24 * time.Hour), StateGrace, true},
		{exp.Add(14*24*time.Hour + time.Second), StateExpired, false},
	}
	for _, c := range cases {
		st := l.StateAt(c.at)
		if st != c.state || st.AllowWrite() != c.write || !st.AllowRead() {
			t.Errorf("%s: %v write=%v read=%v", c.at, st, st.AllowWrite(), st.AllowRead())
		}
	}
	if StateInvalid.AllowRead() || StateInvalid.AllowWrite() {
		t.Fatal("invalid allows nothing")
	}
	g := License{ExpiresAt: exp.Unix(), Features: []string{"grace:0"}}
	if g.StateAt(exp.Add(time.Second)) != StateExpired {
		t.Fatal("grace:0 means no grace")
	}
	if l.DaysLeft(exp.Add(-36*time.Hour)) != 1 || l.DaysLeft(exp.Add(36*time.Hour)) != -2 {
		t.Fatal("days left")
	}
	if err := (License{Tier: "professional", NodeCount: 3}).ValidateForDeployment(3, "pro"); err != nil {
		t.Fatal(err)
	}
	if (License{Tier: "pro", NodeCount: 3}).ValidateForDeployment(4, "pro") == nil {
		t.Fatal("node limit")
	}
}
