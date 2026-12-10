# verify-license

Independent verifier for Core0 licences.

A Core0 licence is a JSON file signed by Obsydia twice, with ECDSA P-384 and with the post-quantum ML-DSA-65 (FIPS 204), and both signatures must verify. Core0 checks it against a public key built into its binaries. `verify-license` lets you run the same check yourself, on your own machine: is the licence genuine, what does it allow, and when does it expire.

The `licensing` package in this repository is byte-for-byte the package Obsydia uses to issue licences; only the issuing tools are left out.

## Obsydia licence signing key

```
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEm4o1MEoDvfhLYuqqHRjwQP2lPEiOXXoM
56D1UOLQNW/xpNNtvCnEFKnzr/tacLln4dMmiqWx53hVnVy8Fdqw5JCUVOwiYNqa
lF2CXypxbGM0ChUisgarN/XIcgjOdpVR
-----END PUBLIC KEY-----
-----BEGIN ML-DSA-65 PUBLIC KEY-----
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
-----END ML-DSA-65 PUBLIC KEY-----
```

| Fingerprint | Value |
| --- | --- |
| Key id (`kid` in every licence) | `5f1718e352d6031e` |
| P-384 SubjectPublicKeyInfo (DER), SHA-256 | `130de2e5a4ec23f3901a16fdadd01b48ec1cd4c59300a448145d59a41015e5ba` |
| PEM file, SHA-256 | `675bd67a2e281f1b03eeaa982423d66fe2d72b0705202177d49ffbf96890608f` |

The key id is the first 8 bytes of SHA-256 over the P-384 key in PKIX DER followed by the ML-DSA-65 public key, in hex. This key is embedded in `verify-license`. Print it with `verify-license -show-key`, or check it yourself with OpenSSL:

```
openssl pkey -pubin -in obsydia_license.pub -outform DER | sha256sum
(openssl pkey -pubin -in obsydia_license.pub -outform DER; sed -n '/BEGIN ML-DSA-65 PUBLIC KEY/,/END ML-DSA-65 PUBLIC KEY/p' obsydia_license.pub | sed '1d;$d' | base64 -d) | sha256sum | cut -c1-16
```

### Retired and revoked keys

Licences signed with these keys are not accepted by Core0 1.6.0 or later, nor by this version of `verify-license`.

| Since | Key | P-384 or P-256 SubjectPublicKeyInfo (DER) SHA-256 | PEM file SHA-256 | Why |
| --- | --- | --- | --- | --- |
| 2026-12-10 | ECDSA P-256 | `e3b0779ac345157152648dde2df3eb83c9ddce1678a386fb56e527b93139b83f` | `6a77a37e5dfbd5c247667d8c5681e07e1c7b9ae7365fad55b0f9ff021a013b34` | retired: replaced by the post-quantum key; every installation received a new licence |
| 2026-11-23 | ECDSA P-256 | `6552321b452262cc131c30141a93d812b426e8cbea94869a8f2556070ad01f06` | `b32e5dc5efda3a708e934ce71775c4721d5a4b0f939eace5a42913148e4a9726` | revoked |

`verify-license` v1.1.0 still reads licences in the earlier format.

## Install

Download the binary for your platform from [Releases](https://github.com/obsydia-tech/verify-license/releases) and check it:

```
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source (Go 1.27.3 or newer; ML-DSA comes from the Go standard library):

```
go install github.com/obsydia-tech/verify-license/cmd/verify-license@latest
```

To reproduce a release binary byte for byte, build it from the release tag with the toolchain and flags used for the release:

```
git clone https://github.com/obsydia-tech/verify-license.git
cd verify-license
git checkout v2.0.0
GOTOOLCHAIN=go1.27.3 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o verify-license-linux-amd64 ./cmd/verify-license
sha256sum verify-license-linux-amd64
```

The sum matches the one in `SHA256SUMS` of that release. `go version -m verify-license-linux-amd64` shows the version and the git revision it was built from.

## Usage

```
verify-license [-pubkey <PEM>] [-at <date>] <licence.json>
verify-license -show-key
```

- `-pubkey` verifies against a key file you supply instead of the embedded one: two PEM blocks, `PUBLIC KEY` (P-384) and `ML-DSA-65 PUBLIC KEY`.
- `-at` reports the state at a given date (`YYYY-MM-DD` or RFC 3339) instead of now.

Example output:

```
tenant:      example
tier:        pro
nodes:       6
mode:        selfhosted
issued:      2026-12-10 12:14 UTC
expires:     2027-12-10 12:14 UTC (364 days left)
grace until: 2027-12-24 12:14 UTC (14 days)
format:      obsydia-licence-v3
modules:     pii, keys, bridge, audit, export, monitoring, file_storage
channel:     stable
telemetry:   basic
offline:     false
algorithm:   ecdsa-p384-sha384+ml-dsa-65
signed by:   kid 5f1718e352d6031e
key:         embedded Obsydia key (kid 5f1718e352d6031e)
signatures:  ECDSA P-384 and ML-DSA-65 both valid
LICENSE VALID
```

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | genuine and active |
| 1 | not genuine: a bad signature, another key, an earlier format or a malformed file |
| 2 | usage error or a file that cannot be read |
| 3 | genuine but expired (in grace or past it) |

## Format

```
{"format":"obsydia-licence-v3","alg":"ecdsa-p384-sha384+ml-dsa-65","kid":"<key id>","payload":"<base64>","sig_ec":"<base64>","sig_pq":"<base64>"}
```

`payload` is the licence itself, as JSON, exactly the bytes that were signed:

```
{"tenant_id":"...","tier":"pro","node_count":6,"issued_at":<unix>,"expires_at":<unix>,"features":[...],"mode":"selfhosted"}
```

Both signatures cover the same message: `obsydia-licence-v3`, a newline, the algorithm name, a newline, the key id, a newline, then the payload bytes. `sig_ec` is an ASN.1 ECDSA P-384 signature over SHA-384 of the message; `sig_pq` is an ML-DSA-65 signature of the message with the context string `obsydia-licence-v3`. Binding the key id and the purpose into the message means a signature made for one key or one purpose never verifies for another.

An unknown field in the payload makes the licence invalid. `features` holds modules (`pii`, `file_storage`, ...) and `key:value` settings (`lv:3`, `grace:<days>`, `eula:<version>`, `channel:<stable|lts>`, `telemetry:<basic|off>`); `offline` marks an air-gapped licence. Unknown entries in `features` are ignored.

After `expires_at` a licence enters a grace period of 14 days, unless the licence sets `grace:<days>`. What Core0 allows in each state is described in the [documentation](https://obsydia.tech/docs).

## Security

Report vulnerabilities as described in [SECURITY.md](https://github.com/obsydia-tech/.github/blob/main/SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
