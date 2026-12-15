# tls-eku-scan

[![CI](https://github.com/guvencan/tls-eku-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/guvencan/tls-eku-scan/actions/workflows/ci.yml)

A small command-line tool that connects to TLS endpoints, reads the leaf
certificate and flags **Extended Key Usage (EKU)** and lifecycle problems,
in particular publicly trusted server certificates that still carry
`clientAuth`.

Single file, one dependency (`cryptography`), text or JSON output, CI-friendly
exit codes.

## Why

Public CAs are removing the `clientAuth` EKU from TLS server certificates,
driven by browser root program policies. Many existing server certificates
were issued with both `serverAuth` and `clientAuth`, and some backends quietly
reuse them as **mTLS client credentials** for service-to-service calls.

Nothing breaks today. It breaks at the next renewal, when the new certificate
comes back without `clientAuth` and the peer rejects it. This tool finds those
certificates before that renewal does.

## Install

```bash
git clone https://github.com/guvencan/tls-eku-scan.git
cd tls-eku-scan
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.9+.

## Usage

```bash
# One or more hosts, default port 443
python3 tls_eku_scan.py example.com api.example.com:8443

# Host list (one host[:port] per line, # for comments), JSON report
python3 tls_eku_scan.py -f hosts.txt --json > report.json

# CI gate: exit code 2 on PUBLIC_CLIENT_AUTH, EXPIRED or FETCH_FAILED
python3 tls_eku_scan.py -f hosts.txt --strict

# Internal PKI: validate against your own CA bundle instead of the system store
python3 tls_eku_scan.py internal.example:443 --cafile my-ca.pem
```

| Option | Default | Description |
|--------|---------|-------------|
| `-f, --file` | | File with one `host[:port]` per line |
| `--sni` | target host | Override SNI / hostname for every target |
| `--timeout` | `8` | Connect and handshake timeout, seconds |
| `--warn-days` | `30` | Days before expiry that trigger `EXPIRING` |
| `--cafile` | system store | PEM bundle used for the trust check |
| `--no-trust-check` | off | Skip the second, validated handshake |
| `--json` | off | Machine-readable output |
| `--strict` | off | Exit `2` if a strict finding is present |

## Findings

Per endpoint the tool reports TLS version, subject, issuer, validity and days
left, key type and size, signature hash, Key Usage, EKU, SANs, SHA-256
fingerprint and whether the chain validates.

| Code | Meaning | `--strict` |
|------|---------|:---:|
| `PUBLIC_CLIENT_AUTH` | Chain validates against the system store **and** the cert carries `clientAuth`: any mTLS client use of it will break on renewal | ✔ |
| `DUAL_EKU` | Both `serverAuth` and `clientAuth` present | |
| `NO_EKU` | No EKU extension (certificate not restricted to a purpose) | |
| `EXPIRING` | Expires within `--warn-days` | |
| `EXPIRED` | Already expired | ✔ |
| `WEAK_KEY` | RSA < 2048 bits, or DSA | |
| `WEAK_SIGNATURE` | SHA-1 or MD5 signature | |
| `FETCH_FAILED` | Could not connect or complete the handshake | ✔ |

`PUBLIC_CLIENT_AUTH` is never raised with `--cafile`: a chain that validates
against your own CA is a private-PKI certificate, which is where client
certificates belong.

## Example output

A self-signed test certificate with both EKUs, 18 days before expiry:

```
== localhost:14443
   TLS          TLSv1.3
   Subject      CN=localhost
   Issuer       CN=localhost
   Valid        2026-12-15 -> 2027-01-03 (18 days left)
   Key          RSA-2048, signature sha256
   Key usage    -
   EKU          serverAuth, clientAuth
   SAN          localhost
   SHA-256      5727288ab5953bc1482e69ca777d1ea9b452111cf207e3079faf84bcc212e3d3
   Trusted      no (self-signed certificate)
   [EXPIRING] expires in 18 days
   [DUAL_EKU] certificate is valid for both serverAuth and clientAuth
```

To reproduce locally:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 19 \
  -subj /CN=localhost -addext "extendedKeyUsage=serverAuth,clientAuth" \
  -addext "subjectAltName=DNS:localhost"
openssl s_server -accept 14443 -cert c.pem -key k.pem -quiet &
python3 tls_eku_scan.py localhost:14443
```

## How it works

1. **Unvalidated handshake** (`CERT_NONE`): reads the leaf certificate even if
   the chain is broken, expired or self-signed.
2. **Analysis** with `cryptography`: validity, key, signature hash, KU, EKU and
   SAN extensions.
3. **Validated handshake** against the system store (or `--cafile`): sets the
   *Trusted* field, which drives `PUBLIC_CLIENT_AUTH`. Skip it with
   `--no-trust-check`.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests need no network: they generate certificates with `cryptography`
and run an end-to-end scan against a TLS server started on `127.0.0.1`.

## Notes and limits

- "Trusted" means "validates against the store in use", including the hostname
  check: a name mismatch shows up as `no` with the reason. On macOS with a
  python.org build, run *Install Certificates.command* first or pass
  `--cafile`.
- Only the leaf certificate is analysed; intermediates are used only by the
  trust check.
- Servers that **require** a client certificate may abort a TLS 1.2 handshake
  before the leaf can be read; these show up as `FETCH_FAILED`. To confirm
  that a server requests client certificates, look for `Acceptable client
  certificate CA names` in `openssl s_client -connect host:443` output.
- Hosts are scanned one after another; large lists take a while.
- Only scan hosts you own or are authorized to test.

## License

[MIT](LICENSE)
