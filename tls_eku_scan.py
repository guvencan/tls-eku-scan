#!/usr/bin/env python3
"""
tls-eku-scan: inspect the leaf certificate of TLS endpoints and flag
Extended Key Usage (EKU) and lifecycle problems.

Main use case: public CAs are phasing out the clientAuth EKU on TLS server
certificates. A server certificate that still carries both serverAuth and
clientAuth may currently be (mis)used as an mTLS *client* credential, and that
usage will silently break at the next renewal. This tool finds those
certificates before the renewal does.

Usage:
    tls_eku_scan.py example.com api.example.com:8443
    tls_eku_scan.py -f hosts.txt --json
    tls_eku_scan.py -f hosts.txt --strict   # non-zero exit for CI
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID
except ImportError:  # pragma: no cover
    sys.exit("This tool needs the 'cryptography' package: pip install cryptography")

EKU_NAMES = {
    ExtendedKeyUsageOID.SERVER_AUTH: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING: "timeStamping",
    ExtendedKeyUsageOID.OCSP_SIGNING: "OCSPSigning",
}

KU_FIELDS = [
    "digital_signature", "content_commitment", "key_encipherment",
    "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
]

# Findings that make --strict exit non-zero.
STRICT_CODES = {"PUBLIC_CLIENT_AUTH", "EXPIRED", "FETCH_FAILED"}


@dataclass
class Finding:
    code: str
    message: str


@dataclass
class HostReport:
    target: str
    tls_version: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_left: int | None = None
    key: str | None = None
    signature_hash: str | None = None
    key_usage: list[str] = field(default_factory=list)
    eku: list[str] = field(default_factory=list)
    san: list[str] = field(default_factory=list)
    sha256: str | None = None
    publicly_trusted: bool | None = None
    trust_detail: str | None = None
    findings: list[Finding] = field(default_factory=list)


def parse_target(raw: str) -> tuple[str, int]:
    raw = raw.strip()
    if raw.startswith("["):  # [::1]:443
        host, _, rest = raw[1:].partition("]")
        return host, int(rest.lstrip(":") or 443)
    if raw.count(":") == 1:
        host, port = raw.split(":")
        return host, int(port)
    return raw, 443


def utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def not_valid_after(cert: x509.Certificate) -> dt.datetime:
    return utc(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after)


def not_valid_before(cert: x509.Certificate) -> dt.datetime:
    return utc(getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before)


def fetch_leaf(host: str, port: int, sni: str, timeout: float) -> tuple[bytes, str]:
    """Fetch the leaf certificate without validating it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls:
            return tls.getpeercert(binary_form=True), tls.version() or "?"


def check_public_trust(host: str, port: int, sni: str, timeout: float,
                       cafile: str | None) -> tuple[bool | None, str]:
    """Handshake again with full validation against the trust store."""
    ctx = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni):
                store = cafile or "the system trust store"
                return True, f"chain validates against {store}"
    except ssl.SSLCertVerificationError as exc:
        return False, exc.verify_message or str(exc)
    except (ssl.SSLError, OSError) as exc:
        return None, f"could not complete validated handshake: {exc}"


def describe_key(cert: x509.Certificate) -> tuple[str, list[Finding]]:
    key = cert.public_key()
    findings: list[Finding] = []
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            findings.append(Finding("WEAK_KEY", f"RSA key is only {key.key_size} bits"))
        return f"RSA-{key.key_size}", findings
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC-{key.curve.name}", findings
    if isinstance(key, dsa.DSAPublicKey):
        findings.append(Finding("WEAK_KEY", "DSA keys are deprecated for TLS"))
        return f"DSA-{key.key_size}", findings
    return type(key).__name__, findings


def analyze(cert: x509.Certificate, report: HostReport, warn_days: int) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    nb, na = not_valid_before(cert), not_valid_after(cert)

    report.subject = cert.subject.rfc4514_string()
    report.issuer = cert.issuer.rfc4514_string()
    report.not_before = nb.isoformat()
    report.not_after = na.isoformat()
    report.days_left = (na - now).days
    report.sha256 = cert.fingerprint(hashes.SHA256()).hex()
    report.key, key_findings = describe_key(cert)
    report.findings.extend(key_findings)

    sig_hash = cert.signature_hash_algorithm
    report.signature_hash = sig_hash.name if sig_hash else "n/a"
    if sig_hash and sig_hash.name in ("sha1", "md5"):
        report.findings.append(Finding("WEAK_SIGNATURE", f"signed with {sig_hash.name}"))

    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        report.key_usage = [name for name in KU_FIELDS if getattr(ku, name)]
    except x509.ExtensionNotFound:
        pass

    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        report.eku = [EKU_NAMES.get(oid, oid.dotted_string) for oid in eku]
    except x509.ExtensionNotFound:
        report.findings.append(Finding(
            "NO_EKU", "no EKU extension: certificate is not restricted to a purpose"))

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        report.san = [str(v) for v in san.get_values_for_type(x509.DNSName)]
        report.san += [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass

    if report.days_left < 0:
        report.findings.append(Finding("EXPIRED", f"expired {-report.days_left} days ago"))
    elif report.days_left <= warn_days:
        report.findings.append(Finding("EXPIRING", f"expires in {report.days_left} days"))

    has_server = "serverAuth" in report.eku
    has_client = "clientAuth" in report.eku
    if has_server and has_client:
        report.findings.append(Finding(
            "DUAL_EKU", "certificate is valid for both serverAuth and clientAuth"))


def add_trust_findings(report: HostReport, custom_store: bool) -> None:
    # With --cafile the chain was validated against a private CA, which is
    # exactly where client certificates belong: not a public-trust problem.
    if custom_store:
        return
    if report.publicly_trusted and "clientAuth" in report.eku:
        report.findings.append(Finding(
            "PUBLIC_CLIENT_AUTH",
            "publicly trusted certificate carries clientAuth; public CAs are removing "
            "it, so any mTLS client usage of this certificate will break on renewal. "
            "Use a private CA for client certificates."))


def scan(target: str, args: argparse.Namespace) -> HostReport:
    host, port = parse_target(target)
    sni = args.sni or host
    report = HostReport(target=f"{host}:{port}")
    try:
        der, report.tls_version = fetch_leaf(host, port, sni, args.timeout)
    except (OSError, ssl.SSLError) as exc:
        report.findings.append(Finding("FETCH_FAILED", str(exc)))
        return report

    analyze(x509.load_der_x509_certificate(der), report, args.warn_days)
    if not args.no_trust_check:
        report.publicly_trusted, report.trust_detail = check_public_trust(
            host, port, sni, args.timeout, args.cafile)
        add_trust_findings(report, custom_store=bool(args.cafile))
    return report


def print_text(report: HostReport) -> None:
    print(f"== {report.target}")
    if report.subject is None:
        for f in report.findings:
            print(f"   [{f.code}] {f.message}")
        print()
        return
    rows = [
        ("TLS", report.tls_version),
        ("Subject", report.subject),
        ("Issuer", report.issuer),
        ("Valid", f"{report.not_before[:10]} -> {report.not_after[:10]} "
                  f"({report.days_left} days left)"),
        ("Key", f"{report.key}, signature {report.signature_hash}"),
        ("Key usage", ", ".join(report.key_usage) or "-"),
        ("EKU", ", ".join(report.eku) or "(none)"),
        ("SAN", ", ".join(report.san[:8]) + (" ..." if len(report.san) > 8 else "") or "-"),
        ("SHA-256", report.sha256),
    ]
    if report.publicly_trusted is not None or report.trust_detail:
        trust = {True: "yes", False: "no", None: "unknown"}[report.publicly_trusted]
        rows.append(("Trusted", f"{trust} ({report.trust_detail})"))
    for label, value in rows:
        print(f"   {label:<13}{value}")
    for f in report.findings or [Finding("OK", "no findings")]:
        print(f"   [{f.code}] {f.message}")
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("targets", nargs="*", help="host or host:port")
    parser.add_argument("-f", "--file", help="file with one host[:port] per line")
    parser.add_argument("--sni", help="override SNI / hostname for all targets")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--warn-days", type=int, default=30)
    parser.add_argument("--cafile", help="custom trust store (PEM) for the trust check")
    parser.add_argument("--no-trust-check", action="store_true",
                        help="skip the second, validated handshake")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--strict", action="store_true",
                        help=f"exit 2 if any of {sorted(STRICT_CODES)} is found")
    args = parser.parse_args()

    targets = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            targets += [ln for ln in (l.strip() for l in fh) if ln and not ln.startswith("#")]
    if not targets:
        parser.error("no targets given")

    reports = [scan(t, args) for t in targets]

    if args.json:
        print(json.dumps([asdict(r) for r in reports], indent=2))
    else:
        for r in reports:
            print_text(r)

    if args.strict and any(f.code in STRICT_CODES for r in reports for f in r.findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
