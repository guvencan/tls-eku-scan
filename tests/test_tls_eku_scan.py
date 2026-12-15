"""Tests for tls_eku_scan. Run with: python -m unittest discover -s tests"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tls_eku_scan as scanner  # noqa: E402


def make_cert(key=None, eku=(ExtendedKeyUsageOID.SERVER_AUTH,), days=365,
              hash_alg=None, start_offset_days=-1):
    """Self-signed certificate for CN=localhost. eku=None omits the extension."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + dt.timedelta(days=start_offset_days))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    return builder.sign(key, hash_alg or hashes.SHA256()), key


def codes(report):
    return {f.code for f in report.findings}


class ParseTargetTest(unittest.TestCase):
    def test_default_port(self):
        self.assertEqual(scanner.parse_target("example.com"), ("example.com", 443))

    def test_explicit_port(self):
        self.assertEqual(scanner.parse_target(" api.example.com:8443 "), ("api.example.com", 8443))

    def test_bracketed_ipv6(self):
        self.assertEqual(scanner.parse_target("[::1]:8443"), ("::1", 8443))
        self.assertEqual(scanner.parse_target("[::1]"), ("::1", 443))

    def test_bare_ipv6(self):
        self.assertEqual(scanner.parse_target("::1"), ("::1", 443))


class AnalyzeTest(unittest.TestCase):
    def analyze(self, cert, warn_days=30):
        report = scanner.HostReport(target="t:443")
        scanner.analyze(cert, report, warn_days)
        return report

    def test_server_only_cert_is_clean(self):
        report = self.analyze(make_cert()[0])
        self.assertEqual(report.eku, ["serverAuth"])
        self.assertEqual(report.san, ["localhost"])
        self.assertEqual(report.key, "EC-secp256r1")
        self.assertEqual(codes(report), set())

    def test_dual_eku(self):
        cert, _ = make_cert(eku=(ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH))
        self.assertIn("DUAL_EKU", codes(self.analyze(cert)))

    def test_no_eku(self):
        self.assertIn("NO_EKU", codes(self.analyze(make_cert(eku=None)[0])))

    def test_expiring_and_expired(self):
        self.assertIn("EXPIRING", codes(self.analyze(make_cert(days=10)[0])))
        expired, _ = make_cert(days=-2, start_offset_days=-30)
        report = self.analyze(expired)
        self.assertIn("EXPIRED", codes(report))
        self.assertNotIn("EXPIRING", codes(report))

    def test_weak_rsa_key(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        report = self.analyze(make_cert(key=key)[0])
        self.assertEqual(report.key, "RSA-1024")
        self.assertIn("WEAK_KEY", codes(report))

    def test_sha1_signature(self):
        try:
            cert, _ = make_cert(hash_alg=hashes.SHA1())
        except Exception as exc:  # recent cryptography/OpenSSL refuse SHA-1 signing
            self.skipTest(f"cannot sign with SHA-1 here: {exc}")
        self.assertIn("WEAK_SIGNATURE", codes(self.analyze(cert)))


class TrustFindingsTest(unittest.TestCase):
    def report(self, trusted, eku):
        r = scanner.HostReport(target="t:443", publicly_trusted=trusted, eku=eku)
        return r

    def test_public_client_auth(self):
        r = self.report(True, ["serverAuth", "clientAuth"])
        scanner.add_trust_findings(r, custom_store=False)
        self.assertIn("PUBLIC_CLIENT_AUTH", codes(r))

    def test_custom_store_never_flags(self):
        r = self.report(True, ["serverAuth", "clientAuth"])
        scanner.add_trust_findings(r, custom_store=True)
        self.assertNotIn("PUBLIC_CLIENT_AUTH", codes(r))

    def test_untrusted_or_server_only_not_flagged(self):
        for trusted, eku in [(False, ["clientAuth"]), (None, ["clientAuth"]), (True, ["serverAuth"])]:
            r = self.report(trusted, eku)
            scanner.add_trust_findings(r, custom_store=False)
            self.assertEqual(codes(r), set(), (trusted, eku))


class LocalServerTest(unittest.TestCase):
    """End-to-end scan against a TLS server on 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        cert, key = make_cert(eku=(ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH))
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert_path = os.path.join(cls.tmp.name, "cert.pem")
        key_path = os.path.join(cls.tmp.name, "key.pem")
        with open(cls.cert_path, "wb") as fh:
            fh.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as fh:
            fh.write(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert_path, key_path)
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen()
        cls.port = cls.sock.getsockname()[1]
        cls.stop = False

        def serve():
            while not cls.stop:
                try:
                    conn, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
                except (ssl.SSLError, OSError):
                    pass

        cls.thread = threading.Thread(target=serve, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.stop = True
        cls.sock.close()
        cls.tmp.cleanup()

    def args(self, **kw):
        base = dict(sni="localhost", timeout=5.0, warn_days=30, cafile=None, no_trust_check=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_untrusted_self_signed(self):
        report = scanner.scan(f"127.0.0.1:{self.port}", self.args())
        self.assertEqual(report.subject, "CN=localhost")
        self.assertIs(report.publicly_trusted, False)
        self.assertIn("DUAL_EKU", codes(report))
        self.assertNotIn("PUBLIC_CLIENT_AUTH", codes(report))

    def test_custom_ca_trusted_but_not_public(self):
        report = scanner.scan(f"127.0.0.1:{self.port}", self.args(cafile=self.cert_path))
        self.assertIs(report.publicly_trusted, True)
        self.assertNotIn("PUBLIC_CLIENT_AUTH", codes(report))

    def test_fetch_failed(self):
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        report = scanner.scan(f"127.0.0.1:{port}", self.args())
        self.assertEqual(codes(report), {"FETCH_FAILED"})


if __name__ == "__main__":
    unittest.main()
