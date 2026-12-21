"""Test certificates for the LDAP transport matrix: a domain CA, a valid DC certificate, an expired one, one with a
wrong name and one from a foreign CA. Only for tests/security_test.py."""
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def make(out: Path, dc_name: str) -> None:
    now = dt.datetime.now(dt.timezone.utc)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def save(k, c, n):
        (out / f"{n}.key").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
        (out / f"{n}.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))

    def ca(n):
        k = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(name(n)).issuer_name(name(n)).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
             .not_valid_after(now + dt.timedelta(days=30))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .sign(k, hashes.SHA256()))
        save(k, c, n)
        return k, c

    def leaf(n, cak, cac, dns, start, end):
        k = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(name(dns)).issuer_name(cac.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .sign(cak, hashes.SHA256()))
        save(k, c, n)

    cak, cac = ca("domain-ca")
    leaf("valid", cak, cac, dc_name, now - dt.timedelta(days=1), now + dt.timedelta(days=10))
    leaf("expired", cak, cac, dc_name, now - dt.timedelta(days=20), now - dt.timedelta(days=2))
    leaf("wrongname", cak, cac, "evil." + dc_name.split(".", 1)[-1], now - dt.timedelta(days=1), now + dt.timedelta(days=10))
    ok, oc = ca("other-ca")
    leaf("selfsigned", ok, oc, dc_name, now - dt.timedelta(days=1), now + dt.timedelta(days=10))
