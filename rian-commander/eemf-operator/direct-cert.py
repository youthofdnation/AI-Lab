"""Offline tooling for an existing Commander device CA and reviewed device enrollment."""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re

from direct_credentials import private_acl, private_path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def save_new(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def identity(device, address):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", device) or ipaddress.ip_address(address) not in TAILNET:
        raise ValueError("INVALID_ENROLLMENT")
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device)]), ipaddress.ip_address(address)


def device_request(device, address, key_file, csr_file):
    subject, ip = identity(device, address)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(subject)
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip)]), critical=False)
           .sign(key, hashes.SHA256()))
    if os.name == "nt":
        private_acl(Path(key_file).resolve().parent)
    # Create the key only in the account-private Commander credentials directory.
    save_new(key_file, key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    save_new(csr_file, csr.public_bytes(PEM))
    return hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()


def issue(ca, key, csr_bytes, enrollment):
    csr = x509.load_pem_x509_csr(csr_bytes)
    subject, ip = identity(enrollment["device"], enrollment["address"])
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    fingerprint = hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()
    if (not csr.is_signature_valid or csr.subject != subject or list(san) != [x509.IPAddress(ip)]
            or fingerprint != enrollment["approved_csr_sha256"] or not isinstance(csr.public_key(), ec.EllipticCurvePublicKey)):
        raise ValueError("ENROLLMENT_MISMATCH")
    roles = {"source":ExtendedKeyUsageOID.CLIENT_AUTH, "receiver":ExtendedKeyUsageOID.SERVER_AUTH}
    purposes = [roles[r] for r in enrollment["roles"]]
    if not purposes or len(set(purposes)) != len(purposes):
        raise ValueError("INVALID_ROLES")
    now = datetime.now(timezone.utc)
    if ca.not_valid_before_utc > now or ca.not_valid_after_utc <= now:
        raise ValueError("ISSUER_EXPIRED")
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != ca.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError("ISSUER_MISMATCH")
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(csr.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(min(now+timedelta(days=30), ca.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,None,None),critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),critical=False)
            .add_extension(x509.ExtendedKeyUsage(purposes), critical=False)
            .add_extension(san, critical=False).sign(key, hashes.SHA256()))


def revoke(ca,key,previous,leaf):
    now = datetime.now(timezone.utc)
    if previous.issuer != ca.subject or not previous.is_signature_valid(ca.public_key()):
        raise ValueError("CRL_ISSUER_MISMATCH")
    leaf.verify_directly_issued_by(ca)
    if leaf.serial_number in {c.serial_number for c in previous}:
        raise ValueError("CERTIFICATE_ALREADY_REVOKED")
    number = previous.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now)
           .next_update(min(now+timedelta(days=7),ca.not_valid_after_utc))
           .add_extension(x509.CRLNumber(number+1),critical=False))
    # Increment a full CRL only. Partial, indirect and delta lists have different semantics.
    if any(ext.oid not in (x509.ExtensionOID.CRL_NUMBER,x509.ExtensionOID.AUTHORITY_KEY_IDENTIFIER) for ext in previous.extensions):
        raise ValueError("FULL_CRL_REQUIRED")
    for old in previous:
        crl = crl.add_revoked_certificate(old)
    revoked = x509.RevokedCertificateBuilder().serial_number(leaf.serial_number).revocation_date(now).build()
    result = crl.add_revoked_certificate(revoked).sign(key,hashes.SHA256())
    if not result.is_signature_valid(ca.public_key()):
        raise ValueError("ISSUER_MISMATCH")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="op", required=True)
    csr = subs.add_parser("csr")
    for name in ("device","address","key","csr"):
        csr.add_argument("--"+name, required=True)
    cert = subs.add_parser("issue")
    for name in ("enrollment","ca","ca-key","csr","certificate"):
        cert.add_argument("--"+name, required=True)
    rev = subs.add_parser("revoke")
    for name in ("ca","ca-key","certificate","previous-crl","new-crl"):
        rev.add_argument("--"+name,required=True)
    args = parser.parse_args()
    if args.op == "csr":
        print(device_request(args.device, args.address, args.key, args.csr))
        return
    ca = x509.load_pem_x509_certificate(Path(args.ca).read_bytes())
    key = serialization.load_pem_private_key(private_path(args.ca_key).read_bytes(), getpass.getpass("CA key passphrase: ").encode())
    if args.op == "revoke":
        prev = x509.load_pem_x509_crl(Path(args.previous_crl).read_bytes())
        leaf = x509.load_pem_x509_certificate(Path(args.certificate).read_bytes())
        save_new(args.new_crl,revoke(ca,key,prev,leaf).public_bytes(PEM))
        return
    leaf = issue(ca,key,Path(args.csr).read_bytes(),json.loads(Path(args.enrollment).read_text("utf-8")))
    save_new(args.certificate, leaf.public_bytes(PEM))
    print(leaf.fingerprint(hashes.SHA256()).hex())


if __name__ == "__main__":
    main()
