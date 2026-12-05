"""Loopback mTLS process test for the Commander V2 direct data plane."""
import hashlib
import importlib.util
import ipaddress
import os
from pathlib import Path
import ssl
import tempfile
import threading
import time
import unittest
import json
from unittest.mock import patch
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

spec = importlib.util.spec_from_file_location("direct_transfer", Path(__file__).with_name("direct-transfer.py"))
direct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(direct)


def cert(name, key, issuer, issuer_key, *, server=False):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
               .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if server else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


class DirectTransferTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.source, self.dest = base / "source", base / "dest"
        self.source.mkdir()
        self.dest.mkdir()
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
        now = datetime.now(timezone.utc)
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(ca_key, hashes.SHA256()))
        (base / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        self.ca, self.ca_key = ca, ca_key
        certs = {}
        for name, is_server in (("server", True), ("client", False)):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            issued = cert(name, key, ca_name, ca_key, server=is_server)
            (base / (name + ".pem")).write_bytes(issued.public_bytes(serialization.Encoding.PEM))
            (base / (name + ".key")).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                       serialization.NoEncryption()))
            certs[name] = issued
        self.client_sha = hashlib.sha256(certs["client"].public_bytes(serialization.Encoding.DER)).hexdigest()
        server_tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(base / "ca.pem"))
        server_tls.load_cert_chain(base / "server.pem", base / "server.key")
        server_tls.verify_mode = ssl.CERT_REQUIRED
        self.client_tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(base / "ca.pem"))
        self.client_tls.load_cert_chain(base / "client.pem", base / "client.key")
        self.secret = os.urandom(32)
        anchor = Path(self.tmp.name).anchor
        self.server = direct.DirectReceiver(("127.0.0.1", 0), tls_context=server_tls, secret=self.secret,
                                            target_device="eem", root_id="external-1", destination_root=self.dest,
                                            mount_anchor=anchor, allow_loopback=True)
        self.server_tls = server_tls
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "https://127.0.0.1:" + str(self.server.server_address[1])

    def grant(self, relative, *, expires=None):
        path = self.source / relative
        claims = {"id": str(uuid4()), "source_device": "mac", "target_device": "eem", "root_id": "external-1",
                  "relative_path": relative, "size": path.stat().st_size, "sha256": direct.file_sha(path),
                  "expires": expires or int(time.time()) + 600, "source_cert_sha256": self.client_sha}
        return direct.issue_grant(self.secret, claims), claims

    def test_resume_scope_revocation_and_no_overwrite(self):
        relative = "Project/model.bin"
        path = self.source / relative
        path.parent.mkdir()
        with open(path, "wb") as stream:
            stream.write(os.urandom(direct.CHUNK * 2 + 37))
        grant, claims = self.grant(relative)
        args = dict(address=self.url, tls_context=self.client_tls, grant=grant, source_root=self.source, relative_path=relative)
        interrupted = direct.send_file(**args, stop_after_chunks=1)
        self.assertEqual(interrupted, {"state": "INTERRUPTED", "next": 1})
        part = self.dest / ".rian-direct-incomplete" / (claims["id"] + ".part")
        with open(part, "ab") as stream:
            stream.write(b"uncommitted-tail")
        self.assertEqual(direct.send_file(**args)["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(path), direct.file_sha(self.dest / relative))
        self.assertEqual(direct.send_file(**args)["state"], "ALREADY_PRESENT")
        self.assertEqual(direct.file_sha(path), claims["sha256"])
        self.server.revoked.add(claims["id"])
        with self.assertRaises(direct.DirectError):
            direct.send_file(**args)
        self.assertEqual(direct.file_sha(self.dest / relative), claims["sha256"])

    def test_device_enrollment_and_hot_revocation(self):
        import direct_profile
        from cryptography.hazmat.primitives.asymmetric import ec
        spec = importlib.util.spec_from_file_location("rian_cert", Path(__file__).with_name("direct-cert.py"))
        cert_tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cert_tool)
        name, ip = cert_tool.identity("source-device","100.64.0.1")
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder().subject_name(name)
               .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip)]),False).sign(key,hashes.SHA256()))
        enrollment = {"device":"source-device","address":str(ip),"roles":["source"],
                      "approved_csr_sha256":hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()}
        pem = csr.public_bytes(serialization.Encoding.PEM)
        with self.assertRaisesRegex(ValueError,"ENROLLMENT_MISMATCH"):
            cert_tool.issue(self.ca,self.ca_key,pem,dict(enrollment,device="other-device"))
        leaf = cert_tool.issue(self.ca,self.ca_key,pem,enrollment)
        now = datetime.now(timezone.utc)
        crl = (x509.CertificateRevocationListBuilder().issuer_name(self.ca.subject)
               .last_update(now-timedelta(minutes=1)).next_update(now+timedelta(days=1))
               .add_extension(x509.CRLNumber(1),False).sign(self.ca_key,hashes.SHA256()))
        path = Path(self.tmp.name)/"valid.crl"
        path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        active = direct_profile.revocation_check({"ca":str(path.with_name("ca.pem")),"crl":str(path)})
        der = leaf.public_bytes(serialization.Encoding.DER)
        self.assertTrue(active(der))
        path.write_bytes(cert_tool.revoke(self.ca,self.ca_key,crl,leaf).public_bytes(serialization.Encoding.PEM))
        self.assertFalse(active(der))
        path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        self.assertFalse(active(der))

    def test_new_version_can_reuse_verified_content_without_network_chunks(self):
        src = self.source / "weights.bin"
        src.write_bytes(b"same immutable synthetic weights")
        _, claims = self.grant(src.name)
        old = dict(claims,entry_type="file",destination_path="project/v1/weights.bin")
        def send(g,progress=None):
            return direct.send_file(address=self.url,tls_context=self.client_tls,grant=direct.issue_grant(self.secret,g),
                                    source_root=self.source,relative_path=src.name,progress=progress)
        self.assertEqual(send(old)["state"],"DELIVERED")
        new = dict(old,id=str(uuid4()),destination_path="project/v2/weights.bin",reuse_id=old["id"])
        self.assertEqual(send(new,lambda *_:self.fail("duplicate chunk sent"))["state"],"ALREADY_PRESENT")
        self.assertEqual(direct.file_sha(self.dest / new["destination_path"]),claims["sha256"])

    def test_release_preserves_empty_directory_and_zero_file(self):
        folder = self.source / "project"
        folder.mkdir()
        (folder / "empty").mkdir()
        (folder / "zero.bin").touch()
        (folder / "unreleased.bin").write_bytes(b"private")
        approved = {"project/zero.bin":hashlib.sha256(b"").hexdigest()}
        entries = direct.inspect_release(self.source, "project", approved, ["project/empty"])
        self.assertEqual([e["path"] for e in entries], ["project", "project/empty", "project/zero.bin"])
        for entry in entries:
            claims = {"id":str(uuid4()), "source_device":"mac","target_device":"eem","root_id":"external-1",
                      "relative_path":entry["path"],"entry_type":entry["type"],"size":entry["size"],
                      "sha256":entry["sha256"],"expires":int(time.time())+600,"source_cert_sha256":self.client_sha}
            direct.send_file(address=self.url,tls_context=self.client_tls,grant=direct.issue_grant(self.secret,claims),
                             source_root=self.source,relative_path=entry["path"])
        self.assertTrue((self.dest / "project/empty").is_dir())
        self.assertEqual((self.dest / "project/zero.bin").read_bytes(),b"")
        self.assertFalse((self.dest / "project/unreleased.bin").exists())
        (folder / "zero.bin").write_bytes(b"new")
        with self.assertRaisesRegex(direct.DirectError,"RELEASE_HASH_MISMATCH"):
            direct.inspect_release(self.source,"project",approved,[])

    def test_corruption_and_full_disk_do_not_publish(self):
        path=self.source / "damaged.bin"
        path.write_bytes(os.urandom(direct.CHUNK+1))
        token,g=self.grant(path.name)
        args=dict(address=self.url,tls_context=self.client_tls,grant=token,source_root=self.source,relative_path=path.name)
        with patch.object(direct.shutil,"disk_usage",return_value=SimpleNamespace(free=1)):
            with self.assertRaisesRegex(direct.DirectError,"INSUFFICIENT_SPACE"):
                direct.send_file(**args)
        direct.send_file(**args,stop_after_chunks=1)
        partial=self.dest / ".rian-direct-incomplete" / (g["id"]+".part")
        with partial.open("r+b") as f:
            b=f.read(1); f.seek(0); f.write(bytes([b[0]^1]))
        self.assertFalse((self.dest/path.name).exists())
        self.assertEqual(direct.send_file(**args)["state"],"DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / path.name),g["sha256"])

    def test_existing_different_file_is_preserved(self):
        (self.source / "conflict.bin").write_bytes(b"approved-source")
        (self.dest / "conflict.bin").write_bytes(b"preexisting-other")
        grant, _ = self.grant("conflict.bin")
        with self.assertRaises(direct.DirectError):
            direct.send_file(address=self.url, tls_context=self.client_tls, grant=grant,
                             source_root=self.source, relative_path="conflict.bin")
        self.assertEqual((self.dest / "conflict.bin").read_bytes(), b"preexisting-other")

    def test_path_and_expired_grant_denied(self):
        for value in ("../secret", "safe/../../secret", "D:/work", "safe/.ssh/key", "safe/file.pst"):
            with self.assertRaises(direct.DirectError):
                direct.safe_relative(value)
        (self.source / "tiny.bin").write_bytes(b"test")
        grant, _ = self.grant("tiny.bin", expires=int(time.time()) - 1)
        with self.assertRaises(direct.DirectError):
            direct.send_file(address=self.url, tls_context=self.client_tls, grant=grant,
                             source_root=self.source, relative_path="tiny.bin")
        self.assertFalse((self.dest / "tiny.bin").exists())

    def test_folder_manifest_and_batch_preserve_tree(self):
        folder = self.source / "Research" / "sub"
        folder.mkdir(parents=True)
        (folder / "a.bin").write_bytes(b"first")
        (folder / "b.bin").write_bytes(b"second")
        manifest = direct.inspect_tree(self.source, "Research")
        self.assertEqual([m["relative_path"] for m in manifest],
                         ["Research/sub/a.bin", "Research/sub/b.bin"])
        items = [{"relative_path": m["relative_path"], "grant": self.grant(m["relative_path"])[0]}
                 for m in manifest]
        result = direct.send_batch(address=self.url, tls_context=self.client_tls, source_root=self.source, files=items)
        self.assertEqual(result["state"], "DELIVERED")
        self.assertEqual((self.dest / "Research" / "sub" / "a.bin").read_bytes(), b"first")
        self.assertEqual((self.dest / "Research" / "sub" / "b.bin").read_bytes(), b"second")

    def test_revoked_while_paused_blocks_resume(self):
        path = self.source / "paused.bin"
        path.write_bytes(os.urandom(direct.CHUNK + 17))
        grant, claims = self.grant("paused.bin")
        args = dict(address=self.url, tls_context=self.client_tls, grant=grant,
                    source_root=self.source, relative_path="paused.bin")
        self.assertEqual(direct.send_file(**args, stop_after_chunks=1)["state"], "INTERRUPTED")
        self.server.grant_active = lambda _id, _grant_sha: False
        with self.assertRaises(direct.DirectError):
            direct.send_file(**args)
        self.assertFalse((self.dest / "paused.bin").exists())
        self.server.grant_active = lambda _id, _grant_sha: True
        self.assertEqual(direct.send_file(**args)["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / "paused.bin"), claims["sha256"])

    def test_control_task_runner_sends_only_manifest_and_progress(self):
        relative = "scope/sample.bin"
        path = self.source / relative
        path.parent.mkdir()
        path.write_bytes(os.urandom(1024))
        grant, claims = self.grant(relative)

        class Control:
            def __init__(self):
                self.stage = 0
                self.posted = []

            def request(self, method, route, data=None):
                if method == "GET":
                    self.stage += 1
                    return {"kind": "direct_inspect" if self.stage == 1 else "direct_send",
                            "request_id": claims["id"], "source_root_id": "research", "source_path": relative,
                            "target_endpoint": self_url, "grant": grant}
                self.posted.append((route, data))
                return {"state": "AWAITING_APPROVAL"}

        self_url = self.url
        control = Control()
        self.assertEqual(direct.run_source_once(control, {"research": self.source}, self.client_tls)["state"],
                         "AWAITING_APPROVAL")
        self.assertEqual(control.posted[0][1], {"size_bytes": 1024, "sha256": claims["sha256"]})
        self.assertEqual(direct.run_source_once(control, {"research": self.source}, self.client_tls)["state"],
                         "DELIVERED")
        self.assertTrue(any(route.endswith("/progress") for route, _ in control.posted))
        self.assertEqual(direct.file_sha(self.dest / relative), claims["sha256"])

    def test_tailnet_preflight_distinguishes_derp_and_direct(self):
        address = "https://100.112.91.106:38443"
        with patch.object(direct.subprocess, "run", return_value=SimpleNamespace(
                returncode=1, stdout="pong from target via DERP(tok)\ndirect connection not established\n")):
            with self.assertRaises(direct.DirectError):
                direct.tailnet_preflight(address, tailscale_binary=__file__)
        with patch.object(direct.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout="pong from target via 192.0.2.1:41641\n")):
            self.assertEqual(direct.tailnet_preflight(address, tailscale_binary=__file__), "DIRECT")

    @unittest.skipUnless(os.environ.get("RIAN_DIRECT_BENCHMARK_MIB"), "opt-in synthetic benchmark")
    def test_synthetic_benchmark(self):
        size_mib = int(os.environ["RIAN_DIRECT_BENCHMARK_MIB"])
        path = self.source / "synthetic.bin"
        block = os.urandom(direct.CHUNK)
        with open(path, "wb") as stream:
            for _ in range(size_mib // 4):
                stream.write(block)
            stream.write(block[:(size_mib % 4) * 1024 * 1024])
        grant, claims = self.grant("synthetic.bin")
        wall, cpu = time.perf_counter(), time.process_time()
        rates = []
        result = direct.send_file(address=self.url, tls_context=self.client_tls, grant=grant,
                                  source_root=self.source, relative_path="synthetic.bin",
                                  progress=lambda _i, n, seconds: rates.append(n / seconds / 1024**2))
        seconds, cpu_seconds = time.perf_counter() - wall, time.process_time() - cpu
        self.assertEqual(result["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / "synthetic.bin"), claims["sha256"])
        print(json.dumps({"synthetic_mib": size_mib, "seconds": round(seconds, 3),
                          "average_mib_s": round(size_mib / seconds, 2),
                          "fastest_chunk_mib_s": round(max(rates), 2), "cpu_seconds": round(cpu_seconds, 3),
                          "sha256": claims["sha256"], "source_preserved": path.exists(),
                          "transport": "loopback-mtls"}), flush=True)


if __name__ == "__main__":
    unittest.main()
