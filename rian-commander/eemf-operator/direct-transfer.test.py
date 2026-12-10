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
import socket
from unittest.mock import patch
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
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


def issue_grant(key, claims):
    raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    return direct._b64(raw) + "." + direct._b64(key.sign(raw))


class GrantSignatureTest(unittest.TestCase):
    def setUp(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.claims = dict(id=str(uuid4()), source_device="source", target_device="target",
                           source_root_id="research", root_id="inbox", target_endpoint="https://100.64.0.2:38443",
                           relative_path="probe.bin", size=4352, sha256="b"*64,
                           source_cert_sha256="a"*64, expires=int(time.time()) + 300)
        self.token = issue_grant(self.key, self.claims)

    def verify(self, token, **scope):
        args = dict(target_device="target", root_id="inbox", peer_cert_sha="a"*64, revoked=set())
        args.update(scope)
        return direct.verify_grant(self.public, token, **args)

    def test_authentic_scope_and_canonical_encoding(self):
        self.assertEqual(self.verify(self.token), self.claims)
        for token in (self.token + "=", self.token + ".", self.token[:-5],
                      issue_grant(ed25519.Ed25519PrivateKey.generate(), self.claims)):
            with self.assertRaises(direct.DirectError):
                self.verify(token)

    def test_every_bound_field_is_signed(self):
        for name, value in self.claims.items():
            with self.subTest(field=name):
                raw = json.dumps(dict(self.claims, **{name: value+1 if type(value) is int else value+"x"})).encode()
                with self.assertRaises(direct.DirectError):
                    self.verify(direct._b64(raw) + "." + self.token.split(".")[1])

    def test_expiry_revocation_recipient_and_peer(self):
        for scope in (dict(target_device="other"), dict(root_id="other"), dict(peer_cert_sha="f"*64),
                      dict(revoked={self.claims["id"]})):
            with self.assertRaises(direct.DirectError):
                self.verify(self.token, **scope)
        for change in (dict(expires=int(time.time())-1), dict(relative_path="../private"),
                       dict(source_root_id="../root"), dict(expires=int(time.time())+3600)):
            with self.assertRaises(direct.DirectError):
                self.verify(issue_grant(self.key, dict(self.claims, **change)))

    def test_source_rejects_task_outside_signed_scope(self):
        task = dict(kind="direct_send", request_id=self.claims["id"], source_root_id="research",
                    source_path="probe.bin", target_endpoint=self.claims["target_endpoint"], grant=self.token)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("probe.bin", "other.bin"):
                (root / name).touch()
            roots = {"research": root, "other": root}
            for change, device in (({}, "other"), (dict(request_id=str(uuid4())), "source"),
                                   (dict(source_root_id="other"), "source"), (dict(source_path="other.bin"), "source"),
                                   (dict(target_endpoint="https://100.64.0.3:38443"), "source")):
                with self.subTest(change=change, device=device), self.assertRaisesRegex(direct.DirectError, "SOURCE_SCOPE_MISMATCH"):
                    direct._source_task(None, dict(task, **change), roots, None, None, None, 0,
                                        None, None, None, None, self.public, device)

    def test_local_volume_guard_runs_before_inspecting_an_ordinary_file(self):
        task = dict(kind="direct_inspect", request_id=self.claims["id"], source_root_id="research",
                    source_path="probe.bin")
        with self.assertRaisesRegex(direct.DirectError, "EXTERNAL_MOUNT_ATTESTATION_FAILED"):
            direct._source_task(None, task, {"research": "."}, None, None, None, 0, None,
                                None, lambda *_: False, None, self.public, "source")

    def test_node_signature_verifies_in_python(self):
        import subprocess
        script = 'const c=require("node:crypto"),k=c.generateKeyPairSync("ed25519");' + (
            'const b=Buffer.from(process.argv[1]);console.log(JSON.stringify(['
            'k.publicKey.export({format:"pem",type:"spki"}),b.toString("base64url")+"."+'
            'c.sign(null,b,k.privateKey).toString("base64url")]))')
        pem, token = json.loads(subprocess.check_output(["node","-e",script,json.dumps(self.claims)]))
        self.public = serialization.load_pem_public_key(pem.encode())
        self.assertEqual(self.verify(token), self.claims)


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
        self.server_sha = hashlib.sha256(certs["server"].public_bytes(serialization.Encoding.DER)).hexdigest()
        self.client_sha = hashlib.sha256(certs["client"].public_bytes(serialization.Encoding.DER)).hexdigest()
        server_tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(base / "ca.pem"))
        server_tls.load_cert_chain(base / "server.pem", base / "server.key")
        server_tls.verify_mode = ssl.CERT_REQUIRED
        self.client_tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(base / "ca.pem"))
        self.client_tls.load_cert_chain(base / "client.pem", base / "client.key")
        self.signer = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self.signer.public_key()
        anchor = Path(self.tmp.name).anchor
        self.server = direct.DirectReceiver(("127.0.0.1", 0), tls_context=server_tls, public_key=self.public_key,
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
        claims = {"target_endpoint": self.url, "source_root_id": "research", "id": str(uuid4()), "source_device": "mac", "target_device": "eem", "root_id": "external-1",
                  "relative_path": relative, "size": path.stat().st_size, "sha256": direct.file_sha(path),
                  "expires": expires or int(time.time()) + 600, "source_cert_sha256": self.client_sha}
        return issue_grant(self.signer, claims), claims

    def test_resume_scope_revocation_and_no_overwrite(self):
        relative = "Project/model.bin"
        path = self.source / relative
        path.parent.mkdir()
        with open(path, "wb") as stream:
            stream.write(os.urandom(direct.CHUNK * 2 + 37))
        grant, claims = self.grant(relative)
        args = dict(address=self.url, tls_context=self.client_tls, grant=grant, source_root=self.source, relative_path=relative)
        interrupted = direct.send_file(public_key=self.public_key, **args, stop_after_chunks=1)
        self.assertEqual(interrupted, {"state": "INTERRUPTED", "next": 1})
        part = self.dest / ".rian-direct-incomplete" / (claims["id"] + ".part")
        with open(part, "ab") as stream:
            stream.write(b"uncommitted-tail")
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(path), direct.file_sha(self.dest / relative))
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"], "ALREADY_PRESENT")
        self.assertEqual(direct.file_sha(path), claims["sha256"])
        self.server.revoked.add(claims["id"])
        with self.assertRaises(direct.DirectError):
            direct.send_file(public_key=self.public_key, **args)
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
            return direct.send_file(public_key=self.public_key, address=self.url,tls_context=self.client_tls,grant=issue_grant(self.signer,g),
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
            claims = {"target_endpoint":self.url,"source_root_id":"research", "id":str(uuid4()), "source_device":"mac","target_device":"eem","root_id":"external-1",
                      "relative_path":entry["path"],"entry_type":entry["type"],"size":entry["size"],
                      "sha256":entry["sha256"],"expires":int(time.time())+600,"source_cert_sha256":self.client_sha}
            direct.send_file(public_key=self.public_key, address=self.url,tls_context=self.client_tls,grant=issue_grant(self.signer,claims),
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
                direct.send_file(public_key=self.public_key, **args)
        direct.send_file(public_key=self.public_key, **args,stop_after_chunks=1)
        partial=self.dest / ".rian-direct-incomplete" / (g["id"]+".part")
        with partial.open("r+b") as f:
            b=f.read(1); f.seek(0); f.write(bytes([b[0]^1]))
        self.assertFalse((self.dest/path.name).exists())
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"],"DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / path.name),g["sha256"])

    def test_existing_different_file_is_preserved(self):
        (self.source / "conflict.bin").write_bytes(b"approved-source")
        (self.dest / "conflict.bin").write_bytes(b"preexisting-other")
        grant, _ = self.grant("conflict.bin")
        with self.assertRaises(direct.DirectError):
            direct.send_file(public_key=self.public_key, address=self.url, tls_context=self.client_tls, grant=grant,
                             source_root=self.source, relative_path="conflict.bin")
        self.assertEqual((self.dest / "conflict.bin").read_bytes(), b"preexisting-other")

    def test_path_and_expired_grant_denied(self):
        for value in ("../secret", "safe/../../secret", "D:/work", "safe/.ssh/key", "safe/file.pst"):
            with self.assertRaises(direct.DirectError):
                direct.safe_relative(value)
        (self.source / "tiny.bin").write_bytes(b"test")
        grant, _ = self.grant("tiny.bin", expires=int(time.time()) - 1)
        with self.assertRaises(direct.DirectError):
            direct.send_file(public_key=self.public_key, address=self.url, tls_context=self.client_tls, grant=grant,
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
        result = direct.send_batch(public_key=self.public_key, address=self.url, tls_context=self.client_tls, source_root=self.source, files=items)
        self.assertEqual(result["state"], "DELIVERED")
        self.assertEqual((self.dest / "Research" / "sub" / "a.bin").read_bytes(), b"first")
        self.assertEqual((self.dest / "Research" / "sub" / "b.bin").read_bytes(), b"second")

    def test_revoked_while_paused_blocks_resume(self):
        path = self.source / "paused.bin"
        path.write_bytes(os.urandom(direct.CHUNK + 17))
        grant, claims = self.grant("paused.bin")
        args = dict(address=self.url, tls_context=self.client_tls, grant=grant,
                    source_root=self.source, relative_path="paused.bin")
        self.assertEqual(direct.send_file(public_key=self.public_key, **args, stop_after_chunks=1)["state"], "INTERRUPTED")
        self.server.grant_active = lambda _id, _grant_sha: False
        with self.assertRaises(direct.DirectError):
            direct.send_file(public_key=self.public_key, **args)
        self.assertFalse((self.dest / "paused.bin").exists())
        self.server.grant_active = lambda _id, _grant_sha: True
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"], "DELIVERED")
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
        self.assertEqual(direct.run_source_once(control, {"research": self.source}, self.client_tls, public_key=self.public_key, source_device="mac")["state"],
                         "AWAITING_APPROVAL")
        self.assertEqual(control.posted[0][1], {"size_bytes": 1024, "sha256": claims["sha256"]})
        self.assertEqual(direct.run_source_once(control, {"research": self.source}, self.client_tls, public_key=self.public_key, source_device="mac")["state"],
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
        for message in ("pong from target via peer-relay device\n", "pong from target\n"):
            with patch.object(direct.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=message)):
                with self.assertRaisesRegex(direct.DirectError, "DIRECT_CONNECTIVITY_UNVERIFIED"):
                    direct.tailnet_preflight(address, tailscale_binary=__file__)

    def file_args(self, size=None):
        (self.source / "fault.bin").write_bytes(os.urandom(size or direct.CHUNK + 37))
        grant, claims = self.grant("fault.bin")
        return dict(address=self.url, tls_context=self.client_tls, grant=grant,
                    source_root=self.source, relative_path="fault.bin", retry_delay=0), claims

    def test_lost_chunk_ack_resumes_without_duplicate_append(self):
        args, claims = self.file_args()
        original = direct._Handler._reply
        dropped = []
        events = []

        def lose_reply(handler, code, obj):
            if obj.get("state") == "STORED" and not dropped:
                dropped.append(True)
                handler.close_connection = True
                handler.connection.shutdown(socket.SHUT_RDWR)
                handler.connection.close()
                return
            return original(handler, code, obj)

        with patch.object(direct._Handler, "_reply", lose_reply):
            result = direct.send_file(public_key=self.public_key, **args, telemetry=events.append)
        self.assertEqual(result["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / "fault.bin"), claims["sha256"])
        self.assertEqual(events[-1]["reconnects"], 1)
        self.assertEqual(events[-1]["sent_bytes"], claims["size"])

    def test_windowed_resume_and_commit_keep_volume_guard(self):
        args, claims = self.file_args(3 * direct.CHUNK + 17)
        checked = []
        def source_guard():
            checked.append(True)
        with patch.object(direct, "LOCAL_VERIFY_WINDOW", direct.CHUNK):
            partial = direct.send_file(public_key=self.public_key, **args, stop_after_chunks=3)
            self.assertEqual(partial["next"], 3)
            result = direct.send_file(public_key=self.public_key, **args, source_verified=source_guard)
        self.assertEqual(result["state"], "DELIVERED")
        # Three resume windows, the last chunk, and four commit windows.
        self.assertGreaterEqual(len(checked), 8)
        self.assertEqual(direct.file_sha(self.dest / "fault.bin"), claims["sha256"])

    def test_network_failure_has_bounded_retries(self):
        args, _ = self.file_args(37)
        with patch.object(direct.http.client.HTTPSConnection, "request", side_effect=ConnectionResetError) as calls:
            with self.assertRaisesRegex(direct.DirectError, "RECONNECT_LIMIT_REACHED"):
                direct.send_file(public_key=self.public_key, **args, max_reconnects=2)
        self.assertEqual(calls.call_count, 3)
        self.assertFalse((self.dest / "fault.bin").exists())

    def test_lost_final_ack_reconciles_control_receipt_without_reopening_grant(self):
        args, claims = self.file_args(37)
        delivered = []
        self.server.grant_active = lambda *_: not delivered
        self.server.on_delivered = lambda *_: delivered.append(True) or True
        original = direct._Handler._reply

        def lose_final(handler, code, obj):
            if obj.get("state") == "DELIVERED":
                handler.close_connection = True
                handler.connection.shutdown(socket.SHUT_RDWR)
                handler.connection.close()
                return
            return original(handler, code, obj)

        receipt = lambda: {"request_id": claims["id"], "state": "DELIVERED" if delivered else "TRANSFERRING",
                           "sha256": claims["sha256"], "size_bytes": claims["size"], "target_device": "eem"}
        with patch.object(direct._Handler, "_reply", lose_final):
            result = direct.send_file(public_key=self.public_key, **args, delivery_receipt=receipt)
        self.assertEqual(result["confirmed_by"], "CONTROL_PLANE_RECEIPT")
        self.assertFalse(self.server.grant_active())
        self.assertEqual(len(delivered), 1)

    def test_disk_full_after_preflight_keeps_only_committed_chunks(self):
        args, claims = self.file_args()
        real_disk = direct.shutil.disk_usage
        count = [0]

        def space(path):
            count[0] += 1
            return real_disk(path) if count[0] <= 2 else SimpleNamespace(free=0)

        with patch.object(direct.shutil, "disk_usage", side_effect=space):
            with self.assertRaisesRegex(direct.DirectError, "INSUFFICIENT_SPACE"):
                direct.send_file(public_key=self.public_key, **args)
        self.assertFalse((self.dest / "fault.bin").exists())
        journal = self.dest / ".rian-direct-incomplete" / (claims["id"] + ".json")
        self.assertEqual(json.loads(journal.read_text())["next"], 1)
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"], "DELIVERED")

    def test_corruption_after_resume_scan_is_never_published(self):
        args, claims = self.file_args()
        part = self.dest / ".rian-direct-incomplete" / (claims["id"] + ".part")
        def damage(index, _count, _seconds):
            if index == 0:
                with part.open("r+b") as stream:
                    stream.write(b"damaged")
        with self.assertRaisesRegex(direct.DirectError, "FULL_FILE_HASH_MISMATCH"):
            direct.send_file(public_key=self.public_key, **args, progress=damage)
        self.assertFalse((self.dest / "fault.bin").exists())
        self.assertEqual(direct.file_sha(self.source / "fault.bin"), claims["sha256"])

    def test_renewal_preserves_exact_scope_and_pin_is_enforced(self):
        args, claims = self.file_args(37)
        claims["expires"] = int(time.time()) + 30
        args["grant"] = issue_grant(self.signer, claims)
        renewed = []
        def renew(old):
            renewed.append(True)
            return issue_grant(self.signer, dict(old, expires=int(time.time()) + 600))
        self.assertEqual(direct.send_file(public_key=self.public_key, **args, renew=renew)["state"], "DELIVERED")
        self.assertEqual(len(renewed), 1)
        with self.assertRaisesRegex(direct.DirectError, "RENEWAL_SCOPE_MISMATCH"):
            direct.send_file(public_key=self.public_key, **args, renew=lambda old: issue_grant(self.signer,
                dict(old, relative_path="different.bin", expires=int(time.time()) + 600)))
        with self.assertRaisesRegex(direct.DirectError, "PEER_CERTIFICATE_MISMATCH"):
            direct.send_file(public_key=self.public_key, **args, renew=renew, peer_certificate="0" * 64)

    def test_revocation_during_final_hash_prevents_atomic_commit(self):
        args, _ = self.file_args(37)
        verify = direct._Handler._verify_window

        def revoke_at_hash(handler, grant, token, path):
            result = verify(handler, grant, token, path)
            if str(path).endswith(".part"):
                self.server.grant_active = lambda *_: False
            return result

        with patch.object(direct._Handler, "_verify_window", revoke_at_hash):
            with self.assertRaisesRegex(direct.DirectError, "GRANT_REVOKED"):
                direct.send_file(public_key=self.public_key, **args)
        self.assertFalse((self.dest / "fault.bin").exists())

    def test_expiry_during_final_hash_prevents_atomic_commit(self):
        args, claims = self.file_args(37)
        verify, real_time = direct._Handler._verify_window, direct.time.time
        expired = [False]

        def expire_at_hash(handler, grant, token, path):
            result = verify(handler, grant, token, path)
            if str(path).endswith(".part"):
                expired[0] = True
            return result

        with patch.object(direct._Handler, "_verify_window", expire_at_hash), patch.object(
                direct.time, "time", side_effect=lambda: claims["expires"] + 1 if expired[0] else real_time()):
            with self.assertRaisesRegex(direct.DirectError, "GRANT_DENIED"):
                direct.send_file(public_key=self.public_key, **args)
        self.assertFalse((self.dest / "fault.bin").exists())

    def test_rate_limit_telemetry_and_cancel(self):
        args, claims = self.file_args(1024 * 1024)
        events = []
        start = time.monotonic()
        direct.send_file(public_key=self.public_key, **args, rate_limit_bps=2 * 1024**2, telemetry=events.append)
        self.assertGreaterEqual(time.monotonic() - start, 0.48)
        self.assertEqual(events[-1]["committed_bytes"], claims["size"])
        self.assertEqual(events[-1]["eta_seconds"], 0)
        self.assertEqual(events[-1]["transport"], "LOOPBACK_TEST")
        cancel = threading.Event()
        cancel.set()
        with self.assertRaisesRegex(direct.DirectError, "TRANSFER_CANCELLED"):
            direct.send_file(public_key=self.public_key, **args, cancel_event=cancel)

    def test_receiver_restart_resumes_durable_checkpoint(self):
        args, claims = self.file_args()
        direct.send_file(public_key=self.public_key, **args, stop_after_chunks=1)
        old = self.server
        tls_context = old.socket.context
        old.shutdown()
        old.server_close()
        # The signed endpoint includes its port. Restart the fixture on exactly that endpoint.
        self.server = direct.DirectReceiver(old.server_address, tls_context=tls_context,
            public_key=self.public_key, target_device="eem", root_id="external-1", destination_root=self.dest,
            mount_anchor=self.dest.anchor, allow_loopback=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.assertEqual(args["address"], "https://127.0.0.1:" + str(self.server.server_address[1]))
        self.assertEqual(direct.send_file(public_key=self.public_key, **args)["state"], "DELIVERED")
        self.assertEqual(direct.file_sha(self.dest / "fault.bin"), claims["sha256"])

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
        result = direct.send_file(public_key=self.public_key, address=self.url, tls_context=self.client_tls, grant=grant,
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
