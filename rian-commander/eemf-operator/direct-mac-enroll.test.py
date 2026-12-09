"""Device-enrollment checks in a private temporary home. No real agent is started."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("direct_mac_enroll",Path(__file__).with_name("direct-mac-enroll.py"))
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TailnetBinding(unittest.TestCase):
    def setUp(self):
        self.binding = module.checked_binding("nExampleNodeID", "example-mac.tailtest.ts.net.", "100.64.0.10")
        self.peer = dict(ID="nExampleNodeID", DNSName="example-mac.tailtest.ts.net.",
                         HostName="example-mac", TailscaleIPs=["100.64.0.10"])

    def test_alias_requires_the_whole_approved_tuple(self):
        details = {"Self": self.peer, "BackendState": "Running"}
        self.assertIsNone(module.peer_address(details, None))
        self.assertEqual(module.peer_address(details, self.binding), "100.64.0.10")
        for change in ({"ID": "nReplacement"}, {"DNSName": "example-mac.other.ts.net."},
                       {"HostName": "oui-macstudio"}, {"TailscaleIPs": ["100.64.0.11"]}):
            with self.subTest(change=change):
                self.assertIsNone(module.peer_address(dict(details, Self=dict(self.peer, **change)), self.binding))
        self.assertIsNone(module.peer_address(dict(details, BackendState="Stopped"), self.binding))
        self.assertEqual(module.peer_address(dict(details, Self=dict(self.peer, HostName=module.DEVICE)), None),
                         "100.64.0.10")

    def test_rejects_unscoped_bindings(self):
        for node, dns, ip in (("", "example-mac.tailtest.ts.net", "100.64.0.10"),
                              ("nNode", "*.tailtest.ts.net", "100.64.0.10"),
                              ("nNode", "example-mac.tailtest.ts.net", "192.168.1.1")):
            with self.subTest(node=node, dns=dns, ip=ip), self.assertRaises(ValueError):
                module.checked_binding(node, dns, ip)


@unittest.skipUnless(os.name=="posix","POSIX device-file permissions")
class Enrollment(unittest.TestCase):
    def test_binding_file_permissions_and_upgrade_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            binding = module.checked_binding("nTest", "mac.tailtest.ts.net", "100.64.0.9")
            old_digest = hashlib.sha256(b"old").hexdigest()
            with patch.object(module, "BASE", base), patch.object(module, "PREVIOUS_RUNNER_SHA256", old_digest):
                self.assertIsNone(module.read_binding())
                pin = base / "approved-tailnet.json"
                module.install_once(pin, json.dumps(binding).encode())
                self.assertEqual(binding, module.read_binding())
                pin.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "PRIVATE_BINDING_REQUIRED"):
                    module.read_binding()
                runner = base / "direct-mac-enroll.py"
                module.install_once(runner, b"old")
                (base / "profile.json").touch()
                with self.assertRaisesRegex(ValueError, "CONFLICT"):
                    module.install_runner(runner, b"new", binding)
                (base / "profile.json").unlink()
                module.install_runner(runner, b"new", binding)
                module.install_runner(runner, b"new", binding)
                self.assertEqual(runner.read_bytes(), b"new")
                with self.assertRaisesRegex(ValueError, "CONFLICT"):
                    module.install_runner(runner, b"unexpected", binding)

    def test_private_key_and_token_stay_local_and_retries_preserve_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            shared=base/"handoff"
            with patch.object(module,"BASE",base),patch.object(module,"EXCHANGE",shared):
                first=module.publish_request("100.64.0.10")
                self.assertEqual(first,module.publish_request("100.64.0.10"))
                request=json.loads((shared/"mac-request.json").read_text())
                self.assertEqual(set(request),{"device","address","roles","csr_sha256","csr_pem","agent_token_sha256",
                                              "requested_volume_id","engine_commit"})
                self.assertEqual(list(shared.iterdir()),[shared/"mac-request.json"])
                token=(base/"identity/agent.token").read_bytes()
                self.assertEqual(hashlib.sha256(token).hexdigest(),request["agent_token_sha256"])
                self.assertNotIn(token,(shared/"mac-request.json").read_bytes())
                self.assertNotIn(b"PRIVATE KEY",(shared/"mac-request.json").read_bytes())
                for n in ("agent.token","device.key"):
                    self.assertEqual(stat.S_IMODE((base/"identity"/n).stat().st_mode),0o600)
                text=subprocess.check_output([module.OPENSSL,"req","-in",str(base/"identity/device.csr"),"-text","-noout"]).decode()
                self.assertIn(module.DEVICE,text)
                self.assertIn("100.64.0.10",text)
                with self.assertRaisesRegex(ValueError,"REENROLLMENT"):
                    module.publish_request("100.64.0.11")
                self.assertEqual(first,json.loads((shared/"mac-request.json").read_text())["csr_sha256"])

    def test_refuses_foreign_handoff_or_symlink_without_replacing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            target=base/"foreign"
            target.write_bytes(b"keep")
            with self.assertRaisesRegex(ValueError,"CONFLICT"):
                module.install_once(target,b"changed")
            link=base/"linked"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError,"SYMLINK"):
                module.install_once(link,b"changed")
            self.assertEqual(target.read_bytes(),b"keep")

if __name__=="__main__":
    unittest.main()
