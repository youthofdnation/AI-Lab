"""Synthetic tests for install-maintenance-macos.py on any OS: launchd, network and disks are fakes.

The fake LaunchAgent restart behaves like launchd starting the new agent: it writes agent-started
with the new agent's SHA-256 and agent-online after its first server contact. Validation runs the
real new agent's own `status` with this Python, as the LaunchAgent's interpreter would.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("install_maintenance_macos", HERE / "install-maintenance-macos.py")
boot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(boot)
lf = lambda name: (HERE / name).read_bytes().replace(b"\r\n", b"\n")  # noqa: E731
sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731


class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        base = self.tmp / "RIAN-Commander-V2"
        self.pp = {"base": base, "agent": base / "agent", "config": base / "agent.json", "state": base / "state",
                   "plist": self.tmp / "LaunchAgents" / (boot.LABEL + ".plist")}
        for d in (self.pp["agent"], self.pp["state"], self.pp["plist"].parent):
            d.mkdir(parents=True)
        # An earlier install: an older agent build, no maintenance module, storage not yet allowed.
        self.old_agent = lf("rian-v2-agent.py") + b"\n# earlier build on this Mac\n"
        self.pp["agent"].joinpath("rian-v2-agent.py").write_bytes(self.old_agent)
        for name in ("rian_mail_index.py", "tenant-artifact-agent.py", "storage_inventory.py"):
            self.pp["agent"].joinpath(name).write_bytes(lf(name))
        (self.tmp / "device-token").write_text("s" * 48)
        self.cfg = {"relay_url": "https://relay.example.test", "device_id": boot.DEVICE, "state_dir": str(self.pp["state"]),
                    "token_file": str(self.tmp / "device-token"), "allowed_kinds": ["diag.wait"]}
        self.pp["config"].write_text(json.dumps(self.cfg, sort_keys=True), "utf-8")
        self.old_cfg = self.pp["config"].read_bytes()
        self.pp["plist"].write_bytes(plistlib.dumps({"Label": boot.LABEL, "ProgramArguments": [sys.executable, "agent", "run"]}))
        self.pid, self.restarts, self.reconnects, self.fetched, self.tamper = 500, 0, True, [], False
        uid = self.pp["agent"].stat().st_uid
        for target, name, value in ((boot, "paths", lambda: self.pp), (boot, "hostnames", lambda: {"oui-macstudio"}),
                                    (boot, "launchd", self.launchd), (boot, "restart", self.restart),
                                    (boot, "fetch", self.fetch), (boot, "local_inventory", lambda python, d: {"disks": [], "volumes": []}),
                                    (boot, "WAIT_SECONDS", 6), (boot.sys, "platform", "darwin"), (boot.time, "sleep", lambda s: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(os, "getuid", lambda: uid, create=True)
        p.start()
        self.addCleanup(p.stop)

    def launchd(self):
        return {"loaded": True, "state": "running", "pid": self.pid}

    def restart(self):
        self.restarts += 1
        self.pid += 1
        if self.reconnects:
            agent = self.pp["agent"] / "rian-v2-agent.py"
            m = self.pp["state"] / "maintenance"
            m.mkdir(exist_ok=True)
            now = time.time() + 1
            (m / "agent-started.json").write_text(json.dumps({"pid": self.pid, "at": now, "agent_sha256": sha(agent.read_bytes())}))
            (m / "agent-online.json").write_text(json.dumps({"pid": self.pid, "at": now + 1}))

    def fetch(self, url):
        self.fetched.append(url)
        data = lf(url.rsplit("/", 1)[1])
        return data + b"# tampered\n" if self.tamper else data

    def run_main(self):
        out, error = io.StringIO(), None
        with contextlib.redirect_stdout(out):
            try:
                boot.main(["c" * 40])
            except RuntimeError as err:
                error = str(err)
        return [json.loads(x) for x in out.getvalue().splitlines()], error, out.getvalue()

    def assert_untouched(self):
        self.assertEqual((self.pp["agent"] / "rian-v2-agent.py").read_bytes(), self.old_agent)
        self.assertEqual(self.pp["config"].read_bytes(), self.old_cfg)
        self.assertFalse((self.pp["agent"] / "rian_maintenance.py").exists())

    def test_pins_are_the_reviewed_sibling_files(self):
        for name, pinned in boot.FILES.items():
            self.assertEqual(sha(lf(name)), pinned, name)
        self.assertEqual(sorted(boot.FILES), sorted(boot_files_from_installer()))

    def test_enables_storage_and_maintenance_with_backup_and_reconnection(self):
        lines, error, raw = self.run_main()
        self.assertIsNone(error)
        self.assertEqual([x["stage"] for x in lines], ["inspect", "backup", "installed", "inventory"])
        self.assertEqual(lines[0]["agent_revision"], "UNKNOWN")
        self.assertEqual(lines[0]["allowed_kinds"], ["diag.wait"])
        for name in boot.FILES:
            self.assertEqual((self.pp["agent"] / name).read_bytes(), lf(name), name)
        cfg = json.loads(self.pp["config"].read_text("utf-8"))
        self.assertEqual(cfg, {**self.cfg, "allowed_kinds": ["diag.wait", *boot.ADD_KINDS],
                               "maintenance": {"repo": boot.REPO, "base_path": boot.BASE_PATH}})
        backup = self.pp["base"] / lines[1]["path"]
        self.assertEqual((backup / "rian-v2-agent.py").read_bytes(), self.old_agent)
        self.assertEqual((backup / "agent.json").read_bytes(), self.old_cfg)
        self.assertEqual(self.restarts, 1)
        self.assertEqual(lines[2]["reconnected"]["pid"], 501)
        self.assertIn("agent.update.apply", lines[2]["validated"]["allowed_kinds"])
        self.assertTrue(all(u.startswith("https://raw.githubusercontent.com/youthofdnation/AI-Lab/" + "c" * 40 + "/") for u in self.fetched))
        for private in ("relay.example.test", "device-token", "s" * 48):
            self.assertNotIn(private, raw)
        lines, error, _ = self.run_main()
        self.assertIsNone(error)
        self.assertEqual([x["stage"] for x in lines], ["inspect", "already_installed", "inventory"])
        self.assertEqual(self.restarts, 1)

    def test_pending_job_tampered_download_or_invalid_profile_change_nothing(self):
        jobs = self.pp["state"] / "jobs" / "79baad78-fae6-4869-831a-bedd9ab66ae9"
        jobs.mkdir(parents=True)
        self.assertEqual(self.run_main()[1], "ACTIVE_JOB_JOURNAL_PRESENT_RETRY_WHEN_IDLE")
        shutil.rmtree(jobs.parent)
        self.tamper = True
        self.assertEqual(self.run_main()[1], "PACKAGE_DIGEST_MISMATCH")
        self.tamper = False
        # Fleet kinds without the PC's own denylist: the new agent refuses its config, so nothing is swapped.
        self.pp["config"].write_text(json.dumps({**self.cfg, "allowed_kinds": ["fleet.inventory"]}, sort_keys=True), "utf-8")
        self.old_cfg = self.pp["config"].read_bytes()
        self.assertEqual(self.run_main()[1], "AGENT_STATUS_FAILED:CONFIG_FLEET_DENYLIST_REQUIRED")
        self.assertEqual(self.restarts, 0)
        self.assert_untouched()

    def test_agent_that_does_not_reconnect_is_restored_and_restarted(self):
        self.reconnects = False
        lines, error, _ = self.run_main()
        self.assertEqual(error, "AGENT_DID_NOT_RECONNECT_ROLLED_BACK")
        self.assertEqual(lines[-1]["stage"], "rolled_back")
        self.assertEqual(lines[-1]["launchd"]["state"], "running")
        self.assertEqual(self.restarts, 2)
        self.assert_untouched()

    def test_refuses_other_machines_and_profiles(self):
        with mock.patch.object(boot, "hostnames", lambda: {"desktop-eemfo3l"}):
            self.assertEqual(self.run_main()[1], "DEVICE_MISMATCH")
        self.pp["config"].write_text(json.dumps({**self.cfg, "device_id": "DESKTOP-EEMFO3L"}), "utf-8")
        self.assertEqual(self.run_main()[1], "PROFILE_MISMATCH")
        with self.assertRaisesRegex(RuntimeError, "USAGE_COMMIT_REQUIRED"):
            boot.main(["main"])


def boot_files_from_installer():
    spec = importlib.util.spec_from_file_location("installer", HERE / "install-v2-agent-macos.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.FILES


if __name__ == "__main__":
    unittest.main()
