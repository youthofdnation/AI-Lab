"""Synthetic tests for install-storage-inventory.py: no real logon task, network, disks or mail.

The fake install holds this checkout's mail modules and its agent with the storage hunks removed
(for the reviewed 9d712f0 agent that is exactly the 1ce091a agent). Validation runs the real new
agent's own `status` command against that install.
"""
import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("install_storage_inventory", HERE / "install-storage-inventory.py")
upd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(upd)
REVIEWED_PATCHED, REVIEWED_COLLECTOR = dict(upd.PATCHED), upd.COLLECTOR_SHA256

# LF text, as raw.githubusercontent.com serves it (a Windows checkout may carry CRLF).
NEW_AGENT = (HERE / "rian-v2-agent.py").read_bytes().replace(b"\r\n", b"\n")
COLLECTOR = (HERE / "storage_inventory.py").read_bytes().replace(b"\r\n", b"\n")


def without_storage(data):
    text = data.decode("utf-8")
    for old, new in upd.HUNKS:
        text = text.replace(new, old)
    return text.encode("utf-8")


OLD_AGENT = without_storage(NEW_AGENT)
SHIPS_REVIEWED = REVIEWED_PATCHED.get(upd.source_hash(OLD_AGENT), (None, None))[1] == upd.source_hash(NEW_AGENT)


class FakeTask:
    def __init__(self):
        self.state, self.starts, self.calls = "Running", "Running", []

    def get(self):
        return self.state

    def control(self, start):
        self.calls.append("start" if start else "stop")
        self.state = self.starts if start else "Ready"


class UpdaterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = self.tmp / "RIAN-Commander-V2"
        self.agent_dir = self.base / "agent"
        self.agent_dir.mkdir(parents=True)
        self.agent = self.agent_dir / "rian-v2-agent.py"
        self.collector = self.agent_dir / "storage_inventory.py"
        self.installed = OLD_AGENT.replace(b"\n", b"\r\n")  # a Windows copy may carry CRLF
        self.agent.write_bytes(self.installed)
        for name in ("rian_mail_index.py", "tenant-artifact-agent.py"):
            shutil.copy(HERE / name, self.agent_dir / name)
        (self.tmp / "state").mkdir()
        (self.tmp / "mail").mkdir()
        self.cfg = {"relay_url": "https://relay.example.test", "device_id": upd.DEVICE, "state_dir": str(self.tmp / "state"),
                    "allowed_kinds": ["diag.wait", "mail.search"], "token_file": str(self.tmp / "device-token"),
                    "mail": {"data_dir": str(self.tmp / "mail")}}
        self.cfg_bytes = json.dumps(self.cfg).encode("utf-8")
        (self.base / "agent.json").write_bytes(self.cfg_bytes)
        self.task, self.fetched, self.download = FakeTask(), [], COLLECTOR
        new = upd.source_hash(NEW_AGENT)
        for target, name, value in (
                (upd, "install_base", lambda: self.base),
                (upd, "hostnames", lambda: {upd.DEVICE.casefold()}),
                (upd, "task_state", self.task.get),
                (upd, "service", self.task.control),
                (upd, "fetch", self.fetch),
                (upd, "local_inventory", lambda agent_dir: {"disks": [], "volumes": []}),
                (upd, "PATCHED", {upd.source_hash(OLD_AGENT): ("1ce091a", new)}),
                (upd, "DONE", {new: "9d712f0"}),
                (upd, "COLLECTOR_SHA256", upd.digest(COLLECTOR)),
                (upd.time, "sleep", lambda seconds: None)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def fetch(self, url):
        self.fetched.append(url)
        return self.download

    def run_main(self):
        out, error = io.StringIO(), None
        with contextlib.redirect_stdout(out):
            try:
                upd.main()
            except RuntimeError as err:
                error = str(err)
        return [json.loads(line) for line in out.getvalue().splitlines()], error, out.getvalue()

    def assert_untouched(self):
        self.assertEqual(self.agent.read_bytes(), self.installed)
        self.assertEqual((self.base / "agent.json").read_bytes(), self.cfg_bytes)
        self.assertFalse(self.collector.exists())

    def test_adds_storage_inventory_only_with_backup_and_validation(self):
        lines, error, raw = self.run_main()
        self.assertIsNone(error)
        self.assertEqual([x["stage"] for x in lines], ["inspect", "backup", "installed", "inventory"])
        self.assertEqual(lines[0]["agent_revision"], "1ce091a")
        self.assertEqual(lines[0]["allowed_kinds"], ["diag.wait", "mail.search"])
        self.assertEqual(self.agent.read_bytes(), NEW_AGENT)
        self.assertEqual(self.collector.read_bytes(), COLLECTOR)
        cfg = json.loads((self.base / "agent.json").read_text("utf-8"))
        self.assertEqual(cfg, {**self.cfg, "allowed_kinds": ["diag.wait", "mail.search", "storage.inventory"]})
        backup = self.base / lines[1]["path"]
        self.assertEqual((backup / "rian-v2-agent.py").read_bytes(), self.installed)
        self.assertEqual((backup / "agent.json").read_bytes(), self.cfg_bytes)
        self.assertEqual(lines[2]["validated"]["allowed_kinds"], cfg["allowed_kinds"])
        self.assertEqual(lines[2]["agent_revision"], "9d712f0")
        self.assertEqual(lines[2]["task"], "Running")
        self.assertEqual(self.task.calls, ["stop", "start"])
        self.assertEqual(len(self.fetched), 1)
        for private in ("relay.example.test", "device-token", str(self.tmp), json.dumps(str(self.tmp))[1:-1]):
            self.assertNotIn(private, raw)

    def test_older_revision_is_patched_in_place_keeping_its_own_code(self):
        older = OLD_AGENT + b"\n# behaviour of an older build that must survive the update\n"
        expected = upd.patch_agent(older)
        self.agent.write_bytes(older)
        self.installed = older
        upd.PATCHED[upd.source_hash(older)] = ("a9e6979", upd.source_hash(expected))
        upd.DONE[upd.source_hash(expected)] = "a9e6979+storage"
        lines, error, _ = self.run_main()
        self.assertIsNone(error)
        self.assertEqual(self.agent.read_bytes(), expected)
        self.assertIn(b"older build that must survive", self.agent.read_bytes())
        self.assertEqual(lines[2]["agent_revision"], "a9e6979+storage")

    def test_unknown_revision_changes_nothing(self):
        self.agent.write_bytes(b"print('unknown build')\n")
        self.installed = b"print('unknown build')\n"
        lines, error, _ = self.run_main()
        self.assertEqual(error, "INSTALLED_AGENT_REVISION_UNKNOWN")
        self.assertEqual([x["stage"] for x in lines], ["inspect"])
        self.assertEqual(lines[0]["agent_revision"], "UNKNOWN")
        self.assertFalse((self.base / "backups").exists())
        self.assertEqual(self.task.calls, [])
        self.assert_untouched()

    def test_pending_job_or_stopped_task_blocks_before_any_change(self):
        jobs = self.tmp / "state" / "jobs"
        (jobs / "79fecbeb-93b1-48e2-8c29-cd790da78c43").mkdir(parents=True)
        self.assertEqual(self.run_main()[1], "ACTIVE_AGENT_JOB")
        shutil.rmtree(jobs)
        self.task.state = "Ready"
        self.assertEqual(self.run_main()[1], "AGENT_TASK_NOT_RUNNING")
        self.assertEqual(self.task.calls, [])
        self.assertFalse((self.base / "backups").exists())
        self.assert_untouched()

    def test_failed_validation_restores_the_previous_agent(self):
        (self.agent_dir / "rian_mail_index.py").unlink()  # the new agent cannot import the mail module
        lines, error, _ = self.run_main()
        self.assertEqual(error, "NEW_AGENT_VALIDATION_FAILED")
        self.assertEqual(lines[-1]["stage"], "rolled_back")
        self.assertEqual(lines[-1]["restored"], ["collector", "agent", "config"])
        self.assertEqual(self.task.calls, ["stop", "stop", "start"])
        self.assertEqual(self.task.state, "Running")
        self.assert_untouched()

    def test_agent_that_stops_after_restart_is_rolled_back(self):
        self.task.starts = "Ready"
        lines, error, _ = self.run_main()
        self.assertEqual(error, "AGENT_TASK_NOT_RUNNING")
        self.assertEqual(lines[-1]["stage"], "rolled_back")
        self.assertEqual(self.task.calls, ["stop", "start", "stop", "start"])
        self.assert_untouched()

    def test_second_run_is_a_no_op(self):
        self.assertIsNone(self.run_main()[1])
        calls = list(self.task.calls)
        lines, error, _ = self.run_main()
        self.assertIsNone(error)
        self.assertEqual([x["stage"] for x in lines], ["inspect", "already_installed", "inventory"])
        self.assertEqual(self.task.calls, calls)
        self.assertEqual(len(self.fetched), 1)

    def test_tampered_collector_download_is_refused(self):
        self.download = COLLECTOR + b"\n# tampered\n"
        self.assertEqual(self.run_main()[1], "PACKAGE_DIGEST_MISMATCH")
        self.assertEqual(self.task.calls, [])
        self.assert_untouched()

    def test_other_device_is_refused(self):
        with mock.patch.object(upd, "hostnames", lambda: {"desktop-other"}):
            self.assertEqual(self.run_main()[1], "DEVICE_MISMATCH")
        self.assert_untouched()


class ReviewedPinsTest(unittest.TestCase):
    @unittest.skipUnless(SHIPS_REVIEWED, "this checkout does not ship the reviewed 9d712f0 agent")
    def test_hunks_reproduce_the_reviewed_9d712f0_agent(self):
        self.assertEqual(REVIEWED_PATCHED[upd.source_hash(OLD_AGENT)][0], "1ce091a")
        self.assertEqual(upd.patch_agent(OLD_AGENT.replace(b"\n", b"\r\n")), NEW_AGENT)
        self.assertEqual(upd.digest(COLLECTOR), REVIEWED_COLLECTOR)

    def test_each_anchor_must_occur_exactly_once(self):
        with self.assertRaisesRegex(RuntimeError, "AGENT_PATCH_ANCHOR_MISSING"):
            upd.patch_agent(b"KNOWN_KINDS = {}\n")


if __name__ == "__main__":
    unittest.main()
