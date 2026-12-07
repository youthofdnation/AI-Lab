"""Synthetic tests for rian_maintenance.py and its agent wiring. No real service, network or relay.

The fake restart behaves like launchd restarting the supervisor: the new supervisor writes
agent-started with its own SHA-256 and agent-online after its first server contact.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rian_maintenance as maint  # noqa: E402

_spec = importlib.util.spec_from_file_location("rian_v2_agent_under_test", HERE / "rian-v2-agent.py")
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

SHIPPED = ("rian-v2-agent.py", "rian_maintenance.py", "rian_mail_index.py", "tenant-artifact-agent.py")
# The exec policy refuses allowed roots inside system folders, and macOS keeps temporary files in one
# (/var/folders -> /private/var). There the exec tests' work folder goes under the home folder instead.
TMP_BASE = str(Path.home()) if maint.root_too_broad(os.path.realpath(tempfile.gettempdir()), sys.platform) else None


def link_dir(target, link):
    """A directory link; on Windows without symlink rights, a junction. False if neither can be made."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        if sys.platform != "win32":
            return False
    try:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return True
    except (ImportError, AttributeError, OSError):
        return False
sha = lambda data: hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()  # noqa: E731


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class Install(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.agent_dir = self.tmp / "agent"
        self.agent_dir.mkdir()
        for name in SHIPPED:
            (self.agent_dir / name).write_bytes((HERE / name).read_bytes().replace(b"\r\n", b"\n"))
        self.agent_file = self.agent_dir / "rian-v2-agent.py"
        self.old_agent = self.agent_file.read_bytes()
        self.new_agent = self.old_agent + b"\n# release under test\n"
        self.collector = (HERE / "storage_inventory.py").read_bytes().replace(b"\r\n", b"\n")
        (self.tmp / "state").mkdir()
        (self.tmp / "device-token").write_text("x" * 40)
        self.config = self.tmp / "agent.json"
        self.cfg = {"relay_url": "https://relay.example.test", "device_id": socket.gethostname(),
                    "state_dir": str(self.tmp / "state"), "token_file": str(self.tmp / "device-token"),
                    "allowed_kinds": ["diag.wait", "agent.status", "agent.update.apply"], "poll_seconds": 5}
        self.config.write_text(json.dumps(self.cfg, sort_keys=True), "utf-8")
        self.old_config = self.config.read_bytes()
        self.release = {"id": "mac-agent-test", "device": socket.gethostname(), "platform": sys.platform,
                        "repo": maint.DEFAULT_REPO, "commit": "a" * 40, "base_path": maint.DEFAULT_BASE,
                        "files": {"rian-v2-agent.py": sha(self.new_agent), "storage_inventory.py": sha(self.collector)},
                        "add_kinds": ["storage.inventory"]}
        self.clock, self.pid, self.restarts, self.reconnects = Clock(), 999, [], True
        maint.write_marker(self.cfg, "agent-started", {"pid": 999, "at": self.clock.now() - 60, "agent_sha256": sha(self.old_agent)})
        self.fetched = []

    def fetch(self, url):
        self.fetched.append(url)
        name = url.rsplit("/", 1)[1]
        return {"rian-v2-agent.py": self.new_agent, "storage_inventory.py": self.collector}[name]

    def restart(self):
        self.restarts.append(self.clock.now())
        if self.reconnects or len(self.restarts) > 1:
            self.pid += 1
            maint.write_marker(self.cfg, "agent-started", {"pid": self.pid, "at": self.clock.now() + 1,
                                                           "agent_sha256": maint.sha_file(self.agent_file)})
            maint.write_marker(self.cfg, "agent-online", {"pid": self.pid, "at": self.clock.now() + 3})

    def apply(self, release=None):
        return maint.update_apply(self.cfg, self.config, self.agent_file, release or self.release, str(uuid.uuid4()),
                                  service={"restart": self.restart}, fetch=self.fetch, clock=self.clock.now, sleep=self.clock.sleep)

    def assert_unchanged(self):
        self.assertEqual(self.agent_file.read_bytes(), self.old_agent)
        self.assertEqual(self.config.read_bytes(), self.old_config)
        self.assertFalse((self.agent_dir / "storage_inventory.py").exists())


class ReleaseValidation(Install):
    def test_only_pinned_agent_files_from_the_configured_repository(self):
        maint.validate_release(self.release, self.cfg)
        for change, code in (({"device": "other-pc"}, "RELEASE_DEVICE_MISMATCH"),
                             ({"platform": "plan9"}, "RELEASE_PLATFORM_MISMATCH"),
                             ({"repo": "someone/fork"}, "RELEASE_SOURCE_NOT_ALLOWED"),
                             ({"base_path": "elsewhere"}, "RELEASE_SOURCE_NOT_ALLOWED"),
                             ({"commit": "main"}, "INVALID_RELEASE"),
                             ({"files": {"../evil.py": "0" * 64}}, "RELEASE_FILES_NOT_ALLOWED"),
                             ({"files": {"rian-v2-agent.py": "nothex"}}, "RELEASE_FILES_NOT_ALLOWED"),
                             ({"add_kinds": ["run command"]}, "INVALID_RELEASE")):
            with self.assertRaisesRegex(maint.MaintenanceError, code):
                maint.validate_release({**self.release, **change}, self.cfg)
        with self.assertRaisesRegex(maint.MaintenanceError, "INVALID_RELEASE"):
            maint.validate_release({**self.release, "url": "https://evil.example"}, self.cfg)
        with self.assertRaisesRegex(maint.MaintenanceError, "INVALID_PARAMS"):
            maint.validate_params("agent.status", {"argv": ["sh"]}, self.cfg)
        with self.assertRaisesRegex(maint.MaintenanceError, "INVALID_PARAMS"):
            maint.validate_params("agent.update.rollback", {"update_id": "../x"}, self.cfg)

    def test_check_and_plan_report_the_exact_change_without_touching_anything(self):
        check = maint.update_check(self.cfg, self.agent_file, self.release)
        self.assertEqual(check["files"], {"same": [], "changed": ["rian-v2-agent.py"], "missing": ["storage_inventory.py"]})
        self.assertEqual(check["kinds_to_add"], ["storage.inventory"])
        self.assertFalse(check["up_to_date"])
        plan = maint.update_plan(self.cfg, self.agent_file, self.release)
        self.assertIn("restore the backup and restart on any failure", plan["steps"])
        self.assertIn("device token file", plan["preserved"])
        self.assert_unchanged()


class Apply(Install):
    def test_applies_backs_up_restarts_and_confirms_reconnection(self):
        result = self.apply()
        self.assertTrue(result["ok"])
        self.assertEqual(self.agent_file.read_bytes(), self.new_agent)
        self.assertEqual((self.agent_dir / "storage_inventory.py").read_bytes(), self.collector)
        cfg = json.loads(self.config.read_text("utf-8"))
        self.assertEqual(cfg, {**self.cfg, "allowed_kinds": self.cfg["allowed_kinds"] + ["storage.inventory"]})
        backup = Path(self.cfg["state_dir"]) / "maintenance" / "backups" / result["update_id"]
        self.assertEqual((backup / "rian-v2-agent.py").read_bytes(), self.old_agent)
        self.assertEqual((backup / "agent.json").read_bytes(), self.old_config)
        self.assertEqual(len(self.restarts), 1)
        self.assertEqual(result["reconnected"]["pid"], 1000)
        self.assertTrue(result["health"]["ok"])
        self.assertIn("storage.inventory", result["health"]["allowed_kinds"])
        status = maint.update_status(self.cfg, result["update_id"])
        self.assertEqual(status["state"], "SUCCEEDED")
        self.assertEqual([s["step"] for s in status["steps"]],
                         ["current", "downloaded", "validated", "backup", "swapped", "restart_requested", "reconnected", "health"])
        self.assertTrue(all(u.startswith("https://raw.githubusercontent.com/youthofdnation/AI-Lab/" + "a" * 40) for u in self.fetched))

    def test_refuses_before_any_change(self):
        jobs = Path(self.cfg["state_dir"]) / "jobs"
        (jobs / str(uuid.uuid4())).mkdir(parents=True)
        with self.assertRaisesRegex(maint.MaintenanceError, "OTHER_JOBS_RUNNING"):
            self.apply()
        shutil.rmtree(jobs)
        self.new_agent += b"# tampered in transit\n"
        with self.assertRaisesRegex(maint.MaintenanceError, "PACKAGE_DIGEST_MISMATCH"):
            self.apply()
        self.new_agent = self.old_agent + b"\n# release under test\n"
        with self.assertRaisesRegex(maint.MaintenanceError, "STAGED_AGENT_VALIDATION_FAILED"):
            self.apply({**self.release, "add_kinds": ["agent.unknown_kind"]})
        self.assertEqual(self.restarts, [])
        self.assert_unchanged()

    def test_agent_that_never_reconnects_is_rolled_back(self):
        self.reconnects = False
        with self.assertRaisesRegex(maint.MaintenanceError, "AGENT_DID_NOT_RECONNECT_ROLLED_BACK"):
            self.apply()
        self.assertEqual(len(self.restarts), 2)
        self.assert_unchanged()
        updates = list((Path(self.cfg["state_dir"]) / "maintenance" / "updates").glob("*.json"))
        self.assertEqual(json.loads(updates[0].read_text("utf-8"))["state"], "ROLLED_BACK")

    def test_owner_rollback_restores_the_previous_version(self):
        update = self.apply()
        rollback = maint.update_rollback(self.cfg, self.config, self.agent_file, update["update_id"], str(uuid.uuid4()),
                                         service={"restart": self.restart}, clock=self.clock.now, sleep=self.clock.sleep)
        self.assertTrue(rollback["ok"])
        self.assertEqual(rollback["removed"], ["storage_inventory.py"])
        self.assert_unchanged()

    def test_rollback_refuses_when_files_changed_after_the_update(self):
        update = self.apply()
        self.agent_file.write_bytes(self.new_agent + b"# later change\n")
        with self.assertRaisesRegex(maint.MaintenanceError, "ROLLBACK_STATE_CHANGED_SINCE_UPDATE"):
            maint.update_rollback(self.cfg, self.config, self.agent_file, update["update_id"], str(uuid.uuid4()),
                                  service={"restart": self.restart}, clock=self.clock.now, sleep=self.clock.sleep)
        with self.assertRaisesRegex(maint.MaintenanceError, "UPDATE_NOT_FOUND"):
            maint.update_status(self.cfg, str(uuid.uuid4()))

    def test_status_reports_versions_without_secrets(self):
        out = maint.agent_status(self.cfg, self.agent_file, agent.KNOWN_KINDS)
        self.assertEqual(out["agent_sha256"], sha(self.old_agent))
        self.assertIn("agent.update.apply", out["known_kinds"])
        text = json.dumps(out)
        for private in ("relay.example.test", "device-token", "x" * 40):
            self.assertNotIn(private, text)


class ExecPolicy(Install):
    """A release that turns on remote execution carries the PC's local policy and is undone by a rollback."""

    def setUp(self):
        super().setUp()
        self.work = Path(tempfile.mkdtemp(prefix="rian-exec-work-", dir=TMP_BASE))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.exec_src = (HERE / "rian_exec.py").read_bytes().replace(b"\r\n", b"\n")
        shells = list(maint.PLATFORM_SHELLS.get(sys.platform, ("sh",)))
        self.policy = {"roots": [str(self.work)], "shells": shells[:1], "max_timeout_seconds": 600, "allow_stdin": True, "max_parallel": 2}
        self.release = {**self.release, "id": "exec-enable", "files": {"rian_exec.py": sha(self.exec_src)},
                        "add_kinds": ["exec.run", "file.read"], "exec_policy": self.policy}

    def fetch(self, url):
        self.fetched.append(url)
        return {"rian_exec.py": self.exec_src}[url.rsplit("/", 1)[1]]

    def assert_untouched(self):
        self.assertEqual(self.config.read_bytes(), self.old_config)
        self.assertFalse((self.agent_dir / "rian_exec.py").exists())
        self.assertEqual(self.restarts, [])

    def test_the_release_sets_the_policy_with_its_kinds_and_a_rollback_removes_both(self):
        check = maint.update_check(self.cfg, self.agent_file, self.release)
        self.assertEqual((check["up_to_date"], check["exec_policy"]["current"], check["exec_policy"]["target"]), (False, None, self.policy))
        update = self.apply()
        self.assertTrue(update["exec_policy_set"])
        cfg = json.loads(self.config.read_text("utf-8"))
        self.assertEqual(cfg["exec"], self.policy)
        self.assertTrue({"exec.run", "file.read"} <= set(cfg["allowed_kinds"]))
        self.assertEqual(maint.sha_file(self.agent_dir / "rian_exec.py"), sha(self.exec_src))
        self.cfg = cfg
        self.assertTrue(maint.update_check(self.cfg, self.agent_file, self.release)["up_to_date"])
        self.assertTrue(self.apply().get("up_to_date"), "the same release again changes nothing")
        rollback = maint.update_rollback(self.cfg, self.config, self.agent_file, update["update_id"], str(uuid.uuid4()),
                                         service={"restart": self.restart}, clock=self.clock.now, sleep=self.clock.sleep)
        self.assertEqual(rollback["removed"], ["rian_exec.py"])
        self.assertEqual(self.config.read_bytes(), self.old_config, "no exec policy and no exec kinds after the rollback")

    def home(self):
        home = Path(tempfile.mkdtemp(prefix="rian-exec-home-", dir=TMP_BASE))
        self.addCleanup(shutil.rmtree, home, True)
        old = os.environ.get("HOME")
        os.environ["HOME"] = str(home)
        self.addCleanup(lambda: os.environ.__setitem__("HOME", old) if old is not None else os.environ.pop("HOME", None))
        return home

    @unittest.skipIf(sys.platform == "win32", "home-relative roots are for macOS and Linux")
    def test_a_home_relative_root_is_created_once_and_stored_as_an_absolute_path(self):
        home = self.home()
        release = {**self.release, "exec_policy": {**self.policy, "roots": ["~/rian-exec-test"]}}
        target = home / "rian-exec-test"
        self.assertEqual(maint.update_check(self.cfg, self.agent_file, release)["exec_policy"]["target"]["roots"], [str(target)])
        update = self.apply(release)
        self.assertTrue(target.is_dir())
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual(list(target.iterdir()), [], "an empty folder, nothing else")
        self.assertEqual(update["exec_policy"]["roots"], [str(target)], "the result tells the owner the real path")
        self.cfg = json.loads(self.config.read_text("utf-8"))
        self.assertEqual(self.cfg["exec"]["roots"], [str(target)], "the agent enforces the absolute path")
        self.assertTrue(maint.update_check(self.cfg, self.agent_file, release)["up_to_date"], "the same release is no change")
        self.assertEqual(maint.agent_status(self.cfg, self.agent_file, agent.KNOWN_KINDS)["exec"]["roots"], [str(target)])

    @unittest.skipIf(sys.platform == "win32", "home-relative roots are for macOS and Linux")
    def test_home_relative_roots_are_strict_and_create_one_folder_only(self):
        home = self.home()
        for roots, code in ((["~"], "INVALID_EXEC_POLICY"), (["~/"], "INVALID_EXEC_POLICY"), (["~/../x"], "INVALID_EXEC_POLICY"),
                            (["~root/x"], "INVALID_EXEC_POLICY"), (["~/no-such-parent/inner"], "EXEC_POLICY_ROOT_NOT_FOUND")):
            with self.assertRaisesRegex(maint.MaintenanceError, code):
                self.apply({**self.release, "exec_policy": {**self.policy, "roots": roots}})
            self.assert_untouched()
        self.assertEqual(list(home.iterdir()), [], "nothing was created for a refused root")

    def test_a_policy_change_alone_is_an_update(self):
        self.apply()
        self.cfg = json.loads(self.config.read_text("utf-8"))
        narrower = {**self.policy, "allow_stdin": False}
        update = self.apply({**self.release, "exec_policy": narrower})
        self.assertTrue(update["exec_policy_set"])
        self.assertEqual(json.loads(self.config.read_text("utf-8"))["exec"], narrower)

    def test_refused_before_anything_changes(self):
        broad = "C:\\" if sys.platform == "win32" else "/"
        foreign = ["zsh"] if sys.platform == "win32" else ["cmd"]
        cases = [({"exec_policy": None}, "EXEC_POLICY_REQUIRED_FOR_EXEC_KINDS"),
                 ({"exec_policy": {**self.policy, "roots": [broad]}}, "EXEC_POLICY_ROOT_TOO_BROAD"),
                 ({"exec_policy": {**self.policy, "roots": [str(Path.home())]}}, "EXEC_POLICY_ROOT_TOO_BROAD"),
                 ({"exec_policy": {**self.policy, "roots": [str(self.work / "missing")]}}, "EXEC_POLICY_ROOT_NOT_FOUND"),
                 ({"exec_policy": {**self.policy, "shells": foreign}}, "INVALID_EXEC_POLICY"),
                 ({"exec_policy": {**self.policy, "roots": [str(self.work) + "/../x"]}}, "INVALID_EXEC_POLICY"),
                 ({"exec_policy": {**self.policy, "network": True}}, "INVALID_EXEC_POLICY")]
        # A root that is a link to a system folder passes the text check and is refused where it leads.
        link = self.work / "to-system"
        if link_dir("C:\\Windows" if sys.platform == "win32" else "/usr", link):
            self.addCleanup(os.rmdir if sys.platform == "win32" else os.unlink, link)  # the link, never its target
            cases.append(({"exec_policy": {**self.policy, "roots": [str(link)]}}, "EXEC_POLICY_ROOT_TOO_BROAD"))
        for over, code in cases:
            release = {**self.release, **over}
            if over.get("exec_policy", 0) is None:
                release.pop("exec_policy")
            with self.assertRaisesRegex(maint.MaintenanceError, code):
                self.apply(release)
            self.assert_untouched()


class RootRule(unittest.TestCase):
    def test_shared_root_cases(self):
        cases = json.loads((HERE / "exec-policy-cases.json").read_text("utf-8"))["roots"]
        for root, family, refused in cases:
            self.assertEqual(maint.root_too_broad(root, {"posix": "darwin", "win32": "win32"}[family]), refused, root)


class AgentWiring(Install):
    def test_local_allowlist_and_runner_dispatch(self):
        with self.assertRaisesRegex(agent.mail.MailError, "KIND_NOT_ALLOWED_ON_THIS_PC"):
            agent.validate_local("agent.update.rollback", {"update_id": str(uuid.uuid4())}, self.cfg)
        with self.assertRaisesRegex(agent.mail.MailError, "INVALID_PARAMS"):
            agent.validate_local("agent.status", {"path": "/"}, self.cfg)
        agent.validate_local("agent.update.apply", {"release": self.release}, self.cfg)
        job = self.tmp / "job"
        job.mkdir()
        (job / "job.json").write_text(json.dumps({"jobId": str(uuid.uuid4()), "kind": "agent.status", "params": {},
                                                  "runDeadline": time.time() + 60}), "utf-8")
        agent.run_job(job, self.cfg, str(self.config))
        result = json.loads((job / "result.json").read_text("utf-8"))
        self.assertEqual(result["outcome"], "SUCCEEDED")
        self.assertIn("agent.status", json.loads(result["output"])["known_kinds"])

    def test_supervisor_writes_started_and_online_markers(self):
        class Relay:
            def request(self, method, path, body):
                return {"job": None}
        sup = agent.Supervisor(self.cfg, self.config, Relay())
        sup.loop(poll_seconds=0.05, max_seconds=0.2)
        started = maint.read_marker(self.cfg, "agent-started")
        online = maint.read_marker(self.cfg, "agent-online")
        self.assertEqual(started["agent_sha256"], hashlib.sha256((HERE / "rian-v2-agent.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest())
        self.assertEqual(online["pid"], started["pid"])
        self.assertGreaterEqual(online["at"], started["at"])


if __name__ == "__main__":
    unittest.main()
