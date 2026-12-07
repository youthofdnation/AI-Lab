"""Synthetic tests for install-v2-agent-windows.py. Task Scheduler, folder permissions and the network are
fakes on any OS; validation runs the real agent's own `status` with this Python, as the installer does.

Two checks touch the real Windows APIs and only run when asked (the CI workflow sets both):
  RIAN_TEST_ICACLS=1          limit a temporary folder to the current user with icacls
  RIAN_TEST_SCHEDULED_TASK=1  register, inspect and remove a uniquely named, never-started logon task
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("install_v2_agent_windows", HERE / "install-v2-agent-windows.py")
win = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(win)
lf = lambda name: (HERE / name).read_bytes().replace(b"\r\n", b"\n")  # noqa: E731
sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
DEVICE = "DESKTOP-1QGT8D6"
RELAY = "https://relay.example.test"
COMMIT = "c" * 40
# What a Windows PC set up by this installer must never be able to run.
NEVER = {"exec.run", "exec.processes", "file.read", "file.list", "file.info", "file.search", "file.write", "file.edit",
         "file.mkdir", "file.move", "mail.sync", "mail.search", "mail.read", "agent.update.apply", "agent.update.rollback",
         "dev.test_shard", "fleet.cpu_bench", "fleet.blob_verify", "fleet.gpu_probe", "youngmin.qlora_probe",
         "salpion.worker.status", "salpion.worker.start", "salpion.worker.stop"}


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class FakeWindows(win.System):
    """Task Scheduler, icacls and downloads as recorded fakes. run_status stays real."""

    def __init__(self, root):
        super().__init__({"COMPUTERNAME": DEVICE, "USERDOMAIN": DEVICE, "USERNAME": "owner",
                          "LOCALAPPDATA": str(root / "LocalAppData"), "SystemRoot": "C:\\Windows"})
        self.root, self.clock = root, Clock()
        self.calls, self.fetched, self.restricted = [], [], []
        self.scheduled, self.tamper, self.online_after_start = None, False, True
        self.pythonw_path = root / "Python312" / "pythonw.exe"
        self.pythonw_path.parent.mkdir(parents=True)
        self.pythonw_path.write_bytes(b"")

    def pythonw(self):
        return self.pythonw_path

    def restrict(self, folder):
        self.restricted.append(Path(folder))

    def fetch(self, url):
        self.fetched.append(url)
        data = lf(url.rsplit("/", 1)[1])
        return data + b"# tampered\n" if self.tamper else data

    def scripts(self):
        return [s for s, _ in self.calls if s != win.PS_QUERY]

    def powershell(self, script, values):
        self.calls.append((script, dict(values)))
        if script == win.PS_QUERY:
            return json.dumps(self.scheduled) if self.scheduled else "null"
        if script == win.PS_REGISTER:
            self.scheduled = {"state": "Ready", "execute": values["RIAN_PYTHONW"], "arguments": values["RIAN_TASK_ARGS"]}
        elif script == win.PS_START:
            self.scheduled["state"] = "Running"
            if self.online_after_start:  # what the agent writes when it starts and first reaches the server
                m = self.base() / "state" / "maintenance"
                m.mkdir(parents=True, exist_ok=True)
                now = self.clock.now() + 1
                (m / "agent-started.json").write_text(json.dumps({"pid": 4242, "at": now, "agent_sha256": win.FILES["rian-v2-agent.py"]}))
                (m / "agent-online.json").write_text(json.dumps({"pid": 4242, "at": now + 1}))
        elif script == win.PS_STOP:
            self.scheduled["state"] = "Ready"
        elif script == win.PS_REMOVE:
            self.scheduled = None
        return ""


class Installer(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rian-win-install-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sys = FakeWindows(self.tmp)
        self.pp = win.paths(self.sys.base())

    def prepare(self, **over):
        args = {"device": DEVICE, "relay": RELAY, "commit": COMMIT, **over}
        return win.prepare(self.sys, args.pop("device"), args.pop("relay"), **args)

    def install(self, **over):
        args = {"device": DEVICE, "relay": RELAY, "commit": COMMIT, **over}
        return win.install(self.sys, args.pop("device"), args.pop("relay"), clock=self.sys.clock.now, sleep=self.sys.clock.sleep, **args)

    def main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = win.main(list(argv), system=self.sys)
        return code, json.loads(out.getvalue()), out.getvalue()

    def config(self):
        return json.loads(self.pp["config"].read_text("utf-8"))

    def test_pins_are_the_reviewed_sibling_files(self):
        for name, pinned in win.FILES.items():
            self.assertEqual(sha(lf(name)), pinned, 'stale pin, use:  "%s": "%s",' % (name, sha(lf(name))))
        self.assertNotIn("rian_exec.py", win.FILES, "remote execution is not shipped to a PC set up by this installer")
        self.assertNotIn("youngmin_qlora_measure.py", win.FILES)

    def test_status_is_read_only_and_prints_no_paths(self):
        code, out, text = self.main()
        self.assertEqual(code, 0)
        self.assertEqual((out["config"], out["task"], out["journal_jobs"]), (None, "NOT_REGISTERED", 0))
        self.assertEqual(set(out["files"].values()), {"missing"})
        self.assertFalse(self.pp["base"].exists(), "status creates nothing")
        self.assertEqual(self.sys.scripts(), [])
        self.assertNotIn(str(self.tmp), text)

    def test_prepare_writes_the_minimal_profile_and_a_local_token_and_starts_nothing(self):
        code, out, text = self.main("prepare", "--device", DEVICE, "--relay", RELAY + "/", "--commit", COMMIT)
        self.assertEqual(code, 0, text)
        token = self.pp["token"].read_text("ascii")
        self.assertRegex(token, r"^[A-Za-z0-9_-]{40,256}$")
        self.assertNotIn(token, text, "the device token never leaves this PC")
        self.assertNotIn(str(self.tmp), text)
        self.assertEqual(out["token_sha256"], sha(token.encode("ascii")))
        self.assertTrue(out["token_created"])
        self.assertEqual(out["allowed_kinds"], ["storage.inventory", "diag.wait"])
        self.assertFalse(set(out["allowed_kinds"]) & NEVER)
        self.assertEqual(sorted(out["files_written"]), sorted(win.FILES))
        reg = out["register_on_server"]
        self.assertEqual((reg["principal"]["kind"], reg["principal"]["deviceId"], reg["principal"]["tokenSha256"]),
                         ("agent", DEVICE, out["token_sha256"]))
        self.assertEqual((reg["fleet_device"]["gpuSlots"], reg["fleet_device"]["maxConcurrent"]), (0, 1))
        self.assertEqual(reg["fleet_device"]["allowedKinds"], out["allowed_kinds"])
        self.assertEqual(reg["device"], {"id": DEVICE, "tenantId": "<same tenantId as the Mac>"},
                         "with a fleet policy a device entry with kinds stops the server (FLEET_POLICY_OWNS_DEVICE_KINDS)")
        cfg = self.config()
        self.assertEqual(cfg, {"relay_url": RELAY, "device_id": DEVICE, "state_dir": str(self.pp["state"]),
                               "token_file": str(self.pp["token"]), "allowed_kinds": ["storage.inventory", "diag.wait"],
                               "poll_seconds": 5})
        for name, pinned in win.FILES.items():
            self.assertEqual(sha((self.pp["agent"] / name).read_bytes()), pinned, name)
        self.assertEqual(self.sys.fetched, ["https://raw.githubusercontent.com/youthofdnation/AI-Lab/%s/rian-commander/eemf-operator/%s"
                                            % (COMMIT, n) for n in win.FILES])
        self.assertEqual(self.sys.restricted, [self.pp["base"]], "the folder is limited to this user before the token is written")
        self.assertEqual(self.sys.scripts(), [], "prepare registers and starts nothing")
        self.assertFalse(self.pp["staging"].exists())

    def test_install_registers_the_logon_task_and_waits_for_the_first_server_contact(self):
        out = self.install()
        self.assertTrue(out["task_started"] and out["server_contact"], out)
        self.assertEqual(self.sys.scripts(), [win.PS_REGISTER, win.PS_START])
        values = dict(self.sys.calls)[win.PS_REGISTER]
        self.assertEqual(values["RIAN_TASK_NAME"], "RIAN Commander V2 Agent")
        self.assertEqual(values["RIAN_TASK_USER"], DEVICE + "\\owner")
        self.assertEqual(values["RIAN_PYTHONW"], str(self.sys.pythonw_path))
        self.assertEqual(values["RIAN_TASK_ARGS"], '"%s" run --config "%s"' % (self.pp["agent"] / "rian-v2-agent.py", self.pp["config"]))
        for part in ("-AtLogOn -User $env:RIAN_TASK_USER", "-LogonType Interactive -RunLevel Limited", "-MultipleInstances IgnoreNew",
                     "-ExecutionTimeLimit ([TimeSpan]::Zero)", "-RestartCount 999"):
            self.assertIn(part, win.PS_REGISTER)
        self.assertEqual(win.status(self.sys, clock=self.sys.clock.now)["task"], {"state": "Running", "ours": True})

    def test_install_before_the_server_knows_the_token_says_what_to_do_next(self):
        self.sys.online_after_start = False
        out = self.install()
        self.assertEqual((out["task_started"], out["server_contact"]), (True, False))
        self.assertIn("register token_sha256", out["next"])

    def test_a_rerun_keeps_the_token_and_settings_adds_only_the_profile_and_backs_up(self):
        for d in (self.pp["agent"], self.pp["state"]):
            d.mkdir(parents=True)
        old_agent = lf("rian-v2-agent.py") + b"\n# earlier build on this PC\n"
        (self.pp["agent"] / "rian-v2-agent.py").write_bytes(old_agent)
        self.pp["token"].write_text("t" * 48, "ascii")
        earlier = {"relay_url": RELAY, "device_id": DEVICE, "state_dir": str(self.pp["state"]), "token_file": str(self.pp["token"]),
                   "allowed_kinds": ["diag.wait"], "poll_seconds": 7}
        self.pp["config"].write_text(json.dumps(earlier), "utf-8")
        out = self.prepare()
        self.assertFalse(out["token_created"])
        self.assertEqual(self.pp["token"].read_text("ascii"), "t" * 48)
        self.assertEqual(out["token_sha256"], sha(b"t" * 48))
        self.assertEqual(self.config(), {**earlier, "allowed_kinds": ["diag.wait", "storage.inventory"]})
        backup = self.pp["backups"] / out["backup"]
        self.assertEqual((backup / "rian-v2-agent.py").read_bytes(), old_agent)
        self.assertEqual(json.loads((backup / "agent.json").read_text("utf-8")), earlier)
        again = self.prepare()
        self.assertEqual((again["files_written"], again["backup"]), ([], None), "nothing left to change")

    def test_install_over_a_running_agent_stops_only_its_own_task_and_restarts_it_on_failure(self):
        self.install()
        self.sys.calls.clear()
        self.sys.tamper = True
        before = {n: (self.pp["agent"] / n).read_bytes() for n in win.FILES}
        with self.assertRaisesRegex(RuntimeError, "PACKAGE_DIGEST_MISMATCH"):
            self.install()
        self.assertEqual(self.sys.scripts(), [win.PS_STOP, win.PS_START], "the earlier agent is started again")
        self.assertEqual({n: (self.pp["agent"] / n).read_bytes() for n in win.FILES}, before)
        with self.assertRaisesRegex(RuntimeError, "AGENT_RUNNING_USE_INSTALL"):
            self.prepare()
        self.sys.tamper = False
        self.sys.calls.clear()
        self.assertTrue(self.install()["server_contact"])
        self.assertEqual(self.sys.scripts(), [win.PS_STOP, win.PS_REGISTER, win.PS_START])

    def test_refusals_change_nothing(self):
        jobs = self.pp["state"] / "jobs"
        cases = [({"device": "DESKTOP-EEMFO3L"}, "DEVICE_MISMATCH"), ({"relay": "http://relay.example.test"}, "HTTPS_RELAY_ORIGIN_REQUIRED"),
                 ({"relay": RELAY + "/v2/mcp"}, "HTTPS_RELAY_ORIGIN_REQUIRED"), ({"commit": "main"}, "COMMIT_OR_SOURCE_REQUIRED"),
                 ({"commit": None}, "COMMIT_OR_SOURCE_REQUIRED"), ({"source": str(HERE)}, "COMMIT_OR_SOURCE_REQUIRED"),
                 ({"fleet_denylist": [DEVICE.lower()]}, "THIS_PC_IS_ON_THE_FLEET_DENYLIST"),
                 ({"fleet_denylist": ["bad host"]}, "INVALID_FLEET_DENYLIST"), ({"tamper": True}, "PACKAGE_DIGEST_MISMATCH"),
                 ({"journal": True}, "ACTIVE_JOB_JOURNAL_PRESENT_RETRY_WHEN_IDLE"),
                 ({"other_task": True}, "TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM"),
                 ({"identity": "https://other.example.test"}, "EXISTING_AGENT_IDENTITY_MISMATCH")]
        for over, code in cases:
            over = dict(over)
            self.sys.tamper = over.pop("tamper", False)
            self.sys.scheduled = {"state": "Ready", "execute": "C:\\Tools\\other.exe", "arguments": "--x"} if over.pop("other_task", False) else None
            if over.pop("journal", False):
                (jobs / "job-1").mkdir(parents=True)
            identity = over.pop("identity", None)
            if identity:
                self.pp["config"].parent.mkdir(parents=True, exist_ok=True)
                self.pp["config"].write_text(json.dumps({"relay_url": identity, "device_id": DEVICE, "token_file": "x"}), "utf-8")
            snapshot = sorted(str(p.relative_to(self.tmp)) for p in self.tmp.rglob("*"))
            with self.assertRaisesRegex(RuntimeError, code, msg=str(over)):
                self.prepare(**over)
            self.assertEqual(sorted(str(p.relative_to(self.tmp)) for p in self.tmp.rglob("*")), snapshot, code)
            self.assertFalse(self.pp["token"].exists(), code)
            self.assertEqual(self.sys.scripts(), [], code)
            shutil.rmtree(self.tmp / "LocalAppData", ignore_errors=True)

    def test_an_agent_that_fails_its_own_status_leaves_no_token_and_no_install(self):
        failed = subprocess.CompletedProcess([], 1, "", "Traceback (most recent call last):\nCONFIG_UNKNOWN_KIND\n")
        with mock.patch.object(self.sys, "run_status", lambda agent_file, config: failed):
            with self.assertRaisesRegex(RuntimeError, "AGENT_STATUS_FAILED:CONFIG_UNKNOWN_KIND"):
                self.prepare()
        self.assertFalse(self.pp["token"].exists())
        self.assertFalse(self.pp["config"].exists())
        self.assertEqual(list(self.pp["agent"].iterdir()), [])
        self.assertFalse(self.pp["staging"].exists())

    def test_a_local_source_is_checked_like_a_download(self):
        out = self.prepare(commit=None, source=str(HERE))
        self.assertEqual((out["prepared"], self.sys.fetched), (True, []))
        bad = self.tmp / "src"
        bad.mkdir()
        for name in win.FILES:
            (bad / name).write_bytes((HERE / name).read_bytes())
        (bad / "storage_inventory.py").write_bytes(lf("storage_inventory.py") + b"\nprint('changed')\n")
        shutil.rmtree(self.tmp / "LocalAppData")
        with self.assertRaisesRegex(RuntimeError, "PACKAGE_DIGEST_MISMATCH"):
            self.prepare(commit=None, source=str(bad))

    def test_fleet_inventory_only_with_this_pcs_copy_of_the_denylist(self):
        out = self.prepare(fleet_denylist=["denied-host-a", " denied-host-b ", "denied-host-a"])
        self.assertEqual(out["allowed_kinds"], ["storage.inventory", "diag.wait", "fleet.inventory"])
        self.assertEqual(self.config()["fleet"], {"denied_hosts": ["denied-host-a", "denied-host-b"]})
        self.assertFalse(set(out["allowed_kinds"]) & NEVER)

    def test_uninstall_removes_only_the_task_and_keeps_local_data(self):
        self.install()
        kept = {p: p.read_bytes() for p in (self.pp["token"], self.pp["config"], self.pp["agent"] / "rian-v2-agent.py")}
        (self.pp["state"] / "jobs" / "job-9").mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, "ACTIVE_JOB_JOURNAL_PRESENT_DO_NOT_STOP"):
            win.uninstall(self.sys)
        (self.pp["state"] / "jobs" / "job-9").rmdir()
        self.assertEqual(win.uninstall(self.sys), {"uninstalled": True, "task_removed": True, "local_data_preserved": True})
        self.assertIsNone(self.sys.scheduled)
        self.assertEqual({p: p.read_bytes() for p in kept}, kept)
        self.sys.scheduled = {"state": "Ready", "execute": "C:\\Tools\\other.exe", "arguments": "--x"}
        with self.assertRaisesRegex(RuntimeError, "TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM"):
            win.uninstall(self.sys)

    def test_python_is_the_base_installation_never_the_store_alias(self):
        store = self.tmp / "WindowsApps" / "PythonSoftwareFoundation.Python.3.12"
        store.mkdir(parents=True)
        (store / "pythonw.exe").write_bytes(b"")
        real = win.System({})
        with mock.patch.object(win.sys, "base_prefix", str(store)), mock.patch.object(win.sys, "executable", str(store / "python.exe")):
            with self.assertRaisesRegex(RuntimeError, "PYTHONW_NOT_FOUND"):
                real.pythonw()
        base = self.tmp / "Python312"
        with mock.patch.object(win.sys, "base_prefix", str(base)), mock.patch.object(win.sys, "executable", str(store / "python.exe")):
            self.assertEqual(real.pythonw(), base / "pythonw.exe")


class ResearchProfile(unittest.TestCase):
    """The separate EEM research agent: its own folder, task and token; research kinds only; R11 only once pinned."""
    prepare, install = Installer.prepare, Installer.install

    def setUp(self):
        win.use_profile("research")
        self.addCleanup(win.use_profile, "agent")
        self.tmp = Path(tempfile.mkdtemp(prefix="rian-win-research-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sys = FakeWindows(self.tmp)
        self.pp = win.paths(self.sys.base())
        self.sys.env["COMPUTERNAME"] = "DESKTOP-EEMFO3L"
        self.research = {"model": "gemma3:4b-it-qat", "model_sha256": None, "models_dir": None, "ollama_exe": None}

    def test_inventory_first_then_r11_once_the_model_is_pinned(self):
        self.assertEqual(self.sys.base().name, "RIAN-Commander-V2-Research", "never the mail agent's folder")
        out = self.prepare(device="DESKTOP-EEMFO3L", research=self.research)
        cfg = json.loads(self.pp["config"].read_text("utf-8"))
        self.assertEqual(out["allowed_kinds"], ["research.inventory", "research.model_hash"])
        self.assertEqual(cfg["research"], {"model": "gemma3:4b-it-qat", "model_sha256": None})
        reg = out["register_on_server"]
        self.assertEqual((reg["fleet_device"]["gpuSlots"], reg["fleet_device"]["dataClasses"], reg["principal"]["id"]),
                         (1, ["synthetic"], "agent-research-desktop-eemfo3l"))
        self.assertEqual(sorted(self.sys.fetched)[0].rsplit("/", 1)[1], "rian-v2-agent.py")
        self.assertEqual(sorted(u.rsplit("/", 1)[1] for u in self.sys.fetched), sorted(win.RESEARCH_FILES))
        pinned = self.prepare(device="DESKTOP-EEMFO3L", research={**self.research, "model_sha256": "ab" * 32})
        self.assertEqual(pinned["allowed_kinds"], ["research.inventory", "research.model_hash", "youngmin.r11"])
        self.assertEqual(json.loads(self.pp["config"].read_text("utf-8"))["research"]["model_sha256"], "ab" * 32)
        self.assertEqual(pinned["token_sha256"], out["token_sha256"], "the same research token is kept")
        self.assertNotIn("allowedKinds", pinned["register_on_server"]["device"])
        self.assertEqual(pinned["register_on_server"]["fleet_device"]["allowedKinds"], ["research.inventory", "research.model_hash"],
                         "the server adds youngmin.r11 itself once it pins the model")

    def test_refusals(self):
        for research, code in (({**self.research, "model": "Qwen3:8B"}, "RESEARCH_MODEL_REQUIRED"),
                               ({**self.research, "model_sha256": "xyz"}, "INVALID_MODEL_SHA256"),
                               ({**self.research, "models_dir": "relative\\models"}, "RESEARCH_PATH_NOT_ABSOLUTE")):
            with self.assertRaisesRegex(RuntimeError, code):
                self.prepare(device="DESKTOP-EEMFO3L", research=research)
        with self.assertRaisesRegex(RuntimeError, "NO_FLEET_INVENTORY_ON_THE_RESEARCH_AGENT"):
            self.prepare(device="DESKTOP-EEMFO3L", research=self.research, fleet_denylist=["DESKTOP-1QGT8D6"])
        with self.assertRaisesRegex(RuntimeError, "RESEARCH_SETTINGS_ONLY_WITH_THE_RESEARCH_PROFILE"):
            self.prepare(device="DESKTOP-EEMFO3L")
        win.use_profile("agent")
        with self.assertRaisesRegex(RuntimeError, "RESEARCH_SETTINGS_ONLY_WITH_THE_RESEARCH_PROFILE"):
            self.prepare(device="DESKTOP-EEMFO3L", research=self.research)

    def test_install_registers_its_own_task(self):
        out = self.install(device="DESKTOP-EEMFO3L", research=self.research)
        self.assertEqual(out["task"], "RIAN Commander V2 Research Agent")
        self.assertTrue(out["server_contact"])
        self.assertIn("RIAN-Commander-V2-Research", self.sys.scheduled["arguments"])


@unittest.skipUnless(sys.platform == "win32" and os.environ.get("RIAN_TEST_ICACLS") == "1", "set RIAN_TEST_ICACLS=1 on Windows")
class RealFolderPermissions(unittest.TestCase):
    def test_the_folder_is_limited_to_the_current_user(self):
        tmp = Path(tempfile.mkdtemp(prefix="rian-acl-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        target = tmp / "RIAN-Commander-V2"
        target.mkdir()
        system = win.System()
        system.restrict(target)
        listing = subprocess.run(["icacls", str(target)], capture_output=True, text=True, errors="replace").stdout
        self.assertIn(os.environ["USERNAME"].lower(), listing.lower())
        self.assertNotIn("(I)", listing, "no inherited entries are left")
        (target / "device-token").write_text("x" * 48)  # a file created afterwards inherits the same limit
        self.assertNotIn("Everyone", subprocess.run(["icacls", str(target / "device-token")], capture_output=True, text=True,
                                                    errors="replace").stdout)


@unittest.skipUnless(sys.platform == "win32" and os.environ.get("RIAN_TEST_SCHEDULED_TASK") == "1",
                     "set RIAN_TEST_SCHEDULED_TASK=1 on a disposable Windows machine (CI)")
class RealScheduledTask(unittest.TestCase):
    """Registers a uniquely named task that is never started, checks it as Task Scheduler stored it, removes it."""

    def test_register_inspect_remove(self):
        name = "RIAN Commander V2 Agent test " + uuid.uuid4().hex[:8]
        tmp = Path(tempfile.mkdtemp(prefix="rian-task-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        system = win.System({**os.environ, "LOCALAPPDATA": str(tmp)})
        pp = win.paths(system.base())
        values = {"RIAN_TASK_NAME": name}

        def remove_test_task():  # by its own unique name only, never the real RIAN task
            with contextlib.suppress(RuntimeError):
                system.powershell(win.PS_REMOVE, values)

        self.addCleanup(remove_test_task)
        with mock.patch.object(win, "TASK_NAME", name):
            self.assertIsNone(win.task(system, pp))
            system.powershell(win.PS_REGISTER, {**values, "RIAN_TASK_USER": system.account(), "RIAN_PYTHONW": str(system.pythonw()),
                                                "RIAN_AGENT_DIR": str(pp["agent"]),
                                                "RIAN_TASK_ARGS": '"%s" run --config "%s"' % (pp["agent"] / "rian-v2-agent.py", pp["config"])})
            self.assertEqual(win.task(system, pp), {"state": "Ready", "ours": True})
            stored = json.loads(system.powershell(
                "$t=Get-ScheduledTask -TaskName $env:RIAN_TASK_NAME;[pscustomobject]@{"
                "trigger=[string]@($t.Triggers)[0].CimClass.CimClassName;level=[string]$t.Principal.RunLevel;"
                "logon=[string]$t.Principal.LogonType;multiple=[string]$t.Settings.MultipleInstances;"
                "limit=[string]$t.Settings.ExecutionTimeLimit;restarts=$t.Settings.RestartCount}|ConvertTo-Json -Compress", values).strip())
            self.assertEqual(stored, {"trigger": "MSFT_TaskLogonTrigger", "level": "Limited", "logon": "Interactive",
                                      "multiple": "IgnoreNew", "limit": "PT0S", "restarts": 999})
            system.powershell(win.PS_REMOVE, values)
            self.assertIsNone(win.task(system, pp))


if __name__ == "__main__":
    unittest.main()
