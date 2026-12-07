"""Tests for rian_exec.py with real processes and temporary directories only. No network, no relay."""
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("rian_exec_under_test", HERE / "rian_exec.py")
ex = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ex)

WINDOWS = os.name == "nt"
SHELL = "cmd" if WINDOWS else "sh"
PY = '"%s"' % sys.executable
# The policy refuses allowed roots inside system folders, and macOS keeps temporary files in one
# (/var/folders -> /private/var). There the test folders go under the home folder instead.
TMP_BASE = str(Path.home()) if ex.root_too_broad(os.path.realpath(tempfile.gettempdir())) else None


def sh(posix, windows):
    return windows if WINDOWS else posix


def link_dir(target, link):
    """A directory link; on Windows without symlink rights, a junction. False if neither can be made."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        if not WINDOWS:
            return False
    try:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return True
    except (ImportError, AttributeError, OSError):
        return False


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rian-exec-", dir=TMP_BASE)).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "work"
        self.root.mkdir()
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        (self.tmp / "state" / "jobs").mkdir(parents=True)
        self.cfg = {"state_dir": str(self.tmp / "state"),
                    "exec": {"roots": [str(self.root)], "shells": ex.default_shells(), "max_timeout_seconds": 120, "allow_stdin": True}}
        self.job = self.tmp / "state" / "jobs" / "job-1"
        self.job.mkdir()
        self.cancel = False

    def run_cmd(self, command, timeout=60, stdin=False, scope=None, approval="owner", shell=SHELL, cwd=None, deadline=None):
        params = {"shell": shell, "command": command, "cwd": str(cwd or self.root), "timeout_seconds": timeout, "stdin": stdin}
        return ex.run("exec.run", params, self.cfg, scope, approval, self.job, lambda: self.cancel or (self.job / "cancel").exists(),
                      lambda **k: None, deadline or time.time() + 3600)

    def output(self, stream):
        lines = (self.job / "output.jsonl").read_text("utf-8").splitlines()
        return "".join(json.loads(x)["t"] for x in lines if json.loads(x)["s"] == stream)


class Classifier(unittest.TestCase):
    def test_shared_cases(self):
        cases = json.loads((HERE / "exec-policy-cases.json").read_text("utf-8"))["cases"]
        for case in cases:
            got = ex.classify(case[0])
            self.assertEqual(got["level"], case[1], case[0])
            if len(case) > 2:
                self.assertIn(case[2], got["reasons"], case[0])

    def test_shared_root_cases(self):
        cases = json.loads((HERE / "exec-policy-cases.json").read_text("utf-8"))["roots"]
        for root, family, refused in cases:
            self.assertEqual(ex.root_too_broad(root, {"posix": "posix", "win32": "nt"}[family]), refused, root)


class Policy(Base):
    def test_exec_needs_a_local_policy(self):
        with self.assertRaisesRegex(ex.ExecError, "EXEC_NOT_CONFIGURED"):
            ex.local_policy({})
        for bad in ({"roots": []}, {"roots": ["relative/dir"]}, {"roots": [str(self.root)], "shells": ["fish"]},
                    {"roots": [str(self.root)], "max_timeout_seconds": 0}, {"roots": [str(self.root)], "allow_stdin": "yes"}):
            with self.assertRaisesRegex(ex.ExecError, "EXEC_POLICY_INVALID"):
                ex.local_policy({"exec": bad})

    def test_paths_stay_inside_the_roots(self):
        roots = ex.effective_roots(ex.local_policy(self.cfg), None)
        (self.root / "a.txt").write_text("x")
        self.assertEqual(ex.confine(str(self.root / "a.txt"), roots), os.path.realpath(self.root / "a.txt"))
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            ex.confine(str(self.root / ".." / "outside"), roots)
        with self.assertRaisesRegex(ex.ExecError, "PATH_NOT_ABSOLUTE"):
            ex.confine("work/a.txt", roots)
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            ex.confine(str(self.root) + "-sibling", roots)  # a prefix is not containment
        try:
            os.symlink(self.outside, self.root / "link", target_is_directory=True)
        except (OSError, NotImplementedError):
            return  # symlinks need extra rights on Windows
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            ex.confine(str(self.root / "link" / "x"), roots, must_exist=False)

    def test_roots_cannot_be_the_whole_disk_or_a_system_folder(self):
        broad = ["C:\\", "C:\\Windows\\System32", "c:\\users\\"] if WINDOWS else ["/", "/System/Library", "/usr/local", "/Users", "/Volumes/"]
        for root in broad + [str(Path.home())]:
            with self.assertRaisesRegex(ex.ExecError, "EXEC_POLICY_ROOT_TOO_BROAD", msg=root):
                ex.local_policy({"exec": {"roots": [root]}})
        ex.local_policy({"exec": {"roots": [str(self.root)]}})
        # A link inside an allowed place that resolves to a system folder is checked where it leads.
        link = self.root / "to-system"
        if not link_dir("C:\\Windows" if WINDOWS else "/usr", link):
            self.skipTest("no directory links on this PC")
        self.addCleanup(os.rmdir if WINDOWS else os.unlink, link)  # removes the link, never its target
        with self.assertRaisesRegex(ex.ExecError, "EXEC_POLICY_ROOT_TOO_BROAD"):
            ex.local_policy({"exec": {"roots": [str(link)]}})

    def test_the_agent_never_reaches_its_own_state_configuration_or_token(self):
        state = self.root / "rian-home" / "state"
        state.mkdir(parents=True)
        (state.parent / "agent.json").write_text("{}")
        token = self.root / "secrets" / "device.token"
        token.parent.mkdir()
        token.write_text("x" * 40)
        (self.root / "notes.txt").write_text("ok")
        cfg = {**self.cfg, "state_dir": str(state), "token_file": str(token)}

        def op(kind, **params):
            return ex.run(kind, params, cfg, None, "owner", self.job, lambda: False, lambda **k: None, time.time() + 60)

        for kind, params in [("file.read", {"path": str(token)}), ("file.read", {"path": str(state.parent / "agent.json")}),
                             ("file.write", {"path": str(state / "x.txt"), "content": "x", "mode": "create"}),
                             ("file.list", {"path": str(self.root)}), ("file.list", {"path": str(token.parent)}),
                             ("file.search", {"root": str(self.root), "name": "*"}),
                             ("file.move", {"from": str(state.parent), "to": str(self.root / "moved")}),
                             ("exec.run", {"shell": SHELL, "command": "echo x", "cwd": str(state), "timeout_seconds": 10, "stdin": False})]:
            with self.assertRaisesRegex(ex.ExecError, "PATH_PROTECTED", msg=kind):
                op(kind, **params)
        self.assertEqual(op("file.read", path=str(self.root / "notes.txt"))[2]["text"], "ok")

    def test_session_scope_narrows_the_local_roots(self):
        sub = self.root / "proj"
        sub.mkdir()
        policy = ex.local_policy(self.cfg)
        self.assertEqual(ex.effective_roots(policy, {"roots": [str(sub)]}), [os.path.realpath(sub)])
        with self.assertRaisesRegex(ex.ExecError, "SCOPE_OUTSIDE_LOCAL_ROOTS"):
            ex.effective_roots(policy, {"roots": [str(self.outside)]})


class Commands(Base):
    def test_streams_output_and_exit_code(self):
        outcome, code, out = self.run_cmd(sh("echo hello; echo oops >&2; exit 3", "echo hello& echo oops 1>&2& exit /b 3"))
        self.assertEqual((outcome, code), ("FAILED", 3))
        self.assertIn("hello", self.output("o"))
        self.assertIn("oops", self.output("e"))
        self.assertEqual(out["exit_code"], 3)
        self.assertIn("hello", out["stdout_tail"])
        self.assertTrue((self.job / "exec.json").exists())

    def test_success_and_working_directory(self):
        (self.root / "marker.txt").write_text("x")
        outcome, code, out = self.run_cmd(sh("ls", "dir /b"))
        self.assertEqual((outcome, code), ("SUCCEEDED", 0))
        self.assertIn("marker.txt", self.output("o"))

    def test_timeout_stops_the_whole_tree(self):
        script = self.root / "spawn.py"
        script.write_text("import subprocess,sys,time\n"
                          "subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n"
                          "print('started', flush=True)\ntime.sleep(60)\n")
        start = time.time()
        outcome, code, out = self.run_cmd(PY + ' "%s"' % script, timeout=2)
        self.assertEqual((outcome, code), ("TIMED_OUT", 124))
        self.assertLess(time.time() - start, 25)
        self.assertEqual(out["stopped"], "TIMED_OUT")
        pid = json.loads((self.job / "exec.json").read_text("utf-8"))["pid"]
        if not WINDOWS:
            with self.assertRaises(ProcessLookupError):  # no process of the job's group is left
                for _ in range(50):
                    os.killpg(pid, 0)
                    time.sleep(0.1)

    def test_cancel_file_stops_a_running_command(self):
        threading.Timer(1.0, lambda: (self.job / "cancel").write_text("OWNER_CANCELLED")).start()
        outcome, code, _ = self.run_cmd(PY + ' -c "import time; time.sleep(60)"')
        self.assertEqual((outcome, code), ("CANCELLED", 130))

    def test_input_is_delivered_once_in_order(self):
        script = self.root / "echo_input.py"
        script.write_text("import sys\nfor line in sys.stdin:\n    print('got:' + line.strip(), flush=True)\n")

        def feed():
            time.sleep(0.8)
            with open(self.job / "input.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"seq": 1, "text": "first\n"}) + "\n")
                fh.write(json.dumps({"seq": 1, "text": "first\n"}) + "\n")   # a resend is ignored
                fh.write(json.dumps({"seq": 2, "text": "두번째\n", "eof": True}) + "\n")

        threading.Thread(target=feed).start()
        outcome, code, _ = self.run_cmd(PY + ' "%s"' % script, stdin=True)
        self.assertEqual(outcome, "SUCCEEDED")
        text = self.output("o")
        self.assertEqual(text.count("got:first"), 1)
        self.assertIn("got:두번째", text)

    def test_owner_refusals_before_anything_runs(self):
        with self.assertRaisesRegex(ex.ExecError, "COMMAND_BLOCKED"):
            self.run_cmd("sudo id")
        with self.assertRaisesRegex(ex.ExecError, "DANGEROUS_COMMAND_NEEDS_OWNER_APPROVAL"):
            self.run_cmd("git reset --hard", approval="grant", scope={"roots": [str(self.root)], "capabilities": ["run"]})
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            self.run_cmd(sh("pwd", "cd"), cwd=self.outside)
        with self.assertRaisesRegex(ex.ExecError, "TIMEOUT_ABOVE_LOCAL_LIMIT"):
            self.run_cmd(sh("pwd", "cd"), timeout=121)
        with self.assertRaisesRegex(ex.ExecError, "SCOPE_DENIES_RUN"):
            self.run_cmd(sh("pwd", "cd"), scope={"roots": [str(self.root)], "capabilities": ["read"]})
        with self.assertRaisesRegex(ex.ExecError, "STDIN_NOT_ALLOWED"):
            self.run_cmd(sh("pwd", "cd"), stdin=True, scope={"roots": [str(self.root)], "capabilities": ["run"]})
        with self.assertRaisesRegex(ex.ExecError, "SHELL_NOT_ALLOWED|SHELL_NOT_SUPPORTED|INVALID_PARAMS"):
            self.run_cmd("echo x", shell="bash" if WINDOWS else "powershell")
        self.assertFalse((self.job / "output.jsonl").exists(), "nothing was started")

    def test_dangerous_command_runs_with_a_per_command_owner_approval(self):
        sub = self.root / "old"
        (sub / "inner").mkdir(parents=True)
        outcome, _, out = self.run_cmd(sh('rm -rf "%s"' % sub, 'rmdir /s /q "%s"' % sub), approval="owner")
        self.assertEqual(outcome, "SUCCEEDED")
        self.assertEqual(out["risk"], "dangerous")
        self.assertFalse(sub.exists())

    def test_device_token_never_reaches_the_command(self):
        os.environ["RIAN_V2_DEVICE_TOKEN"] = "synthetic-device-token-value"
        self.addCleanup(os.environ.pop, "RIAN_V2_DEVICE_TOKEN", None)
        self.run_cmd(sh("echo [$RIAN_V2_DEVICE_TOKEN]", "echo [%RIAN_V2_DEVICE_TOKEN%]"))
        self.assertNotIn("synthetic-device-token-value", self.output("o"))

    @unittest.skipUnless(WINDOWS, "PowerShell")
    def test_powershell_output_is_utf8(self):
        outcome, _, _ = self.run_cmd("Write-Output '한글 출력'; Get-Location | Out-Null", shell="powershell")
        self.assertEqual(outcome, "SUCCEEDED")
        self.assertIn("한글 출력", self.output("o"))

    def test_processes_lists_and_marks_rian_jobs(self):
        (self.job / "exec.json").write_text(json.dumps({"pid": os.getpid(), "started": time.time()}), "utf-8")
        outcome, _, out = ex.run("exec.processes", {}, self.cfg, None, "owner", self.job, lambda: False, lambda **k: None, time.time() + 60)
        self.assertEqual(outcome, "SUCCEEDED")
        mine = [p for p in out["processes"] if p["pid"] == os.getpid()]
        if mine:  # the list is capped by CPU and memory order
            self.assertEqual(mine[0].get("rian_job"), "job-1")
        self.assertGreater(out["count"], 1)


class Files(Base):
    def op(self, kind, scope=None, **params):
        return ex.run(kind, params, self.cfg, scope, "owner", self.job, lambda: False, lambda **k: None, time.time() + 60)

    def test_write_read_edit_with_preconditions(self):
        path = str(self.root / "notes.txt")
        outcome, _, out = self.op("file.write", path=path, content="alpha\nbeta\nbeta\n", mode="create")
        self.assertEqual(outcome, "SUCCEEDED")
        first = out["sha256_after"]
        with self.assertRaisesRegex(ex.ExecError, "FILE_EXISTS"):
            self.op("file.write", path=path, content="x", mode="create")
        with self.assertRaisesRegex(ex.ExecError, "EXPECTED_SHA256_MISMATCH"):
            self.op("file.write", path=path, content="x", mode="overwrite")
        _, _, read = self.op("file.read", path=path, offset=1, length=1)
        self.assertEqual((read["text"], read["total_lines"], read["truncated"]), ("beta\n", 3, True))
        _, _, tail = self.op("file.read", path=path, offset=-1)
        self.assertEqual(tail["text"], "beta\n")
        outcome, _, miss = self.op("file.edit", path=path, old_text="beta", new_text="gamma")
        self.assertEqual((outcome, miss["error"], miss["found"]), ("FAILED", "EDIT_MATCH_COUNT_MISMATCH", 2))
        self.assertEqual(hashlib.sha256(Path(path).read_bytes()).hexdigest(), first, "a mismatch changes nothing")
        outcome, _, edited = self.op("file.edit", path=path, old_text="beta", new_text="gamma", expected_count=2, expected_sha256=first)
        self.assertEqual((outcome, edited["replaced"], edited["first_line"]), ("SUCCEEDED", 2, 2))
        self.assertEqual(Path(path).read_text("utf-8"), "alpha\ngamma\ngamma\n")
        with self.assertRaisesRegex(ex.ExecError, "EXPECTED_SHA256_MISMATCH"):
            self.op("file.edit", path=path, old_text="alpha", new_text="a", expected_sha256=first)
        outcome, _, over = self.op("file.write", path=path, content="new\n", mode="overwrite", expected_sha256=edited["sha256_after"])
        self.assertEqual(outcome, "SUCCEEDED")
        self.op("file.write", path=path, content="more\n", mode="append")
        self.assertEqual(Path(path).read_text("utf-8"), "new\nmore\n")
        self.assertFalse(list(self.root.glob("*.rian-tmp-*")), "no temporary file is left behind")

    def test_paths_outside_and_binary_and_utf16(self):
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            self.op("file.write", path=str(self.outside / "x.txt"), content="x", mode="create")
        with self.assertRaisesRegex(ex.ExecError, "PATH_OUTSIDE_ALLOWED_ROOTS"):
            self.op("file.read", path=str(self.root / ".." / "outside" / "x.txt"))
        (self.root / "b.bin").write_bytes(b"\x00\x01\x02" * 10)
        with self.assertRaisesRegex(ex.ExecError, "BINARY_FILE"):
            self.op("file.read", path=str(self.root / "b.bin"))
        (self.root / "u16.txt").write_bytes("한글 UTF-16\n".encode("utf-16"))
        _, _, out = self.op("file.read", path=str(self.root / "u16.txt"))
        self.assertEqual((out["text"], out["encoding"]), ("한글 UTF-16\n", "utf-16"))
        with self.assertRaisesRegex(ex.ExecError, "SCOPE_DENIES_WRITE"):
            self.op("file.write", scope={"roots": [str(self.root)], "capabilities": ["read"]}, path=str(self.root / "y.txt"), content="y", mode="create")

    def test_list_info_search_mkdir_move(self):
        (self.root / "src" / "deep").mkdir(parents=True)
        (self.root / "src" / "app.py").write_text("def main():\n    return 'needle'\n", "utf-8")
        (self.root / "src" / "deep" / "x.txt").write_text("nothing here\n", "utf-8")
        (self.root / "node_modules").mkdir()
        (self.root / "node_modules" / "skip.py").write_text("needle\n", "utf-8")
        _, _, listed = self.op("file.list", path=str(self.root), depth=2)
        paths = {e["path"].replace("\\", "/") for e in listed["entries"]}
        self.assertIn("src/app.py", paths)
        self.assertNotIn("src/deep/x.txt", paths, "depth 2 stops at src/deep")
        _, _, info = self.op("file.info", path=str(self.root / "src" / "app.py"))
        self.assertEqual(info["sha256"], hashlib.sha256((self.root / "src" / "app.py").read_bytes()).hexdigest())
        _, _, found = self.op("file.search", root=str(self.root), content="NEEDLE")
        self.assertEqual([(Path(r["path"]).name, r["line"]) for r in found["results"]], [("app.py", 2)])
        _, _, named = self.op("file.search", root=str(self.root), name="*.txt")
        self.assertEqual([Path(r["path"]).name for r in named["results"]], ["x.txt"])
        self.op("file.mkdir", path=str(self.root / "new" / "dir"))
        self.assertTrue((self.root / "new" / "dir").is_dir())
        self.op("file.move", **{"from": str(self.root / "src" / "app.py"), "to": str(self.root / "new" / "app.py")})
        self.assertTrue((self.root / "new" / "app.py").exists())
        (self.root / "src" / "again.py").write_text("x")
        with self.assertRaisesRegex(ex.ExecError, "TARGET_EXISTS"):
            self.op("file.move", **{"from": str(self.root / "src" / "again.py"), "to": str(self.root / "new" / "app.py")})
        with self.assertRaisesRegex(ex.ExecError, "CANNOT_MOVE_ALLOWED_ROOT"):
            self.op("file.move", **{"from": str(self.root), "to": str(self.root / "elsewhere")})


_agent_spec = importlib.util.spec_from_file_location("rian_v2_agent_streams", HERE / "rian-v2-agent.py")
agent = importlib.util.module_from_spec(_agent_spec)
_agent_spec.loader.exec_module(agent)


class FakeRelay:
    """Answers heartbeats like the server: acknowledges output by seq and hands out input after inputAck."""

    def __init__(self):
        self.calls, self.inputs, self.acks, self.last = [], [], True, 0

    def request(self, method, path, payload=None):
        self.calls.append((path, json.loads(json.dumps(payload))))
        if path.endswith("/heartbeat"):
            out = payload.get("output")
            if out and self.acks:
                self.last = max(self.last, out["seq"])
            return {"state": "RUNNING", "cancel": False, "reason": None, "outputSeq": self.last,
                    "input": [i for i in self.inputs if i["seq"] > payload.get("inputAck", 0)]}
        return {"jobId": "x", "state": "SUCCEEDED"}

    def heartbeats(self):
        return [p for path, p in self.calls if path.endswith("/heartbeat")]


class SupervisorStreams(Base):
    def setUp(self):
        super().setUp()
        self.relay = FakeRelay()
        cfg = {**self.cfg, "relay_url": "https://relay.example.test", "device_id": "pc", "allowed_kinds": ["exec.run"]}
        self.sup = agent.Supervisor(cfg, self.tmp / "agent.json", self.relay)
        self.dir = self.sup.jobs / "0f8fad5b-d9cb-469f-a165-70867728950e"
        self.dir.mkdir()
        agent.write_json(self.dir / "job.json", {"jobId": self.dir.name, "kind": "exec.run", "params": {}, "leaseToken": "t" * 43,
                                                 "leaseSeconds": 30, "runDeadline": time.time() + 600, "claimedAt": time.time(),
                                                 "runnerPid": os.getpid()})
        (self.dir / "alive").write_text(str(os.getpid()))

    def emit(self, *items):
        with open(self.dir / "output.jsonl", "a", encoding="utf-8") as fh:
            for stream, text in items:
                fh.write(json.dumps({"s": stream, "t": text}, ensure_ascii=False) + "\n")

    def tick(self):
        job = agent.read_json(self.dir / "job.json")
        job["nextHeartbeat"] = 0
        agent.write_json(self.dir / "job.json", job)
        self.sup.supervise(self.dir)
        return agent.read_json(self.dir / "job.json")

    def test_output_is_committed_only_after_the_server_acknowledges_it(self):
        self.emit(("o", "line 1\n"), ("o", "line 2\n"), ("e", "warn\n"))
        job = self.tick()
        sent = self.relay.heartbeats()[-1]
        self.assertEqual(sent["output"], {"seq": 1, "chunks": [{"stream": "stdout", "text": "line 1\nline 2\n"}, {"stream": "stderr", "text": "warn\n"}]})
        self.assertEqual((job["outSeq"], job["outCommitted"], "outPending" in job), (1, (self.dir / "output.jsonl").stat().st_size, False))
        self.relay.acks = False  # the reply is lost
        self.emit(("o", "한글 3\n"))
        job = self.tick()
        first = self.relay.heartbeats()[-1]["output"]
        self.assertEqual(job["outPending"]["seq"], 2)
        self.emit(("o", "line 4\n"))  # more output arrives before the resend
        self.relay.acks = True
        job = self.tick()
        self.assertEqual(self.relay.heartbeats()[-1]["output"], first, "the resend is byte for byte the same chunk")
        self.assertEqual((job["outSeq"], "outPending" in job), (2, False))
        self.tick()
        self.assertEqual(self.relay.heartbeats()[-1]["output"]["chunks"], [{"stream": "stdout", "text": "line 4\n"}])

    def test_input_is_written_once_for_the_runner(self):
        self.relay.inputs = [{"seq": 1, "text": "yes\n", "eof": False}, {"seq": 2, "text": "", "eof": True}]
        job = self.tick()
        self.assertEqual(job["inAck"], 2)
        self.tick()
        self.assertEqual(self.relay.heartbeats()[-1]["inputAck"], 2)
        lines = [json.loads(x) for x in (self.dir / "input.jsonl").read_text("utf-8").splitlines()]
        self.assertEqual(lines, [{"seq": 1, "text": "yes\n", "eof": False}, {"seq": 2, "text": "", "eof": True}])

    def test_a_finished_command_sends_its_remaining_output_before_the_result(self):
        self.emit(("o", "x" * 5000 + "\n"))
        self.tick()
        self.emit(*[("o", "tail %d\n" % i) for i in range(20)])
        agent.write_json(self.dir / "result.json", {"outcome": "SUCCEEDED", "exitCode": 0, "output": json.dumps({"ok": True})})
        self.sup.supervise(self.dir)
        paths = [p for p, _ in self.relay.calls]
        self.assertTrue(paths[-1].endswith("/complete"), "the result comes last")
        self.assertTrue(paths[-2].endswith("/heartbeat"))
        self.assertIn("tail 19\n", self.relay.heartbeats()[-1]["output"]["chunks"][0]["text"])
        self.assertFalse(self.dir.exists())

    def test_a_long_backlog_sends_the_newest_output_and_says_what_was_skipped(self):
        line = ("o", "y" * 3999 + "\n")
        self.emit(*[line] * 1400)  # about 5.6 MB of journal
        self.tick()
        chunks = self.relay.heartbeats()[-1]["output"]["chunks"]
        self.assertEqual(chunks[0]["stream"], "system")
        self.assertRegex(chunks[0]["text"], r"^\[RIAN: \d+ bytes of earlier output not sent\]")


if __name__ == "__main__":
    unittest.main(verbosity=2)
