"""SALPION regression shards on the Mac (dev.test_shard, repo form): synthetic repositories and a stand-in pytest only.

No network, no real SALPION code, no Python download: the origin is a local bare repository served over file://,
the "venv" is this interpreter, and pytest is a small stand-in committed into the synthetic repository. On macOS the
stand-in runs inside the real sandbox-exec profile; elsewhere (Linux CI) the runner is tested without it.
"""
import base64
import copy
import importlib.util
import io
import json
import lzma
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rian_fleet_tasks as F  # noqa: E402

_spec = importlib.util.spec_from_file_location("rian_v2_agent_under_test", HERE / "rian-v2-agent.py")
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

POSIX = os.name != "nt"
MAC = sys.platform == "darwin"
SANDBOX = "/usr/bin/sandbox-exec" if MAC and os.access("/usr/bin/sandbox-exec", os.X_OK) else None
CASES = json.loads((HERE / "dev-test-shard-cases.json").read_text("utf-8"))
PLATFORMS = ("darwin", "linux")
PLENTY = {"available_mib": 64000, "total_mib": 65536, "os_level": 1}
FAKE_TOKEN = "ghp_" + "A1b2C3d4E5" * 4
DEVICE_TOKEN = "device-token-value-" + "x" * 30

FAKE_PYTEST = r'''
import os, socket, subprocess, sys, time
args = sys.argv[1:]
junit = next(a.split("=", 1)[1] for a in args if a.startswith("--junitxml="))
paths = [a for a in args if a.startswith("tests")]
print("ENV", os.environ.get("PYTHONPATH"), os.environ.get("SALPION_QA_BROWSER_CHANNEL"), os.environ.get("OMP_NUM_THREADS"),
      os.environ.get("HTTPS_PROXY"), os.environ.get("NO_PROXY"), "TMP_IN_RUN" if "/runs/" in os.environ.get("TMPDIR", "") else "TMP_ELSEWHERE",
      "HOME_IN_RUN" if "/runs/" in os.environ.get("HOME", "") else "HOME_REAL", os.environ.get("GIT_CONFIG_GLOBAL"), flush=True)
print("ARGS", " ".join(a for a in args if not a.startswith("--junitxml=")), flush=True)
cases = []

def write_junit(extra_note=None):
    xml = ['<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" tests="%d">' % len(cases)]
    for p, name, err in cases:
        cls = p[:-3].replace("/", ".") if p.endswith(".py") else p.replace("/", ".")
        if err and err.startswith("SKIP"):
            xml.append('<testcase classname="%s" name="%s" time="0.001"><skipped message="%s"/></testcase>' % (cls, name, err[5:]))
        elif err:
            xml.append('<testcase classname="%s" name="%s" time="0.020"><failure message="%s">trace</failure></testcase>' % (cls, name, err))
        else:
            xml.append('<testcase classname="%s" name="%s" time="0.010"/>' % (cls, name))
    xml.append("</testsuite></testsuites>")
    open(junit, "w").write("".join(xml))

try:
    for p in paths:
        name = p.split("/")[-1]
        cases.append((p, "test_a", None))
        if name == "test_spawn.py":
            # Like Playwright starting Chromium: a child in a session and process group of its own.
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"], start_new_session=True)
            open(".child_pid", "w").write(str(child.pid))
        if name in ("test_slow.py", "test_spawn.py"):
            for _ in range(int(os.environ.get("FAKE_SLOW", "40"))):
                time.sleep(0.25)
        if name == "test_fail.py":
            cases.append((p, "test_bad", "assert 1 == 2"))
            print("leak attempt", sys.argv and "%s" % open(".token-to-leak").read().strip(), flush=True)
        if name == "test_skip.py":
            cases.append((p, "test_skipped", "SKIP windows only (DPAPI)"))
        if name == "test_sandbox.py":
            out = []
            try:
                open(os.environ["SECRET_PATH"]).read()
                out.append("SECRET_READ")
            except OSError:
                out.append("SECRET_BLOCKED")
            try:
                open(os.environ["ESCAPE_PATH"], "w").write("x")
                out.append("WRITE_ESCAPED")
            except OSError:
                out.append("WRITE_BLOCKED")
            try:
                s = socket.create_connection(("1.1.1.1", 443), timeout=3)
                s.close()
                out.append("NET_OPEN")
            except OSError:
                out.append("NET_BLOCKED")
            try:
                s = socket.create_connection(("127.0.0.1", int(os.environ["LOOP_PORT"])), timeout=3)
                s.close()
                out.append("LOOPBACK_OK")
            except OSError as e:
                out.append("LOOPBACK_FAILED")
            open(os.path.join(os.path.dirname(junit), "allowed-write.txt"), "w").write("ok")
            print("SANDBOX", " ".join(out), flush=True)
except KeyboardInterrupt:
    cases.append((paths[-1], "test_interrupted", "SKIP interrupted"))
    write_junit()
    print("INTERRUPTED: junit written", flush=True)
    sys.exit(2)
write_junit()
print("=" * 20 + " slowest 3 durations " + "=" * 20)
for p, name, _ in cases[:3]:
    print("0.01s call     %s::%s" % (p, name))
print("=" * 20 + " short test summary info " + "=" * 20)
failed = [c for c in cases if c[2] and not c[2].startswith("SKIP")]
print("%d failed, %d passed" % (len(failed), len(cases) - len(failed)))
sys.exit(1 if failed else 0)
'''


def canonical(case=None):
    p = copy.deepcopy(CASES["base"])
    for path, value in ((case or {}).get("set") or {}).items():
        node, keys = p, path.split(".")
        for k in keys[:-1]:
            node = node[k]
        node[keys[-1]] = value
    for path in (case or {}).get("delete") or []:
        node, keys = p, path.split(".")
        for k in keys[:-1]:
            node = node[k]
        node.pop(keys[-1])
    return p


def git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout.strip()


def unxz(text):
    return lzma.decompress(base64.b64decode(text)).decode("utf-8")


class SharedRules(unittest.TestCase):
    def test_cases_shared_with_the_server(self):
        self.assertGreaterEqual(len(CASES["cases"]), 50)
        for case in CASES["cases"]:
            params = canonical(case)
            if case["ok"]:
                self.assertIs(F.validate_salpion(params), params, case["name"])
            else:
                with self.assertRaises(F.FleetError, msg=case["name"]):
                    F.validate_salpion(params)

    def test_the_pc_takes_only_the_full_canonical_form(self):
        for key in ("python", "venv", "extras", "test_only_deps", "env", "limits"):
            p = canonical()
            p.pop(key)
            with self.assertRaises(F.FleetError, msg=key):
                F.validate_salpion(p)
        for change in ({"repo": CASES["base"]["repo"] + ".git"}, {"test_only_deps": ["imageio-ffmpeg"]}):
            with self.assertRaises(F.FleetError, msg=str(change)):
                F.validate_salpion({**canonical(), **change})

    def test_the_agent_checks_it_locally_and_only_on_a_mac(self):
        cfg = {"allowed_kinds": ["dev.test_shard"]}
        with mock.patch.object(agent.sys, "platform", "darwin"):
            agent.validate_local("dev.test_shard", canonical(), cfg)
            bad = canonical({"set": {"shard.pytest_args": ["-p", "no:skipping"]}})
            with self.assertRaisesRegex(agent.mail.MailError, "INVALID_PARAMS"):
                agent.validate_local("dev.test_shard", bad, cfg)
        for other in ("win32", "linux"):
            with mock.patch.object(agent.sys, "platform", other):
                with self.assertRaisesRegex(agent.mail.MailError, "SALPION_QA_MAC_ONLY"):
                    agent.validate_local("dev.test_shard", canonical(), cfg)

    def test_on_a_mac_dev_test_shard_alone_needs_no_fleet_section(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "agent.json"
            base = {"relay_url": "https://relay.example.test", "device_id": "Oui-MacStudio.local", "state_dir": d}
            path.write_text(json.dumps({**base, "allowed_kinds": ["storage.inventory", "dev.test_shard"]}))
            with mock.patch.object(agent.sys, "platform", "darwin"):
                self.assertIn("dev.test_shard", agent.load_config(path)["allowed_kinds"])
            with mock.patch.object(agent.sys, "platform", "win32"):
                with self.assertRaises(SystemExit) as cm:
                    agent.load_config(path)
                self.assertEqual(str(cm.exception), "CONFIG_FLEET_DENYLIST_REQUIRED")
            path.write_text(json.dumps({**base, "allowed_kinds": ["dev.test_shard", "fleet.inventory"]}))
            with mock.patch.object(agent.sys, "platform", "darwin"):
                with self.assertRaises(SystemExit, msg="other fleet kinds still need this PC's own denylist"):
                    agent.load_config(path)

    def test_mac_only_and_never_unconfined(self):
        if not MAC:
            self.assertEqual(F.salpion_shard(canonical(), "j", lambda **k: None, lambda: False), {"ok": False, "error": "SALPION_QA_MAC_ONLY"})
        r = F.salpion_shard(canonical(), "j", lambda **k: None, lambda: False, platforms=(sys.platform,), sandbox="/no/such/sandbox-exec")
        self.assertEqual(r["error"], "SANDBOX_UNAVAILABLE")

    def test_sandbox_profile(self):
        prof = F.sandbox_profile("/Users/o", "/Users/o/salpion-mac/runs/j1", "/Users/o/salpion-mac/qa-repo")
        lines = prof.splitlines()
        self.assertEqual(lines[:2], ["(version 1)", "(allow default)"])
        for needle in ('(subpath "/Users/o/Library/Application Support/RIAN-Commander-V2")', '(subpath "/Users/o/Library/Keychains")',
                       '(subpath "/Users/o/.ssh")', '(literal "/Users/o/.gitconfig")', '(deny file-write* (subpath "/"))',
                       '(deny network-outbound)', '(allow network-outbound (remote ip "localhost:*") (remote unix-socket))',
                       'com.apple.SecurityServer', '(literal "/bin/launchctl")'):
            self.assertIn(needle, prof)
        # Later rules win: the write allowance comes after the blanket write deny, the .git deny after the allowance.
        order = [next(i for i, l in enumerate(lines) if l.startswith(x)) for x in
                 ("(deny file-read* file-write*", '(deny file-write* (subpath "/"))', "(allow file-write*")]
        order.append(next(i for i, l in enumerate(lines) if "qa-repo/.git" in l))
        self.assertEqual(order, sorted(order))
        self.assertEqual(len(set(order)), 4)
        self.assertIn(F._sbpl('a"b\\c'), ['"a\\"b\\\\c"'])

    def test_process_tree_includes_a_detached_browser(self):
        rows = [(100, 1, 100, 1000, "/x/qa-venv/bin/python"), (101, 100, 100, 2000, "node"),
                (102, 101, 102, 300000, "/x/ms-playwright/chromium_headless_shell-1/chrome-mac/headless_shell"),
                (103, 102, 102, 50000, "renderer"), (200, 1, 200, 999999, "ollama"),
                (300, 1, 300, 40000, "/x/ms-playwright/chromium_headless_shell-1/chrome-mac/headless_shell")]
        tree, groups, rss = F.run_tree(rows, 100, ("/x/ms-playwright/",))
        self.assertEqual(tree, {100, 101, 102, 103, 300}, "the browser re-parented to launchd is still the run's")
        self.assertEqual(groups, {100, 102, 300})
        self.assertEqual(round(rss), round((1000 + 2000 + 300000 + 50000 + 40000) / 1024))
        self.assertNotIn(200, tree, "research processes are never part of the run")

    def test_redaction(self):
        text = "token %s and %s and Bearer %s ok" % (DEVICE_TOKEN, FAKE_TOKEN, "z" * 30)
        out = F._redact(text, [DEVICE_TOKEN])
        self.assertNotIn(DEVICE_TOKEN, out)
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertNotIn("z" * 30, out)
        self.assertTrue(out.endswith(" ok"))


class PinnedPython(unittest.TestCase):
    def tar(self, members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, kind, target in members:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    data = b"x"
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
                else:
                    info.type, info.linkname = tarfile.SYMTYPE, target
                    t.addfile(info)
        return buf.getvalue()

    def test_archive_names_and_links_stay_inside(self):
        with tempfile.TemporaryDirectory() as d:
            good = self.tar([("python/bin/python3.12", "file", None), ("python/bin/python3", "link", "python3.12")])
            F._safe_extract(good, d)
            self.assertTrue((Path(d) / "python" / "bin" / "python3.12").is_file())
        for bad in ([("../evil", "file", None)], [("/abs", "file", None)], [("python/x", "link", "../../../etc")],
                    [("python/y", "link", "/etc/passwd")]):
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(F._SalpionFail, msg=str(bad)) as cm:
                    F._safe_extract(self.tar(bad), d)
                self.assertEqual(cm.exception.code, "PYTHON_ARCHIVE_REFUSED")
                self.assertEqual(os.listdir(d), [], "nothing extracted from a refused archive")

    def test_the_pin(self):
        self.assertRegex(F.PYTHON_312["sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(F.PYTHON_312["url"].startswith("https://github.com/astral-sh/python-build-standalone/releases/download/"))
        self.assertIn("aarch64-apple-darwin-install_only", F.PYTHON_312["url"])


@unittest.skipUnless(POSIX and shutil.which("git"), "the shard runs on macOS (POSIX process groups)")
class Runner(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="salpion-qa-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        work = self.tmp / "src"
        for d in ("tests/fixtures", "src/pkg", "experiments/road-cctv", "weights"):
            (work / d).mkdir(parents=True)
        (work / "pyproject.toml").write_text('[project]\nname="x"\nversion="0"\ndependencies=[]\n'
                                             '[project.optional-dependencies]\ndev=["pytest>=8"]\nvideo=["numpy>=1.26"]\n')
        for name in ("test_ok.py", "test_fail.py", "test_skip.py", "test_slow.py", "test_spawn.py", "test_browser.py", "test_sandbox.py"):
            (work / "tests" / name).write_text("def test_a():\n    pass\n")
        (work / "tests" / "fixtures" / "model.pt").write_bytes(b"weights inside tests")
        (work / "src" / "pkg" / "__init__.py").write_text("")
        (work / "experiments" / "road-cctv" / "screen.png").write_bytes(b"\x89PNG not for the Mac")
        (work / "experiments" / "road-cctv" / "probe.json").write_text("{}")
        (work / "weights" / "detector.pt").write_bytes(b"weights not for the Mac")
        (work / "pytest.py").write_text(FAKE_PYTEST)
        (work / ".token-to-leak").write_text(DEVICE_TOKEN + " " + FAKE_TOKEN)
        git(self.tmp, "init", "-q", str(work))
        git(work, "-c", "user.email=t@example.test", "-c", "user.name=t", "add", "-A")
        git(work, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-qm", "synthetic")
        self.commit = git(work, "rev-parse", "HEAD")
        self.origin = self.tmp / "origin.git"
        git(self.tmp, "clone", "-q", "--bare", str(work), str(self.origin))
        git(self.origin, "config", "uploadpack.allowFilter", "true")
        git(self.origin, "config", "uploadpack.allowAnySHA1InWant", "true")
        self.home = self.tmp / "salpion-mac"
        self.progress = []
        # The start gate reads the real CPU load; a busy CI runner must not change what these tests see (one test
        # patches a busy CPU on purpose, over this).
        quiet = mock.patch.object(F.os, "getloadavg", lambda: (0.1, 0.1, 0.1))
        quiet.start()
        self.addCleanup(quiet.stop)

    def run_shard(self, paths=("tests/test_ok.py",), args=None, limits=None, memory=None, **kw):
        p = canonical({"set": {"commit": kw.pop("commit", self.commit), "shard.paths": list(paths),
                               **({"shard.pytest_args": args} if args is not None else {}), **({"limits": limits} if limits else {})}})
        setup = lambda home, py, repo, params: (sys.executable, ["pytest>=8"], "test")  # noqa: E731
        return F.salpion_shard(p, "0f0e0d0c-1111-4222-8333-444455556666", lambda **k: self.progress.append(k),
                               kw.pop("cancelled", lambda: False), home=self.home, platforms=PLATFORMS,
                               source_url="file://" + str(self.origin), python=sys.executable, setup=setup,
                               memory=memory or (lambda: dict(PLENTY)), sandbox=kw.pop("sandbox", SANDBOX),
                               secrets=[DEVICE_TOKEN], **kw)

    def test_a_shard_runs_at_the_commit_and_reports_everything(self):
        r = self.run_shard(paths=("tests/test_ok.py", "tests/test_fail.py", "tests/test_skip.py"))
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["commit"], r["shard"], r["exit_code"], r["passed"]), (self.commit, "browser-full", 1, False))
        self.assertEqual(r["counts"], {"tests": 5, "passed": 3, "failed": 1, "error": 0, "skipped": 1})
        self.assertEqual(r["failures"], [{"id": "tests.test_fail::test_bad", "outcome": "failed", "message": "assert 1 == 2"}])
        self.assertEqual(r["skips"], [{"id": "tests.test_skip::test_skipped", "reason": "windows only (DPAPI)"}])
        repo = self.home / "qa-repo"
        self.assertEqual(git(repo, "rev-parse", "HEAD"), self.commit)
        self.assertEqual(r["tree"], git(repo, "rev-parse", self.commit + "^{tree}"))
        # Images under experiments/ and model weights are neither checked out nor fetched (partial clone).
        local = git(repo, "cat-file", "--batch-check", "--batch-all-objects").split()
        for name in ("experiments/road-cctv/screen.png", "weights/detector.pt", "tests/fixtures/model.pt"):
            self.assertNotIn(git(self.origin, "rev-parse", "HEAD:" + name), local, name + " must not be in the Mac's object store")
        self.assertIn(git(self.origin, "rev-parse", "HEAD:experiments/road-cctv/probe.json"), local)
        files = r["files"]
        lines = unxz(files["results.txt"]["data"]).splitlines()
        self.assertIn("tests.test_fail\tptest_a\tftest_bad", lines)
        self.assertIn("<testsuites>", unxz(files["junit.xml"]["data"]))
        manifest = json.loads(unxz(files["env-manifest.json"]["data"]))
        for key in ("os", "python", "packages", "browser", "commit", "tree", "started_at", "finished_at", "max_rss_mib", "limits", "sandbox"):
            self.assertIn(key, manifest)
        self.assertEqual(manifest["sandbox"]["kind"], "macOS sandbox-exec" if SANDBOX else "none (CI only)")
        self.assertIn("slowest 3 durations", unxz(files["durations.txt"]["data"]))
        log = unxz(files["stdout.log"]["tail_xz_base64"])
        self.assertIn("ENV src chromium 4 http://127.0.0.1:9 localhost,127.0.0.1,::1 TMP_IN_RUN HOME_IN_RUN /dev/null", log)
        self.assertIn("-p no:cacheprovider -rfEs --durations=20", log)
        # Whatever the tests print, tokens never leave the run, and the copy kept on the Mac is redacted too.
        run_dir = self.home / "runs" / "0f0e0d0c-1111-4222-8333-444455556666"
        for blob in (json.dumps(r), (run_dir / "stdout.log").read_text()):
            self.assertNotIn(DEVICE_TOKEN, blob)
            self.assertNotIn(FAKE_TOKEN, blob)
        self.assertIn("[REDACTED]", log)
        for name, entry in files.items():
            parts = [(run_dir / p).read_text("ascii") for p in entry["parts_on_mac"]]
            self.assertTrue(all(len(x) <= F.SALPION_PART_CHARS for x in parts), name)
            whole = lzma.decompress(base64.b64decode("".join(parts)))
            self.assertEqual(F.hashlib.sha256(whole).hexdigest(), entry["sha256"], name)
        self.assertFalse((run_dir / "tmp").exists() or (run_dir / "home").exists(), "the run's temporary folders are removed")
        self.assertLessEqual(len(json.dumps(json.dumps(r, ensure_ascii=False))), F.SALPION_RESULT_BUDGET)
        self.assertIn("testing", [p.get("stage") for p in self.progress])

    def test_core_style_shard_with_ignores_and_a_second_run_reuses_the_checkout(self):
        first = self.run_shard()
        self.assertTrue(first["passed"], first)
        (self.home / "qa-repo" / "leftover.txt").write_text("from an earlier run")
        r = self.run_shard(paths=("tests",), args=["-p", "no:cacheprovider", "--continue-on-collection-errors", "--ignore=tests/test_browser.py"])
        self.assertTrue(r["ok"], r)
        self.assertFalse((self.home / "qa-repo" / "leftover.txt").exists(), "an earlier run's files are cleaned")

    def test_the_commit_and_every_path_are_checked_without_fetching_anything_excluded(self):
        r = self.run_shard(commit="1" * 40)
        self.assertEqual((r["ok"], r["error"], r["stage"]), (False, "SOURCE_FETCH_FAILED", "source"))
        r = self.run_shard(paths=("tests/test_missing.py",))
        self.assertEqual((r["error"], r["detail"]), ("TEST_PATH_NOT_IN_COMMIT", "tests/test_missing.py"))
        r = self.run_shard(args=["--ignore=tests/test_gone.py"])
        self.assertEqual((r["error"], r["detail"]), ("TEST_PATH_NOT_IN_COMMIT", "tests/test_gone.py"))
        r = self.run_shard(paths=("tests/fixtures/model.pt",))
        self.assertEqual((r["error"], r["detail"]), ("TEST_PATH_EXCLUDED", "tests/fixtures/model.pt"))
        local = git(self.home / "qa-repo", "cat-file", "--batch-check", "--batch-all-objects").split()
        self.assertNotIn(git(self.origin, "rev-parse", "HEAD:tests/fixtures/model.pt"), local, "checking a path fetched nothing")
        self.assertFalse((self.home / "runs").exists() and any((self.home / "runs").iterdir()), "no test run started")

    def test_start_waits_for_memory_and_cpu(self):
        t = [1000.0]
        clock, sleep = (lambda: t[0]), (lambda s: t.__setitem__(0, t[0] + s))
        r = self.run_shard(memory=lambda: {"available_mib": 9000, "total_mib": 65536, "os_level": 1}, clock=clock, sleep=sleep)
        self.assertEqual((r["ok"], r["error"], r["needed_mib"]), (False, "LOCAL_MEMORY_HOLD", 8192 + 8192))
        r = self.run_shard(memory=lambda: dict(PLENTY, os_level=2), clock=clock, sleep=sleep)
        self.assertEqual(r["error"], "OS_MEMORY_PRESSURE")
        with mock.patch.object(F.os, "getloadavg", lambda: (os.cpu_count() * 0.95, 0, 0)):
            r = self.run_shard(clock=clock, sleep=sleep)
        self.assertEqual(r["error"], "CPU_BUSY")

    def test_memory_pressure_pauses_the_whole_run_and_critical_stops_it(self):
        calls = [0]

        def memory():
            calls[0] += 1
            return dict(PLENTY, os_level=2 if calls[0] in (2, 3) else 1)  # first check is the start gate
        r = self.run_shard(paths=("tests/test_slow.py",), memory=memory, sleep=lambda s: time.sleep(min(s, 2.5)))
        self.assertTrue(r["ok"], r)
        self.assertGreaterEqual(r["paused_seconds"], 1)
        self.assertEqual(json.loads(unxz(r["files"]["env-manifest.json"]["data"]))["pauses"][0]["reason"], "OS_MEMORY_PRESSURE")
        self.assertIn("paused", [p.get("stage") for p in self.progress])
        levels = iter([1, 1] + [4] * 1000)  # critical from the second in-run check, once pytest is running
        r = self.run_shard(paths=("tests/test_slow.py",), memory=lambda: dict(PLENTY, os_level=next(levels)), sleep=lambda s: time.sleep(0.2))
        self.assertEqual((r["ok"], r["error"]), (False, "MEMORY_PRESSURE_CRITICAL"))
        self.assertIsNotNone(r["counts"], "pytest was interrupted, not killed, so its JUnit file exists")

    def test_total_pause_is_capped(self):
        levels = iter([1] + [2] * 1000)
        with mock.patch.object(F, "SALPION_HOLD_SECONDS", 3):
            r = self.run_shard(paths=("tests/test_slow.py",), memory=lambda: dict(PLENTY, os_level=next(levels)), sleep=lambda s: time.sleep(1))
        self.assertEqual((r["ok"], r["error"]), (False, "MEMORY_PRESSURE_TIMEOUT"))

    def test_rss_limit_stops_the_whole_tree_including_a_detached_child(self):
        pidfile = self.home / "qa-repo" / ".child_pid"
        real = F.run_tree

        def tree(rows, root, owned=()):
            t, g, _ = real(rows, root, owned)
            return t, g, (99999.0 if pidfile.exists() else 10.0)
        with mock.patch.object(F, "run_tree", tree):
            r = self.run_shard(paths=("tests/test_spawn.py",), sleep=lambda s: time.sleep(0.5))
        self.assertEqual((r["ok"], r["error"]), (False, "MAX_RSS_EXCEEDED"))
        self.assertEqual(r["max_rss_mib"], 99999)
        pid = int(pidfile.read_text())
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError, msg="the child in its own process group is stopped too"):
            os.kill(pid, 0)
        self.assertIsNotNone(r["counts"])

    def test_timeout_deadline_and_cancel(self):
        t = [time.time()]
        r = self.run_shard(paths=("tests/test_slow.py",), limits={"timeout_s": 60, "max_threads": 1, "max_rss_mib": 1024, "pause_on_memory_pressure": "warn"},
                           clock=lambda: t[0], sleep=lambda s: (time.sleep(0.2), t.__setitem__(0, t[0] + 25)))
        self.assertEqual((r["ok"], r["error"]), (False, "TIMEOUT"))
        self.assertTrue(any(f["id"].endswith("test_interrupted") for f in r["skips"]), "pytest wrote its JUnit file on SIGINT")
        r = self.run_shard(paths=("tests/test_slow.py",), deadline=time.time() + F.SALPION_DEADLINE_MARGIN + 3600 + 4,
                           sleep=lambda s: time.sleep(0.5))
        self.assertTrue(r["ok"], "enough time left: runs normally")
        # The job deadline is near: the run stops itself before it and still reports, instead of a bare TIMED_OUT.
        r = self.run_shard(paths=("tests/test_slow.py",), deadline=time.time() + F.SALPION_DEADLINE_MARGIN + 3,
                           limits={"timeout_s": 60, "max_threads": 1, "max_rss_mib": 1024, "pause_on_memory_pressure": "warn"},
                           sleep=lambda s: time.sleep(0.5))
        self.assertEqual((r["ok"], r["error"]), (False, "DEADLINE"))
        self.assertIsNotNone(r["counts"])
        flag = []
        with self.assertRaises(F.FleetCancelled):
            self.run_shard(paths=("tests/test_slow.py",), cancelled=lambda: bool(flag), sleep=lambda s: (flag.append(1), time.sleep(0.2)))

    def test_one_shard_at_a_time(self):
        import fcntl
        self.home.mkdir(parents=True)
        with open(self.home / ".lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.run_shard()["error"], "SALPION_QA_BUSY")
        self.assertTrue(self.run_shard()["ok"])

    @unittest.skipUnless(SANDBOX, "Seatbelt exists only on macOS")
    def test_the_sandbox_keeps_secrets_writes_and_network_in(self):
        secret_dir = Path.home() / "Library" / "Application Support" / "RIAN-Commander-V2" / "sandbox-test"
        secret_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, secret_dir, True)
        (secret_dir / "token").write_text("must not be readable")
        escape = Path.home() / ("rian-sandbox-escape-%d.txt" % os.getpid())
        self.addCleanup(lambda: escape.exists() and escape.unlink())
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        threading.Thread(target=lambda: srv.accept(), daemon=True).start()
        env = {"SECRET_PATH": str(secret_dir / "token"), "ESCAPE_PATH": str(escape), "LOOP_PORT": str(srv.getsockname()[1])}
        with mock.patch.dict(F.SALPION_ENV, {}, clear=False), mock.patch.dict(os.environ, env):
            real_popen = F.subprocess.Popen

            def popen(argv, *a, **k):  # hand the probe locations to the stand-in pytest through its environment
                if k.get("env") and "PLAYWRIGHT_BROWSERS_PATH" in k["env"]:
                    k["env"] = {**k["env"], **env}
                return real_popen(argv, *a, **k)
            with mock.patch.object(F.subprocess, "Popen", popen):
                r = self.run_shard(paths=("tests/test_sandbox.py",))
        self.assertTrue(r["ok"], r)
        log = unxz(r["files"]["stdout.log"]["tail_xz_base64"])
        self.assertIn("SANDBOX SECRET_BLOCKED WRITE_BLOCKED NET_BLOCKED LOOPBACK_OK", log)
        self.assertFalse(escape.exists())
        self.assertTrue((self.home / "runs" / "0f0e0d0c-1111-4222-8333-444455556666" / "allowed-write.txt").exists())


class ResultBudget(unittest.TestCase):
    def rows(self, n, failed_every=7):
        # Names with real entropy (parametrize ids, hashes): regular synthetic names would compress unrealistically well.
        name = lambda i: "test_%s[%s]" % (F.hashlib.sha1(str(i).encode()).hexdigest()[:14], F.hashlib.md5(str(i).encode()).hexdigest()[:10])  # noqa: E731
        return [("failed" if i % failed_every == 0 else "passed", "tests.test_module_%04d" % (i // 50),
                 name(i), "0.01", "기대값과 다름 " * 25 if i % failed_every == 0 else "") for i in range(n)]

    def pack(self, rows, stdout=b""):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "junit.xml").write_bytes(b"<testsuites>" + b"<testcase/>" * 50000 + b"</testsuites>")
        (d / "stdout.log").write_bytes(stdout)
        result = {"ok": True, "failures": [{"id": "x" * 200, "outcome": "failed", "message": "기대값과 다름 " * 25}] * 50,
                  "skips": [{"id": "y" * 200, "reason": "windows only"}] * 200}
        F._salpion_files(result, d, rows, {"packages": [{"name": "p%d" % i, "version": "1.0"} for i in range(300)]}, [DEVICE_TOKEN])
        text = json.dumps(result, ensure_ascii=False)
        self.assertLessEqual(len(json.dumps(text)), 90_000, "the agent's MAX_WIRE check")
        self.assertLessEqual(len(text.encode("utf-8")), 96 * 1024, "the agent's MAX_OUTPUT check")
        return result, d

    def test_a_real_sized_core_shard_keeps_every_test(self):
        rows = self.rows(3300, failed_every=500)
        result, d = self.pack(rows, os.urandom(300000))
        entry = result["files"]["results.txt"]
        body = unxz(entry["data"])
        if entry.get("only"):
            self.assertEqual(entry["passed_count"], sum(1 for r in rows if r[0] == "passed"))
        else:
            self.assertEqual(sum(len(l.split("\t")) - 1 for l in body.splitlines()), 3300)
        self.assertIn("data", result["files"]["env-manifest.json"], "the manifest always fits")

    def test_too_many_for_one_report_falls_back_to_non_passed_plus_count_and_hash(self):
        rows = self.rows(40000, failed_every=97)
        result, d = self.pack(rows)
        entry = result["files"]["results.txt"]
        self.assertEqual(entry["only"], "not passed")
        passed = sorted("%s::%s" % (c, n) for o, c, n, _s, _m in rows if o == "passed")
        self.assertEqual(entry["passed_count"], len(passed))
        self.assertEqual(entry["passed_ids_sha256"], F.hashlib.sha256("\n".join(passed).encode()).hexdigest())
        self.assertEqual(len(unxz(entry["data"]).splitlines()), sum(1 for r in rows if r[0] != "passed"))
        whole = lzma.decompress(base64.b64decode("".join((d / p).read_text() for p in entry["parts_on_mac"]))).decode()
        self.assertEqual(sum(len(l.split("\t")) - 1 for l in whole.splitlines()), 40000, "the full results stay on the Mac")
        self.assertTrue(result["failures"], "some failures are kept")


if __name__ == "__main__":
    outcome = unittest.main(exit=False, verbosity=2).result
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # Failures as annotations: readable through the public checks API without the (login-only) job log.
        for case, trace in (outcome.failures + outcome.errors)[:10]:
            lines = [x.replace("%", "%25").replace("\r", "") for x in trace.strip().splitlines()[-14:]]
            print("::error title=%s::%s" % (case.id().replace("::", ": "), "%0A".join(lines)), flush=True)
        print("::notice title=salpion-qa::ran %d, skipped %d, failures %d, errors %d on %s (sandbox %s)" % (
            outcome.testsRun, len(outcome.skipped), len(outcome.failures), len(outcome.errors), sys.platform, bool(SANDBOX)), flush=True)
    sys.exit(0 if outcome.wasSuccessful() else 1)
