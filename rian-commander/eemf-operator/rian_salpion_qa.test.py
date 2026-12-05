"""SALPION regression shards on the Mac (dev.test_shard, repo form): synthetic repositories and a stand-in pytest only.

No network, no real SALPION code, no Python download: the origin is a local bare repository served over file://,
the "venv" is this interpreter, and pytest is a small stand-in committed into the synthetic repository.
"""
import base64
import copy
import gzip
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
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
CASES = json.loads((HERE / "dev-test-shard-cases.json").read_text("utf-8"))
PLATFORMS = ("darwin", "linux")
PLENTY = {"available_mib": 64000, "total_mib": 65536, "os_level": 1}

FAKE_PYTEST = r'''
import os, subprocess, sys, time
args = sys.argv[1:]
junit = next(a.split("=", 1)[1] for a in args if a.startswith("--junitxml="))
paths = [a for a in args if a.startswith("tests")]
print("ENV", os.environ.get("PYTHONPATH"), os.environ.get("SALPION_QA_BROWSER_CHANNEL"), os.environ.get("OMP_NUM_THREADS"),
      os.environ.get("HTTPS_PROXY"), os.environ.get("NO_PROXY"), "TMP_IN_RUN" if "/runs/" in os.environ.get("TMPDIR", "") else "TMP_ELSEWHERE", flush=True)
print("ARGS", " ".join(a for a in args if not a.startswith("--junitxml=")), flush=True)
cases = []
for p in paths:
    name = p.split("/")[-1]
    if name == "test_spawn.py":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
        open(".child_pid", "w").write(str(child.pid))
    if name in ("test_slow.py", "test_spawn.py"):
        for _ in range(int(os.environ.get("FAKE_SLOW", "40"))):
            time.sleep(0.25)
    cases.append((p, "test_a", None))
    if name == "test_fail.py":
        cases.append((p, "test_bad", "assert 1 == 2"))
    if name == "test_skip.py":
        cases.append((p, "test_skipped", "SKIP"))
xml = ['<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" tests="%d">' % len(cases)]
for p, name, err in cases:
    cls = p[:-3].replace("/", ".")
    if err == "SKIP":
        xml.append('<testcase classname="%s" name="%s" time="0.001"><skipped message="windows only"/></testcase>' % (cls, name))
    elif err:
        xml.append('<testcase classname="%s" name="%s" time="0.020"><failure message="%s">trace</failure></testcase>' % (cls, name, err))
    else:
        xml.append('<testcase classname="%s" name="%s" time="0.010"/>' % (cls, name))
xml.append("</testsuite></testsuites>")
open(junit, "w").write("".join(xml))
print("=" * 20 + " slowest 3 durations " + "=" * 20)
for p, name, _ in cases[:3]:
    print("0.01s call     %s::%s" % (p, name))
print("=" * 20 + " short test summary info " + "=" * 20)
failed = [c for c in cases if c[2] and c[2] != "SKIP"]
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


def unpack(entry, key="gzip_base64"):
    return gzip.decompress(base64.b64decode(entry[key])).decode("utf-8")


class SharedRules(unittest.TestCase):
    def test_cases_shared_with_the_server(self):
        self.assertGreaterEqual(len(CASES["cases"]), 40)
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
        p = canonical()
        p["shard"].pop("pytest_args")
        with self.assertRaises(F.FleetError):
            F.validate_salpion(p)
        p = canonical()
        p["repo"] += ".git"
        with self.assertRaises(F.FleetError):
            F.validate_salpion(p)

    def test_the_agent_checks_it_locally_and_only_on_a_mac(self):
        cfg = {"allowed_kinds": ["dev.test_shard"], "fleet": {"denied_hosts": ["DESKTOP-1QGT8D6"]}}
        with mock.patch.object(agent.sys, "platform", "darwin"):
            agent.validate_local("dev.test_shard", canonical(), cfg)
            bad = canonical({"set": {"shard.pytest_args": ["--run-real-model"]}})
            with self.assertRaisesRegex(agent.mail.MailError, "INVALID_PARAMS"):
                agent.validate_local("dev.test_shard", bad, cfg)
        for other in ("win32", "linux"):
            with mock.patch.object(agent.sys, "platform", other):
                with self.assertRaisesRegex(agent.mail.MailError, "SALPION_QA_MAC_ONLY"):
                    agent.validate_local("dev.test_shard", canonical(), cfg)
        # The original suite form keeps its own rules.
        agent.validate_local("dev.test_shard", {"suite": "demo", "commit": "a" * 40, "shard": 0, "shards": 2}, cfg)

    def test_mac_only_in_the_runner_too(self):
        if sys.platform == "darwin":
            self.skipTest("this is a Mac")
        r = F.salpion_shard(canonical(), "j", lambda **k: None, lambda: False)
        self.assertEqual(r, {"ok": False, "error": "SALPION_QA_MAC_ONLY"})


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
        (work / "tests").mkdir(parents=True)
        (work / "src" / "pkg").mkdir(parents=True)
        (work / "experiments" / "road-cctv").mkdir(parents=True)
        (work / "weights").mkdir()
        (work / "pyproject.toml").write_text('[project]\nname="x"\nversion="0"\ndependencies=[]\n'
                                             '[project.optional-dependencies]\ndev=["pytest>=8"]\nvideo=["numpy>=1.26"]\n')
        for name in ("test_ok.py", "test_fail.py", "test_skip.py", "test_slow.py", "test_spawn.py", "test_browser.py"):
            (work / "tests" / name).write_text("def test_a():\n    pass\n")
        (work / "src" / "pkg" / "__init__.py").write_text("")
        (work / "experiments" / "road-cctv" / "screen.png").write_bytes(b"\x89PNG not for the Mac")
        (work / "experiments" / "road-cctv" / "probe.json").write_text("{}")
        (work / "weights" / "detector.pt").write_bytes(b"weights not for the Mac")
        (work / "pytest.py").write_text(FAKE_PYTEST)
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

    def run_shard(self, paths=("tests/test_ok.py",), args=None, limits=None, memory=None, **kw):
        p = canonical({"set": {"commit": kw.pop("commit", self.commit), "shard.paths": list(paths),
                               **({"shard.pytest_args": args} if args is not None else {}), **({"limits": limits} if limits else {})}})
        setup = lambda home, py, repo, params: (sys.executable, ["pytest>=8"], "test")  # noqa: E731
        return F.salpion_shard(p, "0f0e0d0c-1111-4222-8333-444455556666", lambda **k: self.progress.append(k),
                               kw.pop("cancelled", lambda: False), home=self.home, platforms=PLATFORMS,
                               source_url="file://" + str(self.origin), python=sys.executable, setup=setup,
                               memory=memory or (lambda: dict(PLENTY)), **kw)

    def test_a_shard_runs_at_the_commit_and_reports_everything(self):
        r = self.run_shard(paths=("tests/test_ok.py", "tests/test_fail.py", "tests/test_skip.py"))
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["commit"], r["shard"], r["exit_code"], r["passed"]), (self.commit, "browser-full", 1, False))
        self.assertEqual(r["counts"], {"tests": 5, "passed": 3, "failed": 1, "error": 0, "skipped": 1})
        self.assertEqual(r["failures"], [{"id": "tests.test_fail::test_bad", "outcome": "failed", "message": "assert 1 == 2"}])
        repo = self.home / "repo"
        self.assertEqual(git(repo, "rev-parse", "HEAD"), self.commit)
        self.assertEqual(r["tree"], git(repo, "rev-parse", self.commit + "^{tree}"))
        # Images under experiments/ and model weights are neither checked out nor even fetched (partial clone).
        self.assertTrue((repo / "experiments" / "road-cctv" / "probe.json").is_file())
        self.assertFalse((repo / "experiments" / "road-cctv" / "screen.png").exists())
        self.assertFalse((repo / "weights" / "detector.pt").exists())
        # Listing what the object store holds never triggers a lazy fetch (cat-file -e on a missing blob would).
        local = git(repo, "cat-file", "--batch-check", "--batch-all-objects").split()
        for name in ("experiments/road-cctv/screen.png", "weights/detector.pt"):
            self.assertNotIn(git(self.origin, "rev-parse", "HEAD:" + name), local, name + " must not be in the Mac's object store")
        self.assertIn(git(self.origin, "rev-parse", "HEAD:experiments/road-cctv/probe.json"), local)
        files = r["files"]
        rows = unpack(files["results.tsv"]).splitlines()
        self.assertEqual(rows[0], "outcome\tseconds\tid")
        self.assertIn("failed\t0.020\ttests.test_fail::test_bad", rows)
        self.assertIn("<testsuites>", unpack(files["junit.xml"]))
        manifest = json.loads(unpack(files["env-manifest.json"]))
        for key in ("os", "python", "packages", "browser", "commit", "tree", "started_at", "finished_at", "max_rss_mib", "limits"):
            self.assertIn(key, manifest)
        self.assertEqual(manifest["commit"], self.commit)
        self.assertIn("slowest 3 durations", files["durations.txt"]["text"])
        log = unpack(files["stdout.log"], "tail_gzip_base64")
        self.assertIn("ENV src chromium 4 http://127.0.0.1:9 localhost,127.0.0.1,::1 TMP_IN_RUN", log)
        self.assertIn("-p no:cacheprovider -rfEs --durations=20", log)
        run_dir = self.home / "runs" / "0f0e0d0c-1111-4222-8333-444455556666"
        for name in ("junit.xml", "stdout.log", "durations.txt", "env-manifest.json"):
            self.assertTrue((run_dir / name).is_file(), name)
        self.assertFalse((run_dir / "tmp").exists(), "the run's temporary folder is removed")
        self.assertLessEqual(len(json.dumps(json.dumps(r, ensure_ascii=False))), F.SALPION_RESULT_BUDGET)
        self.assertIn("testing", [p.get("stage") for p in self.progress])

    def test_core_style_shard_with_ignores_and_a_second_run_reuses_the_checkout(self):
        first = self.run_shard()
        self.assertTrue(first["passed"], first)
        (self.home / "repo" / "leftover.txt").write_text("from an earlier run")
        r = self.run_shard(paths=("tests",), args=["-p", "no:cacheprovider", "--ignore=tests/test_browser.py"])
        self.assertTrue(r["ok"], r)
        self.assertFalse((self.home / "repo" / "leftover.txt").exists(), "an earlier run's files are cleaned")

    def test_the_commit_and_every_path_are_checked_before_anything_runs(self):
        r = self.run_shard(commit="1" * 40)
        self.assertEqual((r["ok"], r["error"], r["stage"]), (False, "SOURCE_FETCH_FAILED", "source"))
        r = self.run_shard(paths=("tests/test_missing.py",))
        self.assertEqual((r["error"], r["detail"]), ("TEST_PATH_NOT_IN_COMMIT", "tests/test_missing.py"))
        r = self.run_shard(args=["--ignore=tests/test_gone.py"])
        self.assertEqual((r["error"], r["detail"]), ("TEST_PATH_NOT_IN_COMMIT", "tests/test_gone.py"))
        self.assertFalse((self.home / "runs").exists() and any((self.home / "runs").iterdir()), "no test run started")

    def test_memory_is_waited_for_before_the_start(self):
        t = [1000.0]
        r = self.run_shard(memory=lambda: {"available_mib": 9000, "total_mib": 65536, "os_level": 1},
                           clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s))
        self.assertEqual((r["ok"], r["error"], r["needed_mib"]), (False, "LOCAL_MEMORY_HOLD", 8192 + 8192))
        r = self.run_shard(memory=lambda: {"available_mib": 60000, "total_mib": 65536, "os_level": 2},
                           clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s))
        self.assertEqual(r["error"], "OS_MEMORY_PRESSURE")
        # A 'critical' threshold lets a 'warn' level start.
        r = self.run_shard(limits={"timeout_s": 600, "max_threads": 2, "max_rss_mib": 1024, "pause_on_memory_pressure": "critical"},
                           memory=lambda: {"available_mib": 60000, "total_mib": 65536, "os_level": 2})
        self.assertTrue(r["ok"], r)

    def test_memory_pressure_pauses_the_run_and_it_resumes(self):
        calls = [0]

        def memory():
            calls[0] += 1
            return dict(PLENTY, os_level=2 if calls[0] in (2, 3) else 1)  # first check is the start gate
        with mock.patch.object(F, "SALPION_HOLD_SECONDS", 600):
            r = self.run_shard(paths=("tests/test_slow.py",), memory=memory, sleep=lambda s: time.sleep(min(s, 2.5)))
        self.assertTrue(r["ok"], r)
        self.assertGreaterEqual(r["paused_seconds"], 1)
        manifest = json.loads(unpack(r["files"]["env-manifest.json"]))
        self.assertEqual(manifest["pauses"][0]["reason"], "OS_MEMORY_PRESSURE")
        self.assertIn("paused", [p.get("stage") for p in self.progress])

    def test_rss_limit_stops_the_whole_group(self):
        pidfile = self.home / "repo" / ".child_pid"
        # Over the limit only once the run has started its child process, so the child is part of what gets stopped.
        with mock.patch.object(F, "_group_rss_mib", lambda pgid: 99999.0 if pidfile.exists() else 10.0):
            r = self.run_shard(paths=("tests/test_spawn.py",), sleep=lambda s: time.sleep(0.5))
        self.assertEqual((r["ok"], r["error"]), (False, "MAX_RSS_EXCEEDED"))
        self.assertEqual(r["max_rss_mib"], 99999)
        pid = int(pidfile.read_text())
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError, msg="the test run's child process is stopped too"):
            os.kill(pid, 0)

    def test_timeout_and_cancel(self):
        t = [time.time()]
        r = self.run_shard(paths=("tests/test_slow.py",), limits={"timeout_s": 60, "max_threads": 1, "max_rss_mib": 1024, "pause_on_memory_pressure": "warn"},
                           clock=lambda: t[0], sleep=lambda s: (time.sleep(0.2), t.__setitem__(0, t[0] + 25)))
        self.assertEqual((r["ok"], r["error"]), (False, "TIMEOUT"))
        flag = []
        with self.assertRaises(F.FleetCancelled):
            self.run_shard(paths=("tests/test_slow.py",), cancelled=lambda: bool(flag),
                           sleep=lambda s: (flag.append(1), time.sleep(0.2)))

    def test_one_shard_at_a_time(self):
        import fcntl
        self.home.mkdir(parents=True)
        with open(self.home / ".lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.run_shard()["error"], "SALPION_QA_BUSY")
        self.assertTrue(self.run_shard()["ok"])


class ResultBudget(unittest.TestCase):
    def test_thousands_of_tests_still_fit_in_one_report(self):
        with tempfile.TemporaryDirectory() as d:
            run = Path(d)
            rows = ["%s\t0.01\ttests.test_module_%04d::test_case_with_a_long_name_%05d" % ("failed" if i % 7 == 0 else "passed", i // 50, i)
                    for i in range(20000)]
            (run / "junit.xml").write_bytes(b"<testsuites>" + b"<testcase/>" * 200000 + b"</testsuites>")
            (run / "stdout.log").write_bytes(os.urandom(300000))
            # Korean assertion messages: each character costs 6 in the agent's check (JSON string of the JSON text).
            result = {"ok": True, "failures": [{"id": "x" * 200, "outcome": "failed", "message": "기대값과 다름 " * 25}] * 50}
            F._salpion_files(result, run, rows, {"packages": [{"name": "p%d" % i, "version": "1.0"} for i in range(300)]})
            text = json.dumps(result, ensure_ascii=False)
            self.assertLessEqual(len(json.dumps(text)), 90_000, "the agent's MAX_WIRE check")
            self.assertLessEqual(len(text.encode("utf-8")), 96 * 1024, "the agent's MAX_OUTPUT check")
            self.assertTrue(result["failures"], "some failures are kept")
            for name in ("results.tsv", "junit.xml", "env-manifest.json", "stdout.log", "durations.txt"):
                self.assertRegex(result["files"][name]["sha256"], r"^[0-9a-f]{64}$", name)


if __name__ == "__main__":
    outcome = unittest.main(exit=False, verbosity=2).result
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # Failures as annotations: readable through the public checks API without the (login-only) job log.
        for case, trace in (outcome.failures + outcome.errors)[:10]:
            lines = [x.replace("%", "%25").replace("\r", "") for x in trace.strip().splitlines()[-14:]]
            print("::error title=%s::%s" % (case.id().replace("::", ": "), "%0A".join(lines)), flush=True)
    sys.exit(0 if outcome.wasSuccessful() else 1)
