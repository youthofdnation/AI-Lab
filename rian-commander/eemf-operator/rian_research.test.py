"""EEM restricted AI research (rian_research_tasks.py) with a synthetic Ollama store and a stand-in Ollama server.

No GPU, no real model, no network beyond loopback: the store holds a tiny fake model, the "server" is a small Python
HTTP server started as its own process (with a child, like Ollama's runner), and the GPU readings are a fake.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rian_research_tasks as R  # noqa: E402

_spec = importlib.util.spec_from_file_location("rian_v2_agent_under_test", HERE / "rian-v2-agent.py")
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

MODEL = "gemma3:4b-it-qat"
FAKE_OLLAMA = r'''
import hashlib, http.server, json, os, subprocess, sys, time
host, port = os.environ["OLLAMA_HOST"].split(":")
models = os.environ["OLLAMA_MODELS"]
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])  # like Ollama's runner process
def digest(name):
    n, _, tag = name.partition(":")
    return hashlib.sha256(open(os.path.join(models, "manifests", "registry.ollama.ai", "library", n, tag), "rb").read()).hexdigest()
class H(http.server.BaseHTTPRequestHandler):
    def send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/api/version":
            self.send({"version": "0.0-fake"})
        elif self.path == "/api/tags":
            self.send({"models": [{"name": "%s", "model": "%s", "digest": digest("%s")}]})
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200); self.send_header("Content-Type", "application/x-ndjson"); self.end_headers()
        n = min(int(req["options"]["num_predict"]), 20)
        for i in range(n):
            self.wfile.write((json.dumps({"response": "w%%d " %% i, "done": False}) + "\n").encode()); self.wfile.flush()
            time.sleep(0.05)
        self.wfile.write((json.dumps({"done": True, "eval_count": n, "eval_duration": 500000000, "load_duration": 1000,
                                      "prompt_eval_count": 7, "total_duration": 900000000}) + "\n").encode())
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    def server_bind(self):  # skips HTTPServer's socket.getfqdn(), a reverse DNS lookup that can stall on macOS runners
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = host, int(port)
S((host, int(port)), H).serve_forever()
''' % (MODEL, MODEL, MODEL)
TIMINGS = []  # per R11 run and per test, shown as a CI notice


class FakeGpu:
    def __init__(self, free=6000):
        self.free_mib = free

    def used(self):
        return 1000

    def free(self):
        return self.free_mib

    def apps(self):
        return []


def make_store(root, data=b"GGUF fake weights " * 1000):
    blobs, mdir = root / "blobs", root / "manifests" / "registry.ollama.ai" / "library" / "gemma3"
    blobs.mkdir(parents=True)
    mdir.mkdir(parents=True)
    layers = []
    for payload, media in ((data, "application/vnd.ollama.image.model"), (b'{"stop":["<end>"]}', "application/vnd.ollama.image.params")):
        h = hashlib.sha256(payload).hexdigest()
        (blobs / ("sha256-" + h)).write_bytes(payload)
        layers.append({"mediaType": media, "digest": "sha256:" + h, "size": len(payload)})
    cfgb = b'{"model_format":"gguf"}'
    ch = hashlib.sha256(cfgb).hexdigest()
    (blobs / ("sha256-" + ch)).write_bytes(cfgb)
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + ch, "size": len(cfgb)}, "layers": layers}).encode()
    (mdir / "4b-it-qat").write_bytes(manifest)
    return hashlib.sha256(manifest).hexdigest()


class Research(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rian-research-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.digest = make_store(self.tmp / "models")
        self.cfg = {"state_dir": str(self.tmp / "state"), "allowed_kinds": list(R.R11 and agent.RESEARCH_KINDS),
                    "research": {"model": MODEL, "model_sha256": self.digest, "models_dir": str(self.tmp / "models")}}
        (self.tmp / "fake_ollama.py").write_text(FAKE_OLLAMA)
        self.serve = [sys.executable, str(self.tmp / "fake_ollama.py")]
        self.params = {"campaign": "R11", "model": MODEL, "model_sha256": self.digest}
        t0, name = time.time(), self.id().rsplit(".", 1)[-1]
        self.addCleanup(lambda: TIMINGS.append({"test": name[5:40], "s": round(time.time() - t0, 1)}))

    def r11(self, owner_cancel_after=None, gpu=None, **kw):
        t0 = time.time()
        owner = (lambda: owner_cancel_after is not None and time.time() - t0 > owner_cancel_after)
        out = R.r11_run(self.cfg, self.params, "job-%d" % int(t0 * 1000), lambda **k: None, lambda: False, owner,
                        serve_argv=self.serve, gpu=gpu or FakeGpu(), **kw)
        if "timing" in out:
            TIMINGS.append({"run": out["mode"], "first_chunk_s": (out.get("generation") or {}).get("first_chunk_after_s"),
                            "stop_at_s": out["timing"]["stop_requested_after_s"], "total_s": out["timing"]["total_s"]})
        return out

    def test_settings_and_store(self):
        self.assertEqual(R.settings(self.cfg)["model"], MODEL)
        for bad in ({"model": "Qwen3:8B"}, {"model": MODEL, "model_sha256": "abc"}, {}):
            with self.assertRaises(R.ResearchError):
                R.settings({**self.cfg, "research": bad})
        digest, layers = R.read_model(self.tmp / "models", MODEL)
        self.assertEqual(digest, self.digest)
        self.assertEqual(len(layers), 3)
        listed = R.list_models(self.tmp / "models")
        self.assertEqual([(m["model"], m["digest"], m["files_present"]) for m in listed], [(MODEL, self.digest, True)])
        with self.assertRaisesRegex(R.ResearchError, "MODEL_NOT_FOUND"):
            R.read_model(self.tmp / "models", "gemma3:27b")

    def test_inventory_reads_this_pc_and_owners_of_the_few_that_matter(self):
        t0 = time.time()
        out = R.inventory(self.cfg, lambda **k: None)
        # Owners are asked only for GPU and research/ops processes: asking all of them took 37 s on a Windows PC.
        self.assertLess(time.time() - t0, 40)
        self.assertTrue(out["ok"])
        self.assertEqual([(m["model"], m["pinned"], m["digest_matches_pin"]) for m in out["models"]], [(MODEL, True, True)])
        me = [p for p in out["research_and_ops_processes"] if p["pid"] == os.getpid()]
        self.assertEqual(len(me), 1, "this test's own python process is a research/ops process")
        self.assertTrue(me[0]["owner"], "the owner of this user's own process is readable")
        self.assertEqual(out["r11_scope"]["runs_used"], 0)
        self.assertFalse(out["r11_active"])
        rows = R.processes()
        self.assertIn(os.getpid(), {r["pid"] for r in rows})
        self.assertEqual(R.owners(rows, []), {})
        # The PC's own Ollama service is only asked (GET) for its version and models; a model kept elsewhere shows there.
        seen = []

        def service(url, timeout=5):
            seen.append(url)
            if url.endswith("/api/version"):
                return {"version": "0.9.9"}
            return {"models": [{"name": MODEL, "digest": self.digest, "size": 3, "details": {"quantization_level": "Q4_0"}},
                               {"name": "other:1b", "digest": "0" * 64, "size": 1}]}
        with mock.patch.object(R, "_get", service):
            out = R.inventory(self.cfg, lambda **k: None)
        self.assertEqual(seen, ["http://127.0.0.1:11434/api/version", "http://127.0.0.1:11434/api/tags"])
        self.assertEqual(out["ollama"]["service_on_11434"], "0.9.9")
        self.assertEqual([(m["model"], m["digest"], m["pinned"], m["quantization"]) for m in out["service_models"]],
                         [(MODEL, self.digest, True, "Q4_0"), ("other:1b", "0" * 64, False, None)])

    def test_models_folder_follows_ollama_models_when_not_configured(self):
        cfg = {**self.cfg, "research": {"model": MODEL}}
        with mock.patch.dict(os.environ, {"OLLAMA_MODELS": str(self.tmp / "models")}):
            s = R.settings(cfg)
        self.assertEqual((s["models_dir"], s["models_dir_source"]), (self.tmp / "models", "OLLAMA_MODELS"))
        with mock.patch.dict(os.environ, {"OLLAMA_MODELS": str(self.tmp / "elsewhere")}):
            self.assertEqual(R.settings(self.cfg)["models_dir_source"], "config", "this PC's setting wins")

    def test_model_hash_with_progress_and_a_damaged_file(self):
        seen = []
        out = R.model_hash(self.cfg, {"model": MODEL}, lambda **k: seen.append(k), lambda: False)
        self.assertTrue(out["ok"], out)
        self.assertEqual((out["manifest_sha256"], out["pin_matches"]), (self.digest, True))
        self.assertTrue(all(f["verified"] for f in out["files"]))
        self.assertTrue(any(k.get("stage") == "hashing" for k in seen))
        with self.assertRaisesRegex(R.ResearchError, "MODEL_NOT_THE_PINNED_ONE"):
            R.model_hash(self.cfg, {"model": "qwen3:8b"}, lambda **k: None, lambda: False)
        blob = next((self.tmp / "models" / "blobs").glob("sha256-*"))
        blob.write_bytes(b"tampered")
        bad = R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: False)
        self.assertEqual((bad["ok"], bad["error"]), (False, "MODEL_HASH_MISMATCH"))
        with self.assertRaises(R.ResearchCancelled):
            R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: True)

    def test_r11_needs_the_pin_and_a_fresh_hash(self):
        with self.assertRaisesRegex(R.ResearchError, "MODEL_HASH_REQUIRED_FIRST"):
            self.r11()
        R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: False)
        for params, code in (({**self.params, "model": "qwen3:8b"}, "R11_PARAMS_NOT_THE_APPROVED_SCOPE"),
                             ({**self.params, "campaign": "R12"}, "R11_PARAMS_NOT_THE_APPROVED_SCOPE"),
                             ({**self.params, "model_sha256": "0" * 64}, "R11_MODEL_NOT_PINNED_ON_THIS_PC")):
            with self.assertRaisesRegex(R.ResearchError, code):
                R.r11_run(self.cfg, params, "j", lambda **k: None, lambda: False, lambda: False, serve_argv=self.serve, gpu=FakeGpu())
        blob = max((self.tmp / "models" / "blobs").glob("sha256-*"), key=lambda p: p.stat().st_size)
        os.utime(blob, ns=(blob.stat().st_atime_ns, blob.stat().st_mtime_ns + 10**9))
        with self.assertRaisesRegex(R.ResearchError, "MODEL_CHANGED_SINCE_HASH"):
            self.r11()

    def test_the_approved_scope_one_completion_one_owner_cancel_then_nothing(self):
        R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: False)
        busy = self.r11(gpu=FakeGpu(free=100))
        self.assertEqual((busy["ok"], busy["error"]), (False, "GPU_MEMORY_BUSY"), "nothing started, nothing counted")
        first = self.r11()
        self.assertTrue(first["ok"], first)
        self.assertEqual((first["mode"], first["result"], first["cancelled_by_owner"]), ("complete", "completed", False))
        self.assertEqual(first["model"]["sha256"], self.digest)
        self.assertTrue(first["model"]["identity_verified_by_server"])
        self.assertTrue(first["server_stopped"])
        self.assertEqual(first["leftover_pids"], [], "the server and its runner child are gone")
        self.assertTrue(first["memory_returned"])
        self.assertGreater(first["generation"]["eval_count"], 0)
        self.assertFalse(first["job_ownership"]["pc_ollama_service_touched"])
        self.assertGreaterEqual(len(first["job_ownership"]["server_tree_pids_seen"]), 1)
        second = self.r11(owner_cancel_after=1.5)
        self.assertTrue(second["ok"], second)
        self.assertEqual((second["mode"], second["result"], second["cancelled_by_owner"]), ("await_owner_cancel", "cancelled_by_owner", True))
        self.assertTrue(second["server_stopped"] and second["memory_returned"])
        self.assertEqual(second["r11_scope"], {"runs_used": 2, "completions": 1, "owner_cancels": 1, "seconds_used": second["r11_scope"]["seconds_used"]})
        with self.assertRaisesRegex(R.ResearchError, "R11_SCOPE_EXHAUSTED"):
            self.r11()

    def test_waiting_for_the_owner_ends_at_its_limit(self):
        R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: False)
        self.assertTrue(self.r11()["ok"])
        with mock.patch.dict(R.R11, {"cancel_wait_seconds": 2}):
            r = self.r11()
        self.assertEqual((r["ok"], r["error"], r["result"]), (False, "R11_OWNER_CANCEL_NOT_RECEIVED", "stopped"))
        self.assertTrue(r["server_stopped"])

    def test_an_interrupted_run_counts_against_the_scope(self):
        R.model_hash(self.cfg, {"model": MODEL}, lambda **k: None, lambda: False)
        path, data = R._ledger(R.settings(self.cfg))
        data["active"] = {"job": "lost", "mode": "complete", "server_pids": [2**22 + 12345], "started": time.time() - 30}
        R._save(path, data)
        r = self.r11()
        self.assertEqual(r["r11_scope"]["runs_used"], 2)
        self.assertEqual(R._ledger(R.settings(self.cfg))[1]["runs"][0]["result"], "interrupted")


class AgentWiring(unittest.TestCase):
    def cfg(self, kinds, research=True):
        return {"relay_url": "https://relay.example.test", "device_id": "DESKTOP-EEMFO3L", "state_dir": tempfile.gettempdir(),
                "allowed_kinds": kinds, **({"research": {"model": MODEL, "model_sha256": "a" * 64}} if research else {})}

    def test_mail_and_research_never_share_an_agent(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "agent.json"
            p.write_text(json.dumps(self.cfg(["research.inventory", "mail.search"])))
            with self.assertRaises(SystemExit) as cm:
                agent.load_config(p)
            self.assertEqual(str(cm.exception), "CONFIG_RESEARCH_AGENT_MUST_BE_SEPARATE")
            p.write_text(json.dumps(self.cfg(["research.inventory"], research=False)))
            with self.assertRaises(SystemExit) as cm:
                agent.load_config(p)
            self.assertEqual(str(cm.exception), "CONFIG_RESEARCH_SETTINGS_INVALID")
            p.write_text(json.dumps(self.cfg(["research.inventory", "research.model_hash", "youngmin.r11", "diag.wait"])))
            self.assertEqual(len(agent.load_config(p)["allowed_kinds"]), 4)

    def test_only_this_pcs_pinned_model(self):
        cfg = self.cfg(sorted(agent.RESEARCH_KINDS))
        agent.validate_local("research.inventory", {}, cfg)
        agent.validate_local("research.model_hash", {"model": MODEL}, cfg)
        agent.validate_local("youngmin.r11", {"campaign": "R11", "model": MODEL, "model_sha256": "a" * 64}, cfg)
        for kind, params in (("research.inventory", {"path": "C:\\"}), ("research.model_hash", {"model": "qwen3:8b"}),
                             ("youngmin.r11", {"campaign": "R11", "model": MODEL, "model_sha256": "b" * 64}),
                             ("youngmin.r11", {"campaign": "R11", "model": MODEL})):
            with self.assertRaisesRegex(agent.mail.MailError, "RESEARCH_PARAMS_NOT_ALLOWED_ON_THIS_PC", msg=kind):
                agent.validate_local(kind, params, cfg)

    def test_an_owner_cancelled_run_is_reported_as_cancelled_with_its_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            job = Path(d) / "job"
            job.mkdir()
            agent.write_json(job / "job.json", {"jobId": "j1", "kind": "youngmin.r11", "runDeadline": time.time() + 600,
                                                "params": {"campaign": "R11", "model": MODEL, "model_sha256": "a" * 64}})
            evidence = {"ok": True, "cancelled_by_owner": True, "server_stopped": True, "memory_returned": True,
                        "gpu_release": {"before_mib": 1000, "after_mib": 1000, "leftover_pids": []}}
            with mock.patch.object(R, "r11_run", lambda *a, **k: evidence):
                agent.run_job(job, self.cfg(sorted(agent.RESEARCH_KINDS)))
            r = agent.read_json(job / "result.json")
            self.assertEqual((r["outcome"], json.loads(r["output"])["server_stopped"]), ("CANCELLED", True))


if __name__ == "__main__":
    outcome = unittest.main(exit=False, verbosity=2).result
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print("::notice title=research timings %s::%s" % (sys.platform, json.dumps(TIMINGS, separators=(",", ":"))), flush=True)
        for case, trace in (outcome.failures + outcome.errors)[:10]:
            lines = [x.replace("%", "%25").replace("\r", "") for x in trace.strip().splitlines()[-14:]]
            print("::error title=%s::%s" % (case.id(), "%0A".join(lines)), flush=True)
    sys.exit(0 if outcome.wasSuccessful() else 1)
