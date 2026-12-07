"""Restricted AI research on one Windows GPU PC (EEM, DESKTOP-EEMFO3L) for rian-v2-agent.py.

Runs only in a separate research agent (its own folder, token and task; never the mail agent). Three operations,
all fixed here; the server sends a kind and the model it was configured with, nothing else:

  research.inventory   read-only: CPU, RAM, GPUs and VRAM, GPU processes (PID, name, memory, owner, RIAN job),
                       Python and Ollama runtimes, local Ollama models with sizes and digests, research/ops processes
  research.model_hash  read-only: SHA-256 of every file of the pinned Ollama model, with progress
  youngmin.r11         the Youngmin R11 run inside its approved scope: the pinned Gemma 3 4B IT QAT Q4_0 model on GPU 0,
                       synthetic input only, at most 2 runs (1 normal completion, 1 owner cancel), 1 at a time, 15 minutes
                       in total. The run starts its OWN Ollama server on a free loopback port (the PC's Ollama service is
                       never touched), verifies the model digest, generates, then stops its server and verifies the
                       process is gone and the GPU memory came back. No download, no other model, no other GPU.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import rian_fleet_tasks as fleet

WIN = sys.platform == "win32"
R11 = {"campaign": "R11", "max_runs": 2, "max_completions": 1, "max_cancels": 1, "window_seconds": 900,
       "complete_tokens": 64, "cancel_tokens": 4096, "cancel_wait_seconds": 300, "gpu_index": 0}
# Synthetic input only (no data, no file): the first run completes, the second waits for the owner's cancel.
R11_PROMPTS = ("Count from one to twenty in English words, separated by commas.",
               "Write a numbered list of five hundred short synthetic sentences about the colour of the sky.")
MODEL_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(:[a-z0-9][a-z0-9._-]{0,63})?")
HEX64 = re.compile(r"[0-9a-f]{64}")
VRAM_MARGIN_MIB = 1024
RELEASE_TOLERANCE_MIB = 256


class ResearchError(Exception):
    pass


class ResearchCancelled(Exception):
    pass


# ------------------------------------------------------------------ configuration and the model on disk
def settings(cfg):
    """This PC's research section (agent.json "research"), checked; the model name is required, the pin optional."""
    r = cfg.get("research")
    if not isinstance(r, dict) or not isinstance(r.get("model"), str) or not MODEL_NAME.fullmatch(r["model"]):
        raise ResearchError("RESEARCH_NOT_CONFIGURED")
    pin = r.get("model_sha256")
    if pin is not None and not (isinstance(pin, str) and HEX64.fullmatch(pin)):
        raise ResearchError("RESEARCH_NOT_CONFIGURED")
    # Where Ollama keeps models: this PC's setting, else the user's OLLAMA_MODELS (Ollama's own override), else its default.
    env_dir = os.environ.get("OLLAMA_MODELS")
    source = "config" if r.get("models_dir") else "OLLAMA_MODELS" if env_dir else "default"
    models = Path(r.get("models_dir") or env_dir or (Path.home() / ".ollama" / "models"))
    return {"model": r["model"], "model_sha256": pin, "models_dir": models, "models_dir_source": source,
            "ollama_exe": r.get("ollama_exe"), "state": Path(cfg["state_dir"]) / "research"}


def ollama_exe(s):
    cands = [s.get("ollama_exe"), os.environ.get("LOCALAPPDATA") and str(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Ollama" / "ollama.exe"),
             fleet.shutil.which("ollama")]
    for c in cands:
        if c and Path(c).is_file():
            return str(c)
    return None


def manifest_path(models_dir, model):
    name, _, tag = model.partition(":")
    ns = "library" if "/" not in name else ""
    return Path(models_dir) / "manifests" / "registry.ollama.ai" / (ns or name.split("/")[0]) / name.split("/")[-1] / (tag or "latest")


def read_model(models_dir, model):
    """(manifest sha256 = the model digest Ollama reports, layers [{digest, bytes, media_type, path}])."""
    mp = manifest_path(models_dir, model)
    try:
        raw = mp.read_bytes()
        m = json.loads(raw)
    except (OSError, ValueError):
        raise ResearchError("MODEL_NOT_FOUND") from None
    layers = []
    for layer in ([m.get("config")] if isinstance(m.get("config"), dict) else []) + list(m.get("layers") or []):
        d = str(layer.get("digest", ""))
        hexd = d.split(":", 1)[-1]
        if not d.startswith("sha256:") or not HEX64.fullmatch(hexd):
            raise ResearchError("MODEL_MANIFEST_INVALID")
        layers.append({"digest": hexd, "bytes": int(layer.get("size") or 0), "media_type": str(layer.get("mediaType", ""))[-60:],
                       "path": Path(models_dir) / "blobs" / ("sha256-" + hexd)})
    return hashlib.sha256(raw).hexdigest(), layers


def list_models(models_dir):
    root = Path(models_dir) / "manifests"
    out = []
    for mp in sorted(root.glob("*/*/*/*")) if root.is_dir() else []:
        if not mp.is_file():
            continue
        model = "%s:%s" % (mp.parent.name, mp.name) if mp.parent.parent.name == "library" else "%s/%s:%s" % (mp.parent.parent.name, mp.parent.name, mp.name)
        try:
            digest, layers = read_model(models_dir, model)
        except ResearchError:
            continue
        out.append({"model": model, "digest": digest, "bytes": sum(x["bytes"] for x in layers),
                    "files_present": all(x["path"].is_file() for x in layers)})
    return out


# ------------------------------------------------------------------ processes (Windows: CIM; elsewhere: ps)
def processes():
    """[{pid, ppid, name, owner, started}] for this PC. On Windows owner is None here: asking every process for its
    owner takes about 0.13 s each (37 s for 272 processes on a test PC), so owners() asks only for the few that matter."""
    if WIN:
        rows = fleet._ps("Get-CimInstance Win32_Process | ForEach-Object { "
                         "[pscustomobject]@{pid=$_.ProcessId; ppid=$_.ParentProcessId; name=$_.Name; "
                         "started=if ($_.CreationDate) { $_.CreationDate.ToString('o') } else { $null }} }", timeout=60) or []
        rows = rows if isinstance(rows, list) else [rows]
        return [{"pid": int(r.get("pid") or 0), "ppid": int(r.get("ppid") or 0), "name": str(r.get("name") or ""),
                 "owner": None, "started": r.get("started")} for r in rows if isinstance(r, dict)]
    out = []
    for line in (fleet._run(["ps", "-A", "-o", "pid=,ppid=,user=,comm="], timeout=15) or "").splitlines():
        p = line.split(None, 3)
        if len(p) == 4 and p[0].isdigit() and p[1].isdigit():
            out.append({"pid": int(p[0]), "ppid": int(p[1]), "name": Path(p[3]).name, "owner": p[2], "started": None})
    return out


def owners(rows, pids):
    """{pid: owner} for these PIDs only (at most 120); None where this user may not read the owner."""
    want = sorted({int(p) for p in pids if int(p) > 0})[:120]
    if not want:
        return {}
    if not WIN:
        return {r["pid"]: r["owner"] for r in rows if r["pid"] in set(want)}
    found = fleet._ps("Get-CimInstance Win32_Process -Filter '" + " OR ".join("ProcessId=%d" % p for p in want) + "' | "
                      "ForEach-Object { $o = $null; try { $r = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop; "
                      "if ($r.User) { $o = $r.Domain + '\\' + $r.User } } catch {}; [pscustomobject]@{pid=$_.ProcessId; owner=$o} }",
                      timeout=60) or []
    found = found if isinstance(found, list) else [found]
    return {int(r.get("pid") or 0): r.get("owner") for r in found if isinstance(r, dict)}


def tree_pids(rows, root):
    kids = {}
    for r in rows:
        kids.setdefault(r["ppid"], []).append(r["pid"])
    seen, todo = set(), [root]
    while todo:
        pid = todo.pop()
        if pid in seen:
            continue
        seen.add(pid)
        todo.extend(kids.get(pid, ()))
    alive = {r["pid"] for r in rows}
    return {p for p in seen if p in alive}


def gpu_apps():
    """[(pid, used MiB, name)] of GPU compute processes (nvidia-smi), or None without a readable NVIDIA GPU."""
    exe = fleet.shutil.which("nvidia-smi")
    if not exe:
        return None
    out = fleet._run([exe, "--query-compute-apps=pid,used_memory,process_name", "--format=csv,noheader,nounits"])
    if out is None:
        return None
    apps = []
    for line in out.strip().splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) >= 2 and f[0].isdigit():
            apps.append((int(f[0]), int(fleet._num(f[1]) or 0), re.split(r"[\\/]", f[2])[-1] if len(f) > 2 else ""))
    return apps


# ------------------------------------------------------------------ R11 scope ledger (this PC's own record)
def _ledger(s):
    path = s["state"] / "r11-ledger.json"
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        data = {}
    data.setdefault("runs", [])
    return path, data


def _save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), "utf-8")
    os.replace(tmp, path)


def scope_state(data):
    runs = data["runs"]
    return {"runs_used": len(runs), "completions": sum(1 for r in runs if r.get("result") == "completed"),
            "owner_cancels": sum(1 for r in runs if r.get("result") == "cancelled_by_owner"),
            "seconds_used": round(sum(float(r.get("seconds") or 0) for r in runs), 1)}


# ------------------------------------------------------------------ operations
def inventory(cfg, progress):
    s = settings(cfg)
    progress(stage="inventory", percent=10)
    g = fleet.nvidia_gpus()
    rows = processes()
    by_pid = {r["pid"]: r for r in rows}
    path, data = _ledger(s)
    active = data.get("active") or {}
    ours = set(active.get("server_pids") or [])
    apps = gpu_apps() or []
    ai_rows = [r for r in rows if fleet.AI_PROCESS.match(r["name"])
               or r["name"].lower() in ("ollama app.exe", "ollama_llama_server.exe", "lm studio.exe")][:80]
    who = owners(rows, [pid for pid, _, _ in apps] + [r["pid"] for r in ai_rows])
    gpu_procs = [{"pid": pid, "name": name or (by_pid.get(pid) or {}).get("name"), "used_mib": used,
                  "owner": who.get(pid), "started": (by_pid.get(pid) or {}).get("started"),
                  "rian_job": active.get("job") if pid in ours else None} for pid, used, name in apps]
    ai = [{"pid": r["pid"], "name": r["name"], "owner": who.get(r["pid"]), "started": r["started"]} for r in ai_rows]
    exe = ollama_exe(s)
    version = (fleet._run([exe, "--version"], timeout=20) or "").strip() if exe else None
    # The PC's own Ollama service: read-only GETs (its version and the models it knows, with their digests); a model
    # kept outside the folder above still shows here, and its digest is the value to pin.
    service, service_models = None, None
    try:
        service = _get("http://127.0.0.1:11434/api/version", timeout=3).get("version")
        tags = _get("http://127.0.0.1:11434/api/tags", timeout=10).get("models") or []
        service_models = [{"model": str(m.get("name") or m.get("model") or "")[:80], "digest": str(m.get("digest") or "")[:64],
                           "bytes": m.get("size"), "pinned": s["model"] in (m.get("name"), m.get("model")),
                           "quantization": str((m.get("details") or {}).get("quantization_level") or "")[:20] or None}
                          for m in tags[:60] if isinstance(m, dict)]
    except (OSError, ValueError, AttributeError):
        pass
    models = list_models(s["models_dir"])
    for m in models:
        m["pinned"] = m["model"] == s["model"]
        m["digest_matches_pin"] = (m["digest"] == s["model_sha256"]) if m["pinned"] and s["model_sha256"] else None
    mem = fleet.memory_state()
    return {"ok": True, "host": socket.gethostname(),
            "cpu": {"logical": os.cpu_count(), "name": fleet.platform.processor() or None,
                    "load_pct": (fleet._ps("(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average") if WIN else None)},
            "ram": {k: mem.get(k) for k in ("total_mib", "available_mib", "commit_pct", "pressure", "pressure_reasons")},
            "gpus": (g or {}).get("gpus"), "gpu_processes": gpu_procs,
            "python": {"agent": "%d.%d.%d" % sys.version_info[:3], "executable_dir": str(Path(sys.executable).parent.name)},
            "ollama": {"cli": version, "service_on_11434": service, "models_dir": str(s["models_dir"]),
                       "models_dir_source": s["models_dir_source"], "models_dir_present": s["models_dir"].is_dir()},
            "models": models, "service_models": service_models, "pinned_model": s["model"], "pinned_sha256": s["model_sha256"],
            "research_and_ops_processes": ai[:80], "r11_scope": scope_state(data), "r11_active": bool(active)}


def model_hash(cfg, params, progress, cancelled):
    s = settings(cfg)
    if params.get("model") != s["model"]:
        raise ResearchError("MODEL_NOT_THE_PINNED_ONE")
    digest, layers = read_model(s["models_dir"], s["model"])
    total = sum(x["bytes"] for x in layers)
    done, start, out = 0, time.perf_counter(), []
    for i, layer in enumerate(layers):
        p = layer["path"]
        try:
            st = p.stat()
        except OSError:
            out.append({"digest": layer["digest"], "bytes": layer["bytes"], "media_type": layer["media_type"], "verified": False, "error": "MISSING"})
            continue
        h = hashlib.sha256()
        with p.open("rb") as f:
            for block in iter(lambda: f.read(8 << 20), b""):
                if cancelled():
                    raise ResearchCancelled()
                h.update(block)
                done += len(block)
                progress(stage="hashing", percent=int(100 * done / max(1, total)), done=i, total=len(layers))
        ok = h.hexdigest() == layer["digest"] and st.st_size == layer["bytes"]
        out.append({"digest": layer["digest"], "bytes": st.st_size, "media_type": layer["media_type"], "verified": ok,
                    "mtime_ns": st.st_mtime_ns})
    secs = time.perf_counter() - start
    verified = bool(out) and all(x["verified"] for x in out)
    record = {"model": s["model"], "manifest_sha256": digest, "at": int(time.time()), "verified": verified,
              "layers": [{k: x.get(k) for k in ("digest", "bytes", "mtime_ns", "verified")} for x in out]}
    _save(s["state"] / "model-hash.json", record)
    pin_ok = (digest == s["model_sha256"]) if s["model_sha256"] else None
    return {"ok": verified and pin_ok is not False, **({} if verified else {"error": "MODEL_HASH_MISMATCH"}),
            **({"error": "MODEL_DIGEST_NOT_THE_PIN"} if verified and pin_ok is False else {}),
            "model": s["model"], "manifest_sha256": digest, "pinned_sha256": s["model_sha256"], "pin_matches": pin_ok,
            "files": [{k: x.get(k) for k in ("digest", "bytes", "media_type", "verified")} for x in out],
            "bytes": total, "seconds": round(secs, 2), "mb_per_s": round(total / 2**20 / max(secs, 1e-6), 1)}


def _verified_model(s):
    """The pinned model as the last research.model_hash run verified it, unchanged since (size and mtime)."""
    digest, layers = read_model(s["models_dir"], s["model"])
    if digest != s["model_sha256"]:
        raise ResearchError("MODEL_DIGEST_NOT_THE_PIN")
    try:
        rec = json.loads((s["state"] / "model-hash.json").read_text("utf-8"))
    except (OSError, ValueError):
        raise ResearchError("MODEL_HASH_REQUIRED_FIRST") from None
    if rec.get("manifest_sha256") != digest or rec.get("verified") is not True:
        raise ResearchError("MODEL_HASH_REQUIRED_FIRST")
    seen = {x["digest"]: x for x in rec.get("layers") or []}
    for layer in layers:
        st = layer["path"].stat() if layer["path"].is_file() else None
        r = seen.get(layer["digest"])
        if not st or not r or r.get("bytes") != st.st_size or r.get("mtime_ns") != st.st_mtime_ns:
            raise ResearchError("MODEL_CHANGED_SINCE_HASH")
    return digest, sum(x["bytes"] for x in layers)


def _free_port():
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


def _get(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read(1 << 20).decode("utf-8"))


def _kill_tree(pid):
    if WIN:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=60,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        import signal
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


class Gpu:
    """What the R11 run reads from the GPU (tests replace it): used and free MiB of GPU 0, compute processes."""

    def used(self):
        return fleet.gpu_used_mib()[0]

    def free(self):
        g = fleet.nvidia_gpus()
        gpus = (g or {}).get("gpus") or []
        return gpus[R11["gpu_index"]]["vram_free_mib"] if gpus else None

    def apps(self):
        return gpu_apps() or []


class _Sampler(threading.Thread):
    """VRAM of the run's own server tree and of the whole GPU, every 2 s, while the server lives."""

    def __init__(self, root, gpu):
        super().__init__(daemon=True)
        self.root, self.gpu, self.stop = root, gpu, threading.Event()
        self.peak_job_mib, self.peak_gpu_mib, self.pids = 0, 0, set()

    def run(self):
        while not self.stop.is_set():
            try:
                pids = tree_pids(processes(), self.root)
                self.pids |= pids
                self.peak_job_mib = max(self.peak_job_mib, sum(u for p, u, _ in self.gpu.apps() if p in pids))
                used = self.gpu.used()
                if used is not None:
                    self.peak_gpu_mib = max(self.peak_gpu_mib, used)
            except Exception:  # noqa: BLE001 - sampling must never break the run
                pass
            self.stop.wait(2.0)


def _alive(pid):
    return pid in {r["pid"] for r in processes()}


def _release(gpu, before, before_pids, clock, sleep, wait_s=20):
    """Did the GPU memory come back to what it was before the run (within 256 MiB)?"""
    after, t0 = gpu.used(), clock()
    while after is not None and before is not None and after > before + RELEASE_TOLERANCE_MIB and clock() - t0 < wait_s:
        sleep(1)
        after = gpu.used()
    return {"before_mib": before, "after_mib": after, "leftover_pids": [p for p, _, _ in gpu.apps() if p not in before_pids]}


def r11_run(cfg, params, job_id, progress, cancelled, owner_cancelled, serve_argv=None, gpu=None, clock=time.time, sleep=time.sleep):
    """One Youngmin R11 run (module docstring). Returns the evidence; a run the owner cancelled carries
    "cancelled_by_owner": true and is reported as CANCELLED with its verification."""
    s = settings(cfg)
    if params.get("campaign") != R11["campaign"] or params.get("model") != s["model"]:
        raise ResearchError("R11_PARAMS_NOT_THE_APPROVED_SCOPE")
    if not s["model_sha256"] or params.get("model_sha256") != s["model_sha256"]:
        raise ResearchError("R11_MODEL_NOT_PINNED_ON_THIS_PC")
    gpu = gpu or Gpu()
    ledger_path, data = _ledger(s)
    stale = data.get("active")
    if stale:
        if any(_alive(p) for p in stale.get("server_pids") or []):
            raise ResearchError("R11_RUN_ALREADY_ACTIVE")
        # The agent stopped during a run: the run counts against the scope, and its time up to now.
        data["runs"].append({"job": stale.get("job"), "mode": stale.get("mode"), "result": "interrupted",
                             "seconds": round(min(R11["window_seconds"], max(0, clock() - stale.get("started", clock()))), 1),
                             "at": stale.get("started")})
        data.pop("active", None)
        _save(ledger_path, data)
    st = scope_state(data)
    if st["runs_used"] >= R11["max_runs"]:
        raise ResearchError("R11_SCOPE_EXHAUSTED")
    left = R11["window_seconds"] - st["seconds_used"]
    if left < 60:
        raise ResearchError("R11_TIME_SCOPE_EXHAUSTED")
    mode = "complete" if st["completions"] < R11["max_completions"] else "await_owner_cancel"
    if mode == "await_owner_cancel" and st["owner_cancels"] >= R11["max_cancels"]:
        raise ResearchError("R11_SCOPE_EXHAUSTED")
    digest, model_bytes = _verified_model(s)
    before, free = gpu.used(), gpu.free()
    before_pids = [p for p, _, _ in gpu.apps()]
    if before is None or free is None:
        raise ResearchError("NO_NVIDIA_GPU")
    need = int(model_bytes / 2**20) + VRAM_MARGIN_MIB
    if free < need:
        return {"ok": False, "error": "GPU_MEMORY_BUSY", "vram_free_mib": free, "needed_mib": need, "mode": mode,
                "r11_scope": st, "note": "nothing started; existing GPU work was not touched"}
    exe = None if serve_argv else ollama_exe(s)
    if not serve_argv and not exe:
        raise ResearchError("OLLAMA_NOT_FOUND")
    port = _free_port()
    env = dict(os.environ, OLLAMA_HOST="127.0.0.1:%d" % port, OLLAMA_MODELS=str(s["models_dir"]), OLLAMA_NOPRUNE="1",
               OLLAMA_NUM_PARALLEL="1", OLLAMA_MAX_LOADED_MODELS="1", OLLAMA_MAX_QUEUE="1", OLLAMA_KEEP_ALIVE="10m",
               CUDA_VISIBLE_DEVICES=str(R11["gpu_index"]), HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9",
               NO_PROXY="localhost,127.0.0.1")
    prompt = R11_PROMPTS[0 if mode == "complete" else 1]
    started = clock()
    flags = (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)) if WIN else 0
    proc = subprocess.Popen(serve_argv or [exe, "serve"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=not WIN)
    data["active"] = {"job": job_id, "mode": mode, "server_pids": [proc.pid], "started": started}
    _save(ledger_path, data)
    sampler = _Sampler(proc.pid, gpu)
    sampler.start()
    base = "http://127.0.0.1:%d" % port
    gen, error, cancelled_by_owner, version = {}, None, False, None
    budget_end = started + min(left, R11["window_seconds"])
    try:
        progress(stage="starting_server", percent=10)
        while version is None:
            try:
                version = _get(base + "/api/version", timeout=2).get("version")
            except (OSError, ValueError):
                if proc.poll() is not None or clock() > started + 60:
                    raise ResearchError("SERVER_DID_NOT_START")
                if cancelled():
                    raise ResearchCancelled()
                sleep(0.5)
        tags = _get(base + "/api/tags").get("models") or []
        served = next((m for m in tags if s["model"] in (m.get("name"), m.get("model"))), None)
        if not served or served.get("digest") != digest:
            raise ResearchError("MODEL_IDENTITY_MISMATCH")
        progress(stage="generating", percent=40)
        body = json.dumps({"model": s["model"], "prompt": prompt, "stream": True,
                           "options": {"num_predict": R11["complete_tokens"] if mode == "complete" else R11["cancel_tokens"],
                                       "temperature": 0, "seed": 11}}).encode("utf-8")
        req = urllib.request.Request(base + "/api/generate", data=body, headers={"Content-Type": "application/json"})
        chunks, t_first = 0, None
        wait_end = min(budget_end, clock() + R11["cancel_wait_seconds"])
        with urllib.request.urlopen(req, timeout=min(600, max(30, budget_end - clock()))) as r:
            for line in r:
                if owner_cancelled():
                    cancelled_by_owner = True
                    break
                if cancelled() or clock() > budget_end:
                    error = "R11_TIME_LIMIT"
                    break
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                chunks += 1
                t_first = t_first or clock()
                if msg.get("done"):
                    gen = {k: msg.get(k) for k in ("eval_count", "eval_duration", "load_duration", "prompt_eval_count", "total_duration")}
                    if gen.get("eval_count") and gen.get("eval_duration"):
                        gen["tokens_per_s"] = round(gen["eval_count"] / (gen["eval_duration"] / 1e9), 2)
                    break
        gen["chunks"], gen["first_chunk_after_s"] = chunks, (round(t_first - started, 2) if t_first else None)
        if mode == "await_owner_cancel" and not cancelled_by_owner and not error:
            # The model stays loaded; the run waits for the owner's cancel (or gives up at its limit).
            progress(stage="waiting_for_owner_cancel", percent=60)
            while not cancelled_by_owner:
                if owner_cancelled():
                    cancelled_by_owner = True
                elif cancelled() or clock() > wait_end:
                    error = "R11_OWNER_CANCEL_NOT_RECEIVED"
                    break
                else:
                    sleep(1)
        if mode == "complete" and not cancelled_by_owner and not error and not gen.get("eval_count"):
            error = "GENERATION_INCOMPLETE"
    except ResearchCancelled:
        cancelled_by_owner = owner_cancelled()
        error = None if cancelled_by_owner else "R11_TIME_LIMIT"
    except ResearchError as err:
        error = str(err)
    except (OSError, ValueError) as err:
        error = "SERVER_REQUEST_FAILED:" + type(err).__name__
    finally:
        progress(stage="stopping_server", percent=85)
        stop_requested = clock()
        _kill_tree(proc.pid)
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            pass
        sampler.stop.set()
        sampler.join(10)
        end = clock() + 20
        leftover = []
        while True:
            alive = {r["pid"] for r in processes()}
            leftover = sorted((sampler.pids | {proc.pid}) & alive)
            if not leftover or clock() > end:
                break
            sleep(1)
        release = _release(gpu, before, before_pids, clock, sleep)
        seconds = round(clock() - started, 1)
        result = "cancelled_by_owner" if cancelled_by_owner else "completed" if (mode == "complete" and not error) else "stopped"
        data = _ledger(s)[1]
        data.pop("active", None)
        data["runs"].append({"job": job_id, "mode": mode, "result": result, "error": error, "seconds": seconds, "at": started})
        _save(ledger_path, data)
    memory_returned = release["after_mib"] is not None and release["after_mib"] <= release["before_mib"] + RELEASE_TOLERANCE_MIB
    returned = memory_returned and not leftover
    return {"ok": error is None and returned and result in ("completed", "cancelled_by_owner"),
            **({"error": error} if error else {} if returned else {"error": "RESOURCES_NOT_RETURNED"}),
            "campaign": "R11", "mode": mode, "result": result, "cancelled_by_owner": cancelled_by_owner,
            "model": {"name": s["model"], "sha256": digest, "bytes": model_bytes,
                      "identity_verified_by_server": version is not None and error != "MODEL_IDENTITY_MISMATCH"},
            "job_ownership": {"job_id": job_id, "server_pid": proc.pid, "server_tree_pids_seen": sorted(sampler.pids | {proc.pid}),
                              "port": port, "pc_ollama_service_touched": False, "server_version": version},
            "timing": {"started_at": int(started), "stop_requested_after_s": round(stop_requested - started, 1), "total_s": seconds},
            "generation": gen, "synthetic_prompt": prompt,
            "resources": {"vram_baseline_mib": before, "vram_free_at_start_mib": free, "vram_needed_mib": need,
                          "vram_peak_gpu_mib": sampler.peak_gpu_mib, "vram_peak_job_mib": sampler.peak_job_mib},
            "server_stopped": proc.poll() is not None and not leftover, "leftover_pids": leftover,
            "gpu_release": release, "memory_returned": memory_returned, "r11_scope": scope_state(data),
            "scope_limits": {k: R11[k] for k in ("max_runs", "max_completions", "max_cancels", "window_seconds")}}
