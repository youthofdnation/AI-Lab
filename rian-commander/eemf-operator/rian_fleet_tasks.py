"""RIAN AI Fleet job bodies for rian-v2-agent.py (Python 3.9+, Windows and macOS).

Every operation is fixed here; the server only picks a kind and bounded integers. Nothing here
reads file contents, credentials or process command lines, kills a process, or changes a setting.

  fleet.inventory        read-only machine facts (names and numbers only)
  fleet.cpu_bench        deterministic SHA-256 chain: the same (chunk, units) gives the same digest
                         on every PC, so a parallel run can be checked against a single-PC run
  fleet.gpu_probe        allocate a synthetic tensor in a CHILD process, let it exit, then measure
                         that the GPU memory came back (gpu_release)
  youngmin.qlora_probe   checks the QLoRA stack first; measures only when this PC's own config sets
                         fleet.qlora_measure=true (random weights + synthetic tokens, no data files)

memory_state() is what inventory reports and what the agent checks before it starts fleet work: a PC
that is short of memory (or already under OS memory pressure) is not given heavy work, and fleet work
runs below normal priority so the PC's own services (a production model server, other projects) win.
"""
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import string
import subprocess
import sys
import time
from pathlib import Path

try:
    from importlib import metadata as _md
except ImportError:  # pragma: no cover
    _md = None

AI_PROCESS = re.compile(r"^(ollama|llama-server|llama|vllm|lms|mlx_lm|tritonserver|text-generation|comfyui|python\d*(\.\d+)?|pythonw|node|bun|d23\w*)(\.exe)?$", re.I)
PACKAGES = ("torch", "transformers", "peft", "bitsandbytes", "accelerate", "vllm", "llama_cpp_python", "mlx", "mlx-lm")
WIN = sys.platform == "win32"
MAC = sys.platform == "darwin"


class FleetError(Exception):
    pass


class FleetCancelled(Exception):
    pass


def _run(argv, timeout=20):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None
    return p.stdout if p.returncode == 0 else None


def _ps(script, timeout=30):
    """A fixed PowerShell snippet (never built from server input); returns parsed JSON or None."""
    out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                "$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;& {" + script + "} | ConvertTo-Json -Compress -Depth 4"], timeout)
    try:
        return json.loads(out) if out and out.strip() else None
    except ValueError:
        return None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ GPU (NVIDIA)
def nvidia_gpus():
    exe = shutil.which("nvidia-smi")
    if not exe:
        return None
    out = _run([exe, "--query-gpu=index,name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu,driver_version,uuid",
                "--format=csv,noheader,nounits"])
    if out is None:
        return None
    apps = _run([exe, "--query-compute-apps=gpu_uuid,pid,process_name,used_memory", "--format=csv,noheader,nounits"])
    head = _run([exe]) or ""
    cuda = re.search(r"CUDA Version:\s*([\d.]+)", head)
    gpus = []
    by_uuid = {}
    for line in out.strip().splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) != 9 or not f[0].isdigit():
            continue
        gpus.append({"index": int(f[0]), "name": f[1], "vram_total_mib": _num(f[2]), "vram_used_mib": _num(f[3]),
                     "vram_free_mib": _num(f[4]), "util_pct": _num(f[5]), "temp_c": _num(f[6]), "driver": f[7], "cuda_driver_api": cuda.group(1) if cuda else None,
                     "compute_processes": [], "compute_processes_known": apps is not None})
        by_uuid[f[8]] = gpus[-1]
    pids = []
    for line in (apps or "").strip().splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) >= 3:
            name = re.split(r"[\\/]", f[2])[-1] if f[2] and "[" not in f[2] else "UNREADABLE"
            pids.append(f[1])
            if f[0] in by_uuid:
                by_uuid[f[0]]["compute_processes"].append(name)
            else:
                # Unknown association: never pretend it belongs to GPU 0.
                for g in gpus:
                    g["compute_processes_known"] = False
    return {"gpus": gpus, "pids": pids}


def gpu_used_mib():
    g = nvidia_gpus()
    if not g or not g["gpus"]:
        return None, []
    return g["gpus"][0]["vram_used_mib"], g["pids"]


# ------------------------------------------------------------------ inventory
def _packages():
    out = {"python": platform.python_version()}
    for name in PACKAGES:
        try:
            out[name] = _md.version(name) if _md else None
        except Exception:  # noqa: BLE001 - not installed
            out[name] = None
    t = out.get("torch") or ""
    out["torch_build"] = "cuda" if "+cu" in t else "cpu" if "+cpu" in t else ("unknown" if t else None)
    node = shutil.which("node") or ("/opt/homebrew/bin/node" if MAC and Path("/opt/homebrew/bin/node").exists() else None)
    out["node"] = ((_run([node, "--version"]) or "").strip() or None) if node else None
    return out


def _ai_processes():
    if WIN:
        names = _ps("Get-Process | Select-Object -ExpandProperty ProcessName") or []
        names = names if isinstance(names, list) else [names]
    else:
        names = [Path(x.strip()).name for x in (_run(["ps", "-axco", "comm"]) or "").splitlines()[1:]]
    counts = {}
    for n in names:
        n = str(n)
        if AI_PROCESS.match(n):
            k = n.lower().replace(".exe", "")
            counts[k] = counts.get(k, 0) + 1
    return counts


def _disks():
    roots = [c + ":\\" for c in string.ascii_uppercase if os.path.exists(c + ":\\")] if WIN else \
        ["/"] + [str(p) for p in Path("/Volumes").glob("*") if p.is_dir() and not p.is_symlink()]
    out = []
    for r in roots:
        try:
            u = shutil.disk_usage(r)
        except OSError:
            continue
        out.append({"root": r, "total_gib": round(u.total / 2**30, 1), "free_gib": round(u.free / 2**30, 1)})
    return out


def _encryption(disks):
    if MAC:
        s = (_run(["fdesetup", "status"]) or "").strip()
        return {"filevault": "ON" if "FileVault is On" in s else "OFF" if "FileVault is Off" in s else "UNKNOWN"}
    if WIN:
        # The shell's BitLocker property needs no admin rights (manage-bde does).
        codes = {1: "ON", 2: "OFF", 3: "ENCRYPTING", 4: "DECRYPTING", 5: "SUSPENDED", 6: "ON_LOCKED"}
        out = {}
        for d in disks:
            letter = d["root"][:2]
            v = _ps("(New-Object -ComObject Shell.Application).NameSpace('%s').Self.ExtendedProperty('System.Volume.BitLockerProtection')" % letter)
            out[letter] = codes.get(v, "NONE" if v in (None, 0) else "CODE_%s" % v)
        return {"bitlocker": out}
    return {}


# Windows WDDM can omit active CUDA jobs from nvidia-smi's process table.
GPU_ENGINE_PS = r"""
$ErrorActionPreference = 'Stop'
$samples = @(Get-Counter '\GPU Engine(*)\Utilization Percentage' -SampleInterval 1 -MaxSamples 5 |
  ForEach-Object { $_.CounterSamples })
$rows = @($samples | Where-Object { $_.CookedValue -ge 1 -and $_.CookedValue -le 100 } |
  Group-Object InstanceName | ForEach-Object {
    $n = $_.Name
    if ($n -match '^pid_(\d+)_.*_engtype_(.+)$') {
      $processId = [int]$Matches[1]; $engine = $Matches[2]
      $p = Get-Process -Id $processId -ErrorAction SilentlyContinue
      [ordered]@{ pid = $processId; process = if ($p) { $p.ProcessName } else { $null }
        engine = $engine; samples = $_.Count; peak_pct = [math]::Round(($_.Group | Measure-Object CookedValue -Maximum).Maximum, 1) }
    }
  } | Sort-Object peak_pct -Descending | Select-Object -First 20)
[ordered]@{ rows = $rows; sampled = $samples.Count }
"""


def windows_gpu_engines():
    """Fixed, bounded read-only query; no caller-provided command, path or PID."""
    data = _ps(GPU_ENGINE_PS, timeout=20)
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list) or not isinstance(data.get("sampled"), int) or data["sampled"] < 1:
        return {"status": "UNAVAILABLE", "rows": []}
    rows = []
    for row in data["rows"][:20]:
        if not isinstance(row, dict):
            continue
        pid, peak, count = row.get("pid"), _num(row.get("peak_pct")), row.get("samples")
        if type(pid) is not int or pid < 0 or peak is None or not 1 <= peak <= 100 or type(count) is not int or not 1 <= count <= 5:
            continue
        name, engine = row.get("process"), row.get("engine")
        rows.append({"pid": pid, "process": name[:128] if isinstance(name, str) else None,
                     "engine": engine[:64] if isinstance(engine, str) else None,
                     "samples": count, "peak_pct": peak})
    return {"status": "MEASURED", "rows": rows, "sampled": data["sampled"]}


def inventory(progress):
    progress(stage="cpu", percent=5)
    snap = {"host": socket.gethostname(), "os": {"system": platform.system(), "release": platform.release(),
                                                 "version": platform.version()[:80], "machine": platform.machine()}}
    cpu = {"logical": os.cpu_count()}
    if WIN:
        p = _ps("Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,LoadPercentage")
        p = p[0] if isinstance(p, list) else p
        if p:
            cpu.update(model=p.get("Name"), physical=p.get("NumberOfCores"), load_pct=_num(p.get("LoadPercentage")))
    elif not MAC:  # Linux (CI runners, future nodes)
        info = Path("/proc/cpuinfo").read_text("utf-8", "replace") if Path("/proc/cpuinfo").exists() else ""
        model = re.search(r"^model name\s*:\s*(.+)$", info, re.M)
        cpu.update(model=model.group(1).strip() if model else None,
                   load_pct=round(min(100.0, 100.0 * os.getloadavg()[0] / max(1, os.cpu_count() or 1)), 1))
    else:
        cpu.update(model=(_run(["sysctl", "-n", "machdep.cpu.brand_string"]) or "").strip(),
                   physical=int((_run(["sysctl", "-n", "hw.physicalcpu"]) or "0").strip() or 0))
        top = _run(["top", "-l", "1", "-n", "0"]) or ""
        idle = re.search(r"([\d.]+)% idle", top)
        cpu["load_pct"] = round(100 - float(idle.group(1)), 1) if idle else None
    snap["cpu"], snap["ram"] = cpu, memory_state()
    progress(stage="gpu", percent=35)
    g = nvidia_gpus()
    if g:
        snap["gpus"] = g["gpus"]
    elif MAC:
        sp = _run(["system_profiler", "SPDisplaysDataType", "-json"], 30)
        try:
            items = json.loads(sp)["SPDisplaysDataType"] if sp else []
        except (ValueError, KeyError):
            items = []
        snap["gpus"] = [{"name": i.get("sppci_model"), "cores": i.get("sppci_cores"), "unified_memory": True,
                         "vram_total_mib": None, "vram_used_mib": None, "util_pct": None, "temp_c": None, "compute_processes": []}
                        for i in items]
    else:
        snap["gpus"] = []
    if WIN:
        snap["gpu_engines"] = windows_gpu_engines()
    progress(stage="disk", percent=60)
    snap["disks"] = _disks()
    snap["encryption"] = _encryption(snap["disks"])
    progress(stage="runtime", percent=80)
    snap["runtimes"] = _packages()
    snap["ai_processes"] = _ai_processes()
    if WIN:
        n = _ps("Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name,LinkSpeed")
        snap["network"] = [{"name": x.get("Name"), "link": x.get("LinkSpeed")} for x in (n if isinstance(n, list) else [n] if n else [])]
    return {"ok": True, "snapshot": snap}


# ------------------------------------------------------------------ memory
def classify_pressure(total_mib, available_mib, commit_pct=None, os_level=None, psi_some_avg10=None):
    """Pure rule, the same on every OS: 'high' when any signal says the PC is short of memory."""
    reasons = []
    if available_mib is not None and total_mib and available_mib < max(1024, 0.05 * total_mib):
        reasons.append("LOW_AVAILABLE")
    if commit_pct is not None and commit_pct >= 90:
        reasons.append("COMMIT_HIGH")            # Windows: committed memory near the page-file limit
    if os_level is not None and os_level >= 2:
        reasons.append("OS_PRESSURE")            # macOS kern.memorystatus_vm_pressure_level: 2 warn, 4 critical
    if psi_some_avg10 is not None and psi_some_avg10 >= 10:
        reasons.append("PSI_STALLS")             # Linux: tasks stalled on memory >= 10% of the last 10 s
    return ("high" if reasons else "normal"), reasons


def memory_state():
    """{total_mib, available_mib, commit_pct?, swap_used_mib?, os_level?, psi_some_avg10?, pressure, pressure_reasons}"""
    out = {"total_mib": None, "available_mib": None}
    try:
        if WIN:
            class MemStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MemStatus()
            m.dwLength = ctypes.sizeof(MemStatus)
            if ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(m)):
                out.update(total_mib=round(m.ullTotalPhys / 2**20), available_mib=round(m.ullAvailPhys / 2**20))
                if m.ullTotalPageFile:
                    out["commit_pct"] = round(100.0 * (1 - m.ullAvailPageFile / m.ullTotalPageFile), 1)
        elif MAC:
            total = int((_run(["sysctl", "-n", "hw.memsize"]) or "0").strip() or 0)
            vm = _run(["vm_stat"]) or ""
            page = int((re.search(r"page size of (\d+)", vm) or [0, 16384])[1])
            free_pages = sum(int(x) for k in ("Pages free", "Pages inactive", "Pages speculative")
                             for x in re.findall(k + r":\s+(\d+)", vm))
            out.update(total_mib=round(total / 2**20), available_mib=round(free_pages * page / 2**20))
            level = (_run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"]) or "").strip()
            if level.isdigit():
                out["os_level"] = int(level)
            swap = re.search(r"used = ([\d.]+)M", _run(["sysctl", "-n", "vm.swapusage"]) or "")
            if swap:
                out["swap_used_mib"] = round(float(swap.group(1)))
        else:
            mem = Path("/proc/meminfo").read_text("utf-8", "replace") if Path("/proc/meminfo").exists() else ""
            kib = {k: int(v) for k, v in re.findall(r"^(\w+):\s+(\d+) kB", mem, re.M)}
            out.update(total_mib=round(kib.get("MemTotal", 0) / 1024), available_mib=round(kib.get("MemAvailable", 0) / 1024))
            if "SwapTotal" in kib:
                out["swap_used_mib"] = round((kib["SwapTotal"] - kib.get("SwapFree", 0)) / 1024)
            psi = Path("/proc/pressure/memory")
            hit = re.search(r"^some avg10=([\d.]+)", psi.read_text("utf-8", "replace"), re.M) if psi.exists() else None
            if hit:
                out["psi_some_avg10"] = float(hit.group(1))
    except (OSError, ValueError, AttributeError):
        pass
    out["pressure"], out["pressure_reasons"] = classify_pressure(out["total_mib"], out["available_mib"], out.get("commit_pct"),
                                                                 out.get("os_level"), out.get("psi_some_avg10"))
    if not out["available_mib"]:
        out["pressure"], out["pressure_reasons"] = "unknown", ["NOT_MEASURED"]
    return out


def memory_hold(kind, min_available_mib, state=None):
    """None when fleet work of this kind may start now, else the refusal (with the measurement).

    Inventory always runs (it is how the owner sees the PC). Below `min_available_mib`, or while the PC
    reports memory pressure, nothing else starts. An unmeasurable PC is treated as short of memory."""
    if kind == "fleet.inventory":
        return None
    st = state if state is not None else memory_state()
    seen = {k: st.get(k) for k in ("available_mib", "total_mib", "pressure", "pressure_reasons")}
    if not st.get("available_mib"):
        return {"ok": False, "error": "LOCAL_MEMORY_UNKNOWN", "memory": seen}
    if st["available_mib"] < min_available_mib:
        return {"ok": False, "error": "LOCAL_MEMORY_HOLD", "memory": dict(seen, min_available_mib=min_available_mib)}
    if st.get("pressure") == "high":
        return {"ok": False, "error": "LOCAL_MEMORY_PRESSURE", "memory": seen}
    return None


def lower_priority():
    """Run this process (and the children it starts) below normal priority. Returns True on success."""
    try:
        if WIN:
            k = ctypes.WinDLL("kernel32")
            k.GetCurrentProcess.restype = ctypes.c_void_p
            k.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
            return bool(k.SetPriorityClass(k.GetCurrentProcess(), 0x00004000))   # BELOW_NORMAL_PRIORITY_CLASS
        # setpriority/getpriority, not os.nice(): nice()'s return value differed on a CI macOS runner.
        if os.getpriority(os.PRIO_PROCESS, 0) < 10:
            os.setpriority(os.PRIO_PROCESS, 0, 10)
        return os.getpriority(os.PRIO_PROCESS, 0) >= 10
    except (OSError, AttributeError):
        return False


# ------------------------------------------------------------------ CPU bench
ITER_PER_UNIT = 400_000


def cpu_bench(chunk, units, progress, cancelled):
    h = hashlib.sha256(("rian-fleet-bench|%d" % chunk).encode()).digest()
    start = time.perf_counter()
    for u in range(units):
        if cancelled():
            raise FleetCancelled()
        for _ in range(ITER_PER_UNIT):
            h = hashlib.sha256(h).digest()
        progress(stage="hashing", percent=int(100 * (u + 1) / units), done=u + 1, total=units)
    return {"ok": True, "chunk": chunk, "units": units, "digest": h.hex(), "seconds": round(time.perf_counter() - start, 3),
            "host": socket.gethostname(), "pid": os.getpid()}


# ------------------------------------------------------------------ GPU hand-back
def _measure_release(before, before_pids, tolerance=256, wait_s=15):
    after, pids = gpu_used_mib()
    t0 = time.time()
    while after is not None and before is not None and after > before + tolerance and time.time() - t0 < wait_s:
        time.sleep(1)
        after, pids = gpu_used_mib()
    return {"before_mib": before, "after_mib": after, "leftover_pids": [p for p in pids if p not in before_pids]}


def _protected(cfg_fleet):
    g = nvidia_gpus()
    names = [n.lower() for x in (g["gpus"] if g else []) for n in x["compute_processes"]]
    wanted = cfg_fleet.get("gpu_protected_processes") or []
    hit = [p for p in wanted if any(p.lower() in n for n in names)]
    # A GPU process this user may not name (e.g. a SYSTEM service) could be the protected one: fail closed.
    if wanted and "unreadable" in names and not hit:
        hit = ["UNREADABLE_GPU_PROCESS"]
    return hit


CHILD_ALLOC = ("import sys,torch\n"
               "assert torch.cuda.is_available()\n"
               "t=torch.empty(int(sys.argv[1])*262144,dtype=torch.float32,device='cuda');t.fill_(1.0);torch.cuda.synchronize()\n"
               "print(int(torch.cuda.max_memory_allocated()//1048576))\n")


def gpu_probe(mib, cfg_fleet, progress, cancelled):
    before, before_pids = gpu_used_mib()
    if before is None:
        raise FleetError("NO_NVIDIA_GPU")
    prot = _protected(cfg_fleet)
    if prot:
        return {"ok": False, "error": "GPU_PROTECTED_PROCESS_PRESENT", "protected": prot,
                "gpu_release": _measure_release(before, before_pids)}
    progress(stage="allocating", percent=20)
    env = dict(os.environ, CUDA_VISIBLE_DEVICES="0", PYTHONIOENCODING="utf-8")
    try:
        p = subprocess.run([sys.executable, "-I", "-c", CHILD_ALLOC, str(mib)], capture_output=True, text=True, timeout=180, env=env)
        peak = int(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else None
        err = None if p.returncode == 0 else ("TORCH_CUDA_UNAVAILABLE" if "AssertionError" in p.stderr or "ModuleNotFoundError" in p.stderr else "CHILD_FAILED")
    except subprocess.TimeoutExpired:
        peak, err = None, "CHILD_TIMEOUT"
    progress(stage="verifying_release", percent=70)
    rel = _measure_release(before, before_pids)
    return {"ok": err is None, **({"error": err} if err else {}), "requested_mib": mib, "child_peak_mib": peak, "gpu_release": rel}


# ------------------------------------------------------------------ QLoRA probe
QWEN3_8B = {"hidden_size": 4096, "intermediate_size": 12288, "num_hidden_layers": 36, "num_attention_heads": 32,
            "num_key_value_heads": 8, "head_dim": 128, "vocab_size": 151936, "max_position_embeddings": 40960,
            "rms_norm_eps": 1e-6, "rope_theta": 1000000.0, "tie_word_embeddings": False}


def qlora_estimate(seq_len, batch, rank, grad_ckpt):
    """Closed-form memory budget for 4-bit NF4 Qwen3-8B + LoRA (all 7 projections), in MiB."""
    c = QWEN3_8B
    h, i, L, v = c["hidden_size"], c["intermediate_size"], c["num_hidden_layers"], c["vocab_size"]
    kv = c["num_key_value_heads"] * c["head_dim"]
    per_layer_linear = h * h * 2 + h * kv * 2 + h * i * 3           # q,o + k,v + gate,up,down
    nf4 = L * per_layer_linear * 0.5 * (1 + 1 / 32) / 2**20       # 4-bit + absmax constants
    emb = 2 * v * h * 2 / 2**20                                   # bf16 embed + lm_head
    lora_params = L * rank * ((h + h) * 2 + (h + kv) * 2 + (h + i) * 3)
    lora = lora_params * (2 + 4 + 8) / 2**20                       # bf16 weight + fp32 grad + Adam m,v
    tokens = seq_len * batch
    act_layer = tokens * h * 2 * (2 if grad_ckpt else 34) / 2**20   # checkpoint keeps ~2 tensors per layer
    logits = tokens * v * 4 * 2 / 2**20                            # fp32 logits + grad
    return {"weights_nf4_mib": round(nf4), "embeddings_bf16_mib": round(emb), "lora_and_optimizer_mib": round(lora),
            "activations_mib": round(act_layer * L), "logits_mib": round(logits),
            "total_estimate_mib": round(nf4 + emb + lora + act_layer * L + logits + 600), "lora_params": lora_params,
            "note": "closed-form estimate incl. ~600 MiB CUDA context; a measurement replaces it when it runs"}


def qlora_probe(params, cfg_fleet, progress, cancelled):
    pk = _packages()
    missing = [n for n in ("torch", "transformers", "peft", "bitsandbytes", "accelerate") if not pk.get(n)]
    if pk.get("torch_build") != "cuda":
        missing.append("torch(CUDA build)")
    before, before_pids = gpu_used_mib()
    g = nvidia_gpus()
    gpu = g["gpus"][0] if g and g["gpus"] else None
    est = qlora_estimate(params["seqLen"], params["batch"], params["rank"], params["gradCheckpointing"])
    base = {"estimate": est, "gpu": gpu and {k: gpu[k] for k in ("name", "vram_total_mib", "vram_used_mib")},
            "fits_by_estimate": bool(gpu and gpu["vram_total_mib"] and est["total_estimate_mib"] <= gpu["vram_total_mib"] - (gpu["vram_used_mib"] or 0)),
            "packages": {k: pk.get(k) for k in ("python", "torch", "torch_build", "transformers", "peft", "bitsandbytes", "accelerate")}}
    if gpu is None:
        return {"ok": False, "error": "NO_NVIDIA_GPU", **base}
    prot = _protected(cfg_fleet)
    if prot:
        return {"ok": False, "error": "GPU_PROTECTED_PROCESS_PRESENT", "protected": prot, **base, "gpu_release": _measure_release(before, before_pids)}
    if missing:
        return {"ok": False, "error": "PREREQUISITES_MISSING", "missing": missing, "measurement": "NOT_RUN", **base,
                "gpu_release": _measure_release(before, before_pids)}
    if cfg_fleet.get("qlora_measure") is not True:
        return {"ok": False, "error": "MEASUREMENT_NOT_ENABLED_ON_THIS_PC", "measurement": "NOT_RUN", **base,
                "gpu_release": _measure_release(before, before_pids)}
    progress(stage="measuring", percent=10)
    script = Path(__file__).with_name("youngmin_qlora_measure.py")
    env = dict(os.environ, CUDA_VISIBLE_DEVICES="0", PYTHONIOENCODING="utf-8", HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")
    try:
        p = subprocess.run([sys.executable, "-I", str(script), json.dumps(params)], capture_output=True, text=True, timeout=3300, env=env)
        line = (p.stdout.strip().splitlines() or ["{}"])[-1]
        measured = json.loads(line) if p.returncode == 0 else {"error": "MEASURE_FAILED", "exit": p.returncode,
                                                                 "type": (re.findall(r"^(\w+(?:Error|Exception)):", p.stderr, re.M) or ["UNKNOWN"])[-1]}
    except (subprocess.TimeoutExpired, ValueError):
        measured = {"error": "MEASURE_TIMEOUT_OR_BAD_OUTPUT"}
    return {"ok": "error" not in measured, "measurement": measured, **base, "gpu_release": _measure_release(before, before_pids)}


# ------------------------------------------------------------------ store integrity (real research ops)
# Ollama names blobs "sha256-<hex>"; the Hugging Face hub names LFS blobs by the bare sha256 hex.
BLOB = re.compile(r"^(?:sha256[-:])?([0-9a-f]{64})$")


def _store_files(spec):
    """A store is one path or a list; a path may hold blobs itself or HF-style */blobs folders."""
    out = []
    for root in ([spec] if isinstance(spec, str) else list(spec)):
        base = Path(root)
        if not base.is_dir():
            raise FleetError("STORE_MISSING")
        dirs = [base] + sorted(p for p in base.glob("*/blobs") if p.is_dir())
        out += [p for d in dirs for p in d.iterdir() if p.is_file() and not p.is_symlink() and BLOB.match(p.name)]
    return sorted(set(out), key=lambda p: (p.name, str(p)))


def blob_verify(store, shard, shards, cfg_fleet, progress, cancelled):
    """Hash every content-addressed file (name = its sha256) in this PC's own store; report only counts."""
    stores = cfg_fleet.get("blob_stores") or {}
    spec = stores.get(store)
    if not spec:
        raise FleetError("STORE_NOT_CONFIGURED_ON_THIS_PC")
    files = _store_files(spec)
    mine = [p for i, p in enumerate(files) if i % shards == shard]
    total = sum(p.stat().st_size for p in mine)
    done_bytes, bad, start = 0, [], time.perf_counter()
    for i, p in enumerate(mine):
        h = hashlib.sha256()
        with p.open("rb") as f:
            for block in iter(lambda: f.read(8 << 20), b""):
                if cancelled():
                    raise FleetCancelled()
                h.update(block)
                done_bytes += len(block)
        if h.hexdigest() != BLOB.match(p.name).group(1):
            bad.append(p.name[:20])
        progress(stage="hashing", percent=int(100 * done_bytes / max(1, total)), done=i + 1, total=len(mine))
    secs = time.perf_counter() - start
    return {"ok": not bad, **({"error": "HASH_MISMATCH"} if bad else {}), "store": store, "shard": shard, "shards": shards,
            "files": len(mine), "files_in_store": len(files), "bytes": total, "seconds": round(secs, 2),
            "mb_per_s": round(total / 2**20 / max(secs, 1e-6), 1), "mismatched": bad, "host": socket.gethostname()}



# ------------------------------------------------------------------ distributed code tests
def _git(repo, *args):
    out = _run(["git", "-C", str(repo), *args], timeout=30)
    return None if out is None else out.strip()


def test_shard(suite, commit, shard, shards, cfg_fleet, progress, cancelled):
    """Run one shard of a test suite this PC's config defines, only on a clean checkout at `commit`."""
    spec = (cfg_fleet.get("test_suites") or {}).get(suite)
    if not spec:
        raise FleetError("SUITE_NOT_CONFIGURED_ON_THIS_PC")
    repo, cwd = Path(spec["repo"]), Path(spec["repo"]) / spec.get("cwd", ".")
    head = _git(repo, "rev-parse", "HEAD")
    if head != commit:
        return {"ok": False, "error": "CHECKOUT_NOT_AT_COMMIT", "head": (head or "")[:12]}
    if _git(repo, "status", "--porcelain", "--untracked-files=no"):
        return {"ok": False, "error": "CHECKOUT_HAS_LOCAL_CHANGES"}
    files = sorted(str(p.relative_to(cwd)).replace("\\", "/") for p in cwd.glob(spec["glob"]) if p.is_file())
    files = [f for f in files if f not in set(spec.get("exclude") or [])]
    mine = [f for i, f in enumerate(files) if i % shards == shard]
    if not mine:
        return {"ok": True, "files": 0, "seconds": 0.0, "exit": 0, "suite": suite, "shard": shard, "shards": shards}
    argv = [str(x) for x in spec["command"]]
    exe = shutil.which(argv[0]) or argv[0]
    progress(stage="testing", percent=5, done=0, total=len(mine))
    start = time.perf_counter()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    results = []
    if spec.get("per_file"):
        for i, f in enumerate(mine):
            if cancelled():
                raise FleetCancelled()
            p = subprocess.run([exe, *argv[1:], f], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=int(spec.get("timeout", 900)), env=env)
            results.append((f, p.returncode, (p.stdout + p.stderr)[-600:]))
            progress(stage="testing", percent=int(100 * (i + 1) / len(mine)), done=i + 1, total=len(mine))
    else:
        p = subprocess.run([exe, *argv[1:], *mine], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=int(spec.get("timeout", 900)), env=env)
        results.append(("*", p.returncode, (p.stdout + p.stderr)[-2000:]))
    failed = [f for f, rc, _ in results if rc != 0]
    tail = chr(10).join(t for _, rc, t in results if rc != 0)[-2000:]
    return {"ok": not failed, **({"error": "TESTS_FAILED"} if failed else {}), "suite": suite, "shard": shard, "shards": shards,
            "files": len(mine), "failed_files": failed[:20], "seconds": round(time.perf_counter() - start, 2),
            "failure_tail": tail, "host": socket.gethostname(), "commit": commit[:12]}

# ------------------------------------------------------------------ SALPION QA shard (dev.test_shard, repo form)
# SALPION's request: docs/handoff/DEV_TEST_SHARD_CONTRACT.md in rian-vision-reliability (9c1fc56). Fixed here and
# never taken from the relay: the repository, the workspace ~/salpion-mac, the dependency allowlist, the test
# environment, which pytest options may pass and the sandbox the tests run in. The relay sends a commit, a shard
# (test paths and allowlisted pytest options) and limits; validate_salpion() checks them again on this PC.
# The commit's own test code does run: inside a macOS sandbox (no agent state, keys or credentials, writes only in
# the run folder and the checkout, network on loopback only), at low priority, watched as a whole process tree.
# Mac only (never 1Q).
SALPION_REPO = "https://github.com/youthofdnation/rian-vision-reliability"
SALPION_VENV = "~/salpion-mac/qa-venv"
SALPION_EXTRAS = ("dev", "video", "road-map", "api")
# Test-time packages the 9ffd1d8 suite imports beyond the pyproject extras (found by collecting every test with each
# one blocked: av, PIL, scipy, requests are needed to collect; psutil at run time), all macOS arm64 cp312 wheels.
SALPION_DEPS = ("imageio-ffmpeg==0.8.2", "playwright==1.60.0", "av==19.0.2", "pillow==12.3.0", "scipy==1.18.1",
                "requests==2.34.2", "psutil==7.2.2")
SALPION_ENV = {"PYTHONPATH": "src", "SALPION_QA_BROWSER_CHANNEL": "chromium"}
SALPION_KEYS = {"repo", "commit", "shard", "python", "venv", "extras", "test_only_deps", "env", "limits"}
SALPION_PLATFORMS = ("darwin",)
PYPI = "https://pypi.org/simple"
# Python 3.12 when the Mac has none (nothing installed system-wide): python-build-standalone for Apple Silicon,
# pinned by URL, size and the SHA-256 its release publishes in SHA256SUMS.
PYTHON_312 = {"url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/"
                     "cpython-3.12.16%2B20261201-aarch64-apple-darwin-install_only_stripped.tar.gz",
              "bytes": 25272624, "sha256": "36a3944fac60849b70a557f7b3ae6bbe71ffd8776a903b836e9517067de83f65"}
# Never fetched to the Mac: images and video under experiments/ (screens of road-CCTV sessions among them) and
# model weights anywhere. The partial clone downloads only the files this sparse checkout keeps.
_MEDIA = ("png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "mp4", "mkv", "avi", "mov", "webm",
          "m4v", "m3u8", "h264", "h265", "flv", "wmv", "mpg", "mpeg", "wav", "mp3")
_WEIGHTS = ("pt", "pth", "onnx", "safetensors", "ckpt", "tflite", "npz", "npy", "gguf")
SALPION_SPARSE = ["/*"] + ["!/experiments/**/*." + e for e in _MEDIA] + ["!*." + e for e in _WEIGHTS]
SALPION_START_FREE_MIB = 8192   # SALPION resource contract: >= 8 GiB left at start after the shard's own reservation,
SALPION_RUN_FLOOR_MIB = 4096    # and never below 4 GiB while it runs (the run is paused instead)
SALPION_START_CPU = 0.8         # ... and the CPU at most 80 % busy (1-minute load per core) at start
SALPION_HOLD_SECONDS = 1800     # longest wait before the start, and longest total pause during the run
SALPION_DEADLINE_MARGIN = 300   # the run stops itself this long before the job deadline and still reports
SALPION_MIN_DISK_GIB = 6
SALPION_KEEP_RUNS = 10
SALPION_RESULT_BUDGET = 86_000  # the agent refuses a result whose JSON, re-encoded as a JSON string, is over 90,000 chars
SALPION_PART_CHARS = 90_000     # files kept on the Mac in parts a read-only fleet file read can return
_TEST_PATH = re.compile(r"tests(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}){0,8}")
_EXPR = re.compile(r"[A-Za-z0-9_ ()\[\].:-]{1,200}")
_FLAG = re.compile(r"-r[fEsxXpPaA]{1,10}|-q{1,2}|-v{1,2}|-x|--exitfirst|--strict-markers|--continue-on-collection-errors"
                   r"|--tb=(short|long|line|native|no|auto)|--durations=\d{1,3}|--maxfail=\d{1,4}|--color=(yes|no|auto)")
_PLUGINS_OFF = ("no:cacheprovider",)  # never no:skipping, which would switch off SALPION's real-model and cloud gates
_REQ_BAD = re.compile(r"[@/\\]|://|^\s*[-.]|\s-|file:", re.I)
_READ_EXTRAS = ("import json,sys,tomllib;p=tomllib.load(open(sys.argv[1],'rb'))['project'];o=p.get('optional-dependencies',{});"
                "print(json.dumps(list(p.get('dependencies',[]))+[r for e in sys.argv[2:] for r in o.get(e,[])]))")
_TOKENS = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{20,}")


class _SalpionFail(Exception):
    def __init__(self, stage, code, detail=""):
        super().__init__(code)
        self.stage, self.code, self.detail = stage, code, detail


def _salpion_args_ok(args):
    if not isinstance(args, list) or len(args) > 80 or not all(isinstance(a, str) and len(a) <= 220 for a in args):
        return False
    i = 0
    while i < len(args):
        a, nxt = args[i], (args[i + 1] if i + 1 < len(args) else None)
        if a == "-p" and nxt in _PLUGINS_OFF:
            i += 2
        elif a in ("-k", "-m") and nxt is not None and _EXPR.fullmatch(nxt):
            i += 2
        elif a.startswith("--ignore=") and _TEST_PATH.fullmatch(a[len("--ignore="):]):
            i += 1
        elif _FLAG.fullmatch(a):
            i += 1
        else:
            return False
    return True


def validate_salpion(params):
    """The repo form of dev.test_shard, checked again on the PC whatever the relay accepted (same rules as the
    server, dev-test-shard-cases.json). Returns the params."""
    def need(ok):
        if not ok:
            raise FleetError("INVALID_PARAMS")
    need(isinstance(params, dict) and set(params) == SALPION_KEYS)
    need(params["repo"] == SALPION_REPO and params["python"] == "3.12" and params["venv"] == SALPION_VENV)
    need(isinstance(params["commit"], str) and re.fullmatch(r"[0-9a-f]{40}", params["commit"]) is not None)
    s = params["shard"]
    need(isinstance(s, dict) and set(s) == {"id", "paths", "pytest_args"})
    need(isinstance(s["id"], str) and re.fullmatch(r"[a-z][a-z0-9-]{1,31}", s["id"]) is not None)
    need(isinstance(s["paths"], list) and 1 <= len(s["paths"]) <= 64
         and all(isinstance(p, str) and _TEST_PATH.fullmatch(p) for p in s["paths"]) and len(set(s["paths"])) == len(s["paths"]))
    need(_salpion_args_ok(s["pytest_args"]))
    for key, allowed in (("extras", SALPION_EXTRAS), ("test_only_deps", SALPION_DEPS)):
        v = params[key]
        need(isinstance(v, list) and all(isinstance(x, str) and x in allowed for x in v) and len(set(v)) == len(v))
    need("dev" in params["extras"])  # pytest itself comes from the dev extra
    e = params["env"]
    need(isinstance(e, dict) and all(SALPION_ENV.get(k) == v for k, v in e.items()))
    lim = params["limits"]
    need(isinstance(lim, dict) and set(lim) == {"timeout_s", "max_threads", "max_rss_mib", "pause_on_memory_pressure"})
    for k, lo, hi in (("timeout_s", 60, 7200), ("max_threads", 1, 8), ("max_rss_mib", 1024, 16384)):
        need(isinstance(lim[k], int) and not isinstance(lim[k], bool) and lo <= lim[k] <= hi)
    # SALPION's contract: pause at the warning level. Not a requester's choice; critical pressure stops the run.
    need(lim["pause_on_memory_pressure"] == "warn")
    return params


def _redact(text, secrets=()):
    """What leaves the run (result, kept files): no device token or GitHub/Bearer token, whatever the tests printed."""
    text = str(text or "")
    for s in secrets:
        if isinstance(s, str) and len(s) >= 8:
            text = text.replace(s, "[REDACTED]")
    return _TOKENS.sub("[REDACTED]", text)


def _clean_detail(text, secrets=()):
    """Error output for the result: no credentials that a URL might carry, short."""
    text = re.sub(r"(?i)(https?://)[^@\s/]+@", r"\1***@", _redact(text, secrets))
    return text[-1500:]


def _stop_group(p):
    """Stop a setup command (git, pip, playwright install) with what it started in its own process group."""
    import signal
    for sig in (signal.SIGCONT, signal.SIGTERM):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            break
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass


def _salpion_step(argv, timeout, cancelled, cwd=None, env=None):
    """One setup command (git, venv, pip, playwright): (exit code, last 2 KB of its output). Cancellable."""
    import tempfile
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen([str(a) for a in argv], cwd=None if cwd is None else str(cwd), env=env, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        end = time.monotonic() + timeout
        stopped = None
        while p.poll() is None:
            if cancelled():
                stopped = "CANCELLED"
            elif time.monotonic() > end:
                stopped = "TIMEOUT"
            if stopped:
                break
            time.sleep(0.25)
        _stop_group(p)
        if stopped == "CANCELLED":
            raise FleetCancelled()
        out.seek(0, 2)
        out.seek(max(0, out.tell() - 2048))
        tail = out.read().decode("utf-8", "replace")
        return (124, "TIMEOUT after %ds\n%s" % (timeout, tail)) if stopped else (p.returncode, tail)


def _git_exe():
    for c in ("/opt/homebrew/bin/git", "/usr/local/bin/git"):
        if os.access(c, os.X_OK):
            return c
    if MAC and _run(["/usr/bin/xcode-select", "-p"]) is None:  # /usr/bin/git without the developer tools opens an installer
        return None
    return shutil.which("git")


def _salpion_source(home, commit, paths, cancelled, progress, url=SALPION_REPO):
    """A sparse, blob-filtered checkout of exactly `commit` in ~/salpion-mac/qa-repo, with the Mac's own git access.
    git's object hashes are the commit check. Returns (repo dir, tree hash)."""
    g = _git_exe()
    if not g:
        raise _SalpionFail("source", "GIT_NOT_AVAILABLE")
    repo = home / "qa-repo"  # not ~/salpion-mac/repo, where SALPION's own Mac research clone goes
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GCM_INTERACTIVE="never", LC_ALL="C")

    def git(*args, timeout=120):
        return subprocess.run([g, "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, env=env, stdin=subprocess.DEVNULL)

    progress(stage="source", percent=5)
    if not (repo / ".git").is_dir():
        repo.mkdir(parents=True, exist_ok=True)
        if git("init", "-q").returncode:
            raise _SalpionFail("source", "SOURCE_INIT_FAILED")
    git("remote", "remove", "origin")
    for args in (("remote", "add", "origin", url), ("config", "core.sparseCheckout", "true"),
                 ("config", "core.sparseCheckoutCone", "false"), ("config", "core.hooksPath", "/dev/null")):
        if git(*args).returncode:
            raise _SalpionFail("source", "SOURCE_INIT_FAILED", " ".join(args[:2]))
    (repo / ".git" / "info").mkdir(parents=True, exist_ok=True)
    (repo / ".git" / "info" / "sparse-checkout").write_text("\n".join(SALPION_SPARSE) + "\n", "utf-8")
    rc, tail = _salpion_step([g, "-C", repo, "-c", "protocol.version=2", "fetch", "--no-tags", "--depth=1", "--filter=blob:none",
                              "origin", commit], 900, cancelled, env=env)
    if rc:
        raise _SalpionFail("source", "SOURCE_FETCH_FAILED", tail)
    # Before checkout: each requested path must be in the commit, read from the tree only (no blob is fetched),
    # and must be kept by the sparse rules, so a path can never pull in excluded media or weights.
    for p in paths:
        listed = git("ls-tree", "--name-only", commit, "--", p).stdout.strip()
        if listed != p:
            raise _SalpionFail("source", "TEST_PATH_NOT_IN_COMMIT", p)
        low = p.lower()
        if any(low.endswith("." + e) for e in _MEDIA + _WEIGHTS):
            raise _SalpionFail("source", "TEST_PATH_EXCLUDED", p)
    rc, tail = _salpion_step([g, "-C", repo, "-c", "advice.detachedHead=false", "checkout", "--detach", "--force", commit],
                             900, cancelled, env=env)
    if rc:
        raise _SalpionFail("source", "SOURCE_CHECKOUT_FAILED", tail)
    git("clean", "-ffdxq", timeout=300)  # leftovers of an earlier run (only inside this checkout)
    if git("rev-parse", "HEAD").stdout.strip() != commit:
        raise _SalpionFail("source", "SOURCE_NOT_AT_COMMIT")
    if git("status", "--porcelain").stdout.strip():
        raise _SalpionFail("source", "SOURCE_HAS_LOCAL_CHANGES")
    for p in paths:
        if not (repo / p).exists():
            raise _SalpionFail("source", "TEST_PATH_NOT_CHECKED_OUT", p)
    return repo, git("rev-parse", commit + "^{tree}").stdout.strip()


def _py_version(exe):
    out = _run([str(exe), "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"], timeout=30) if os.access(str(exe), os.X_OK) else None
    return out.strip() if out else None


def _fetch_url(url, max_bytes):
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "rian-v2-agent"}), timeout=180) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise _SalpionFail("python", "DOWNLOAD_TOO_LARGE")
    return data


def _safe_extract(data, dest):
    """Untar the pinned Python into `dest`: no absolute names, no '..', no links that leave `dest`."""
    import io
    import tarfile
    root = os.path.realpath(dest)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        members = t.getmembers()
        for m in members:
            target = os.path.realpath(os.path.join(root, m.name))
            link = os.path.realpath(os.path.join(os.path.dirname(target), m.linkname)) if m.issym() else \
                os.path.realpath(os.path.join(root, m.linkname)) if m.islnk() else target
            if m.name.startswith("/") or ".." in m.name.split("/") or os.path.commonpath([root, target]) != root \
                    or os.path.commonpath([root, link]) != root or not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
                raise _SalpionFail("python", "PYTHON_ARCHIVE_REFUSED", m.name[:200])
        try:
            t.extractall(dest, members, filter="data")
        except TypeError:  # Python without extraction filters: the members were checked above
            t.extractall(dest, members)


def _salpion_python(home, progress, fetch=_fetch_url):
    """(path, how, version) of a Python 3.12; the pinned build goes to ~/salpion-mac/python when the Mac has none."""
    cands = [home / "python" / "bin" / "python3.12", "/opt/homebrew/opt/python@3.12/bin/python3.12", "/opt/homebrew/bin/python3.12",
             "/usr/local/opt/python@3.12/bin/python3.12", "/usr/local/bin/python3.12",
             "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12",
             *sorted(Path.home().glob(".pyenv/versions/3.12.*/bin/python3.12"), reverse=True)]
    for c in cands:
        v = _py_version(c)
        if v and v.startswith("3.12."):
            return str(c), ("provisioned" if str(c).startswith(str(home)) else "found"), v
    if not (MAC and platform.machine() == "arm64"):
        raise _SalpionFail("python", "PYTHON_3_12_NOT_FOUND")
    progress(stage="python", percent=15)
    data = fetch(PYTHON_312["url"], PYTHON_312["bytes"])
    if len(data) != PYTHON_312["bytes"] or hashlib.sha256(data).hexdigest() != PYTHON_312["sha256"]:
        raise _SalpionFail("python", "PYTHON_DOWNLOAD_HASH_MISMATCH")
    part, target = home / "python.partial", home / "python"
    shutil.rmtree(part, ignore_errors=True)
    part.mkdir()
    _safe_extract(data, part)
    shutil.rmtree(target, ignore_errors=True)
    (part / "python").rename(target)
    shutil.rmtree(part, ignore_errors=True)
    exe = target / "bin" / "python3.12"
    v = _py_version(exe)
    if not (v and v.startswith("3.12.")):
        raise _SalpionFail("python", "PYTHON_PROVISION_FAILED")
    return str(exe), "provisioned", v


def _pip_env(home):
    # pip runs with --isolated (the Mac user's own pip configuration, index and environment are ignored), PyPI as the
    # only index and its cache inside ~/salpion-mac (--cache-dir: --isolated ignores PIP_* variables).
    return dict(os.environ, PIP_NO_INPUT="1")


def _salpion_venv(home, py, repo, params, cancelled, progress):
    """~/salpion-mac/qa-venv with the commit's pyproject extras and the allowlisted test-only packages, wheels only,
    from PyPI. Reused while the Python and the requirement list are unchanged. Returns (venv python, requirements, how)."""
    venv = home / "qa-venv"
    vpy = venv / "bin" / "python"
    if not (_py_version(vpy) or "").startswith("3.12."):
        shutil.rmtree(venv, ignore_errors=True)
        rc, tail = _salpion_step([py, "-m", "venv", venv], 600, cancelled)
        if rc:
            raise _SalpionFail("venv", "VENV_CREATE_FAILED", tail)
    out = _run([str(vpy), "-I", "-c", _READ_EXTRAS, str(repo / "pyproject.toml"), *params["extras"]], timeout=60)
    try:
        reqs = json.loads(out or "null")
    except ValueError:
        reqs = None
    if not isinstance(reqs, list) or any(not isinstance(r, str) or len(r) > 160 or _REQ_BAD.search(r) for r in reqs):
        raise _SalpionFail("venv", "DEPENDENCY_SPEC_REFUSED")
    reqs = sorted(set(reqs)) + [d for d in params["test_only_deps"] if d not in reqs]
    stamp = hashlib.sha256(json.dumps([_py_version(vpy), reqs]).encode("utf-8")).hexdigest()
    mark = venv / ".rian-deps.sha256"
    if mark.is_file() and mark.read_text("utf-8").strip() == stamp and \
            _run([str(vpy), "-m", "pip", "check", "--isolated", "--disable-pip-version-check"], timeout=120) is not None:
        return vpy, reqs, "reused"
    progress(stage="dependencies", percent=25)
    rc, tail = _salpion_step([vpy, "-m", "pip", "install", "--isolated", "--disable-pip-version-check", "--no-input",
                              "--index-url", PYPI, "--cache-dir", home / "pip-cache", "--only-binary=:all:", *reqs],
                             2400, cancelled, env=_pip_env(home))
    if rc:
        raise _SalpionFail("venv", "DEPENDENCY_INSTALL_FAILED", tail)
    mark.write_text(stamp, "utf-8")
    return vpy, reqs, "installed"


def _salpion_browser(home, vpy, cancelled, progress):
    progress(stage="browser", percent=40)
    rc, tail = _salpion_step([vpy, "-m", "playwright", "install", "chromium"], 1800, cancelled,
                             env=dict(os.environ, PLAYWRIGHT_BROWSERS_PATH=str(home / "ms-playwright")))
    if rc:
        raise _SalpionFail("browser", "BROWSER_INSTALL_FAILED", tail)


def _sbpl(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def sandbox_profile(real_home, run_dir, repo):
    """macOS Seatbelt profile for the test run (later rules win). The commit's test code may run, but it can neither
    read nor change the RIAN agent's state, keychains, launch agents, SSH/Git/cloud credentials; it writes only in
    its run folder, the checkout's working tree and temporary folders; it reaches the network only on loopback."""
    import posixpath
    rh = str(real_home).rstrip("/")
    secret_dirs = ["Library/Application Support/RIAN-Commander-V2", "Library/Keychains", "Library/LaunchAgents", ".ssh",
                   ".config", ".gnupg", ".aws", ".docker", ".kube", ".rian", ".rian-secrets", ".rian-state", ".rian-commander",
                   ".rian-storebot", ".codex", ".claude", ".cloudflared", ".railway", ".n8n", ".desktop-commander-device"]
    secret_files = [".gitconfig", ".git-credentials", ".netrc", ".claude.json", ".zsh_history", ".bash_history", ".pypirc"]
    return "\n".join([
        "(version 1)",
        "(allow default)",
        "(deny file-read* file-write* " + " ".join("(subpath %s)" % _sbpl(posixpath.join(rh, d)) for d in secret_dirs) + " "
        + " ".join("(literal %s)" % _sbpl(posixpath.join(rh, f)) for f in secret_files) + ")",
        '(deny file-write* (subpath "/"))',
        "(allow file-write* (subpath %s) (subpath %s) (subpath \"/private/var/folders\") (subpath \"/private/tmp\") "
        "(subpath \"/private/var/tmp\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") "
        "(regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))" % (_sbpl(os.path.realpath(run_dir)), _sbpl(os.path.realpath(repo))),
        "(deny file-write* (subpath %s))" % _sbpl(posixpath.join(os.path.realpath(repo), ".git")),
        "(deny network-outbound)",
        '(allow network-outbound (remote ip "localhost:*") (remote unix-socket))',
        '(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc") '
        '(global-name "com.apple.security.agent"))',
        '(deny process-exec (literal "/bin/launchctl") (literal "/usr/bin/osascript") (literal "/usr/bin/crontab") '
        '(literal "/usr/bin/at") (literal "/usr/bin/sudo") (literal "/usr/bin/security"))',
    ]) + "\n"


def _proc_table():
    rows = []
    for line in (_run(["ps", "-A", "-o", "pid=,ppid=,pgid=,rss=,comm="], timeout=15) or "").splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 4 and all(x.isdigit() for x in parts[:4]):
            rows.append((int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]), parts[4] if len(parts) > 4 else ""))
    return rows


def run_tree(rows, root, owned_prefixes=()):
    """(pids, process groups, RSS MiB) of a test run: every descendant of `root` (Playwright starts Chromium in a
    session and process group of its own), plus processes whose executable is in the workspace's own browsers or
    venv (a browser re-parented to launchd after its driver died)."""
    kids, info = {}, {}
    for pid, ppid, pgid, rss, comm in rows:
        kids.setdefault(ppid, []).append(pid)
        info[pid] = (pgid, rss, comm)
    tree, todo = set(), [root]
    while todo:
        pid = todo.pop()
        if pid in tree or pid not in info:
            continue
        tree.add(pid)
        todo.extend(kids.get(pid, ()))
    for pid, (pgid, rss, comm) in info.items():
        if owned_prefixes and any(comm.startswith(p) for p in owned_prefixes):
            tree.add(pid)
    return tree, {info[p][0] for p in tree}, sum(info[p][1] for p in tree) / 1024.0


def _signal_groups(pgids, sig):
    for g in list(pgids):
        if g > 1:
            try:
                os.killpg(g, sig)
            except (ProcessLookupError, PermissionError):
                pass


def _stop_run(p, pgids, interrupt):
    """End the test run. First SIGINT to pytest, which still finishes the session and writes its JUnit file, then
    SIGTERM and SIGKILL to every process group the run had (Chromium's own group included)."""
    import signal
    _signal_groups(pgids, signal.SIGCONT)
    if interrupt and p.poll() is None:
        try:
            os.kill(p.pid, signal.SIGINT)
            p.wait(60)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass
    _signal_groups(pgids, signal.SIGTERM)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass
    _signal_groups(pgids, signal.SIGKILL)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        pass


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _salpion_pytest(home, repo, vpy, params, run_dir, cancelled, progress, memory, clock, sleep, deadline, sandbox):
    lim = params["limits"]
    tmp, fake_home = run_dir / "tmp", run_dir / "home"
    tmp.mkdir(parents=True, exist_ok=True)
    fake_home.mkdir(parents=True, exist_ok=True)
    threads = str(lim["max_threads"])
    env = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % Path(vpy).parent, "HOME": str(fake_home),
           "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8", "TMPDIR": str(tmp), "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
           "PYTHONDONTWRITEBYTECODE": "1", "PLAYWRIGHT_BROWSERS_PATH": str(home / "ms-playwright"), "PIP_NO_INDEX": "1",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           **{k: os.environ[k] for k in ("USER", "LOGNAME") if k in os.environ},
           **{k: threads for k in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS",
                                   "NUMEXPR_NUM_THREADS", "RAYON_NUM_THREADS")},
           # The sandbox blocks the network except loopback; these also make Python clients fail fast instead of hanging.
           **{k: "http://127.0.0.1:9" for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")},
           "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1", **params["env"]}
    argv = [str(vpy), "-m", "pytest", *params["shard"]["paths"], *params["shard"]["pytest_args"],
            "--junitxml=" + str(run_dir / "junit.xml"), "-o", "junit_family=xunit2"]
    profile = None
    if sandbox:
        profile = sandbox_profile(Path.home(), run_dir, repo)
        (run_dir / "sandbox.sb").write_text(profile, "utf-8")
        argv = [sandbox, "-f", str(run_dir / "sandbox.sb")] + argv
    import signal
    owned = (str(home / "ms-playwright") + "/", str(home / "qa-venv") + "/")
    start = clock()
    stop_at = (deadline - SALPION_DEADLINE_MARGIN) if deadline else None
    paused_at, paused_total, pauses, peak, stopped, last_mem, pgids = None, 0.0, [], 0.0, None, -1e9, set()
    with open(run_dir / "stdout.log", "wb") as log:
        p = subprocess.Popen(argv, cwd=str(repo), env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                             start_new_session=True)
        pgids.add(p.pid)
        try:
            while p.poll() is None:
                now = clock()
                paused_now = paused_total + ((now - paused_at) if paused_at is not None else 0)
                running = now - start - paused_now
                _, groups, rss = run_tree(_proc_table(), p.pid, owned)
                pgids |= groups
                peak = max(peak, rss)
                if cancelled():
                    stopped = "CANCELLED"
                elif stop_at is not None and now >= stop_at:
                    stopped = "DEADLINE"
                elif running > lim["timeout_s"]:
                    stopped = "TIMEOUT"
                elif rss > lim["max_rss_mib"]:
                    stopped = "MAX_RSS_EXCEEDED"
                elif paused_now > SALPION_HOLD_SECONDS:
                    stopped = "MEMORY_PRESSURE_TIMEOUT"
                if stopped:
                    break
                if now - last_mem >= 5:
                    last_mem = now
                    st = memory()
                    level = st.get("os_level")
                    if level is not None and level >= 4:
                        stopped = "MEMORY_PRESSURE_CRITICAL"  # Mac rule: abort when memory pressure turns critical
                        break
                    why = ("OS_MEMORY_PRESSURE" if level is not None and level >= 2 else
                           "LOW_AVAILABLE" if st.get("available_mib") and st["available_mib"] < SALPION_RUN_FLOOR_MIB else None)
                    if why and paused_at is None:
                        _signal_groups(pgids, signal.SIGSTOP)  # the Mac's research work wins; the whole run waits
                        paused_at = now
                        pauses.append({"at": _iso(now), "reason": why})
                    elif not why and paused_at is not None:
                        _signal_groups(pgids, signal.SIGCONT)
                        pauses[-1]["seconds"] = round(now - paused_at, 1)
                        paused_total += now - paused_at
                        paused_at = None
                progress(stage="paused" if paused_at is not None else "testing", percent=50 + min(49, int(49 * running / lim["timeout_s"])))
                sleep(2)
        finally:
            if paused_at is not None:
                pauses[-1]["seconds"] = round(clock() - paused_at, 1)
            _, groups, _ = run_tree(_proc_table(), p.pid, owned)
            _stop_run(p, pgids | groups, interrupt=p.poll() is None)
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree(fake_home, ignore_errors=True)
    if stopped == "CANCELLED":
        raise FleetCancelled()
    return {"exit_code": p.returncode, "stopped": stopped, "seconds": round(clock() - start, 1), "max_rss_mib": round(peak),
            "pauses": pauses, "paused_seconds": round(sum(x.get("seconds", 0) for x in pauses), 1),
            "sandbox_sha256": hashlib.sha256(profile.encode("utf-8")).hexdigest() if profile else None}


def _junit_rows(path):
    """(counts, rows) from pytest's JUnit XML; row = (outcome, classname, name, seconds, message)."""
    import xml.etree.ElementTree as ET
    counts = {"tests": 0, "passed": 0, "failed": 0, "error": 0, "skipped": 0}
    rows = []
    for c in ET.parse(str(path)).getroot().iter("testcase"):
        outcome, msg = "passed", ""
        for tag, name in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
            el = c.find(tag)
            if el is not None:
                outcome, msg = name, (el.get("message") or el.text or "")
                break
        counts["tests"] += 1
        counts[outcome] += 1
        rows.append((outcome, c.get("classname") or "", c.get("name") or "", c.get("time") or "", msg.strip()))
    return counts, rows


def _browser_info(browsers):
    """The Chromium builds in the workspace. Headless tests launched without a channel run the headless shell."""
    import plistlib
    out = {}
    for key, pattern in (("headless_shell", "chromium_headless_shell-*/*/*"), ("chromium", "chromium-*/*/*.app/Contents/Info.plist")):
        for hit in sorted(Path(browsers).glob(pattern)):
            if key == "chromium":
                try:
                    d = plistlib.loads(hit.read_bytes())
                except (OSError, ValueError, plistlib.InvalidFileException):
                    continue
                out[key] = {"build": hit.parents[3].name, "version": d.get("CFBundleShortVersionString"),
                            "executable": str(hit.parent / "MacOS" / str(d.get("CFBundleExecutable") or ""))}
                break
            if hit.is_file() and os.access(str(hit), os.X_OK) and "headless" in hit.name:
                ver = (_run([str(hit), "--version"], timeout=30) or "").strip() or None
                out[key] = {"build": hit.parents[1].name, "version": ver, "executable": str(hit)}
                break
    if out:
        out["used_by_headless_tests"] = "headless_shell" if "headless_shell" in out else "chromium"
    return out or None


def _xzb64(data):
    import base64
    import lzma
    return base64.b64encode(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME)).decode("ascii")


def _wire_size(result):
    # Measured exactly as rian-v2-agent.py run_job does: the UTF-8 bytes (MAX_OUTPUT) and the JSON text re-encoded
    # as a JSON string (MAX_WIRE), where every quote doubles and each non-ASCII character (Korean messages) costs 6.
    text = json.dumps(result, ensure_ascii=False)
    return max(len(text.encode("utf-8")), len(json.dumps(text)))


def _salpion_files(result, run_dir, rows, manifest, secrets=()):
    """Within the agent's report size, in this order: the environment manifest and durations; the per-test results
    (all of them if they fit with room for failure messages, else every non-passed test plus the passed count and
    hash); failure messages; skip reasons; JUnit; the stdout tail. Every file is also kept on the Mac in xz+base64
    parts of at most 90,000 characters (out/), which a read-only fleet file read can return."""
    out_dir = run_dir / "out"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True)
    files = {}
    failures, skips = result.pop("failures", []), result.pop("skips", [])
    result["files"] = files

    def keep(name, data):
        enc = _xzb64(data)
        parts = []
        for i in range(0, max(1, len(enc)), SALPION_PART_CHARS):
            part = out_dir / ("%s.xz.b64.%d" % (name, len(parts) + 1))
            part.write_text(enc[i:i + SALPION_PART_CHARS], "ascii")
            parts.append("out/" + part.name)
        files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "encoding": "xz+base64",
                       "parts_on_mac": parts}
        return files[name], enc

    # Small and always needed first: the environment manifest and the durations.
    for name in ("env-manifest.json", "durations.txt"):
        if name == "env-manifest.json":
            data = json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8")
        else:
            data = (run_dir / name).read_bytes() if (run_dir / name).exists() else b""
            data = _redact(data.decode("utf-8", "replace"), secrets).encode("utf-8")
        (run_dir / name).write_bytes(data)
        entry, enc = keep(name, data)
        entry["data"] = enc
    # One line per test class: classname, then one field per test: outcome letter (p/f/e/s) + test name.
    grouped, order = {}, []
    for outcome, cls, name, _sec, _msg in rows:
        if cls not in grouped:
            grouped[cls] = []
            order.append(cls)
        grouped[cls].append(outcome[0] + name)
    results = "".join("%s\t%s\n" % (c, "\t".join(grouped[c])) for c in order).encode("utf-8")
    entry, enc = keep("results.txt", results)
    entry["format"] = "one line per test class: classname<TAB>outcome letter (p/f/e/s) + test name, ..."
    entry["data"] = enc
    if _wire_size(result) > SALPION_RESULT_BUDGET - 12_000:  # keep room for failure messages
        # Every non-passed test with its outcome; the passed ones as a count and the SHA-256 of their sorted ids
        # (classname::name), which SALPION checks against its own collection of the same commit.
        passed = sorted("%s::%s" % (c, n) for o, c, n, _s, _m in rows if o == "passed")
        rest = "".join("%s\t%s::%s\n" % (o, c, n) for o, c, n, _s, _m in rows if o != "passed").encode("utf-8")
        entry["data"] = _xzb64(rest)
        entry["only"] = "not passed"
        entry["format"] = "outcome<TAB>classname::name"
        entry["passed_count"] = len(passed)
        entry["passed_ids_sha256"] = hashlib.sha256("\n".join(passed).encode("utf-8")).hexdigest()
    for key, items in (("failures", failures), ("skips", skips)):
        result[key] = items
        while _wire_size(result) > SALPION_RESULT_BUDGET and result[key]:
            result[key] = result[key][:len(result[key]) // 2]
        if len(result[key]) < len(items):
            result[key + "_total"] = len(items)
    for name in ("junit.xml", "stdout.log"):
        data = (run_dir / name).read_bytes() if (run_dir / name).exists() else b""
        if data:
            data = _redact(data.decode("utf-8", "replace"), secrets).encode("utf-8")
            (run_dir / name).write_bytes(data)  # what stays on the Mac is redacted too
        entry, enc = keep(name, data)
        if name == "stdout.log":
            tail = data[-4096:]
            entry["tail_xz_base64"], entry["tail_bytes"] = _xzb64(tail), len(tail)
            if _wire_size(result) > SALPION_RESULT_BUDGET:
                del entry["tail_xz_base64"], entry["tail_bytes"]
        else:
            entry["data"] = enc
            if _wire_size(result) > SALPION_RESULT_BUDGET:
                del entry["data"]
    if _wire_size(result) > SALPION_RESULT_BUDGET:  # last resort: the results stay on the Mac only
        files["results.txt"].pop("data", None)


def _salpion_ready(lim, memory, cancelled, progress, clock, sleep, give_up_at):
    """Wait until the shard may start: its reservation plus 8 GiB free, no memory pressure, CPU at most 80 % busy."""
    need = lim["max_rss_mib"] + SALPION_START_FREE_MIB
    cpus = os.cpu_count() or 1
    while True:
        st = memory()
        try:
            load = os.getloadavg()[0] / cpus
        except (OSError, AttributeError):
            load = 0.0
        why = ("LOCAL_MEMORY_UNKNOWN" if not st.get("available_mib") else
               "OS_MEMORY_PRESSURE" if (st.get("os_level") or 0) >= 2 else
               "LOCAL_MEMORY_HOLD" if st["available_mib"] < need else
               "CPU_BUSY" if load > SALPION_START_CPU else None)
        if why is None:
            return None, st, load
        if cancelled():
            raise FleetCancelled()
        if clock() >= give_up_at:
            return why, st, load
        progress(stage="waiting_for_resources", percent=1)
        sleep(15)


def salpion_shard(params, job_id, progress, cancelled, home=None, platforms=SALPION_PLATFORMS, source_url=SALPION_REPO,
                  python=None, setup=None, memory=None, clock=time.time, sleep=time.sleep, deadline=None, secrets=(),
                  sandbox="/usr/bin/sandbox-exec"):
    """One SALPION regression shard in ~/salpion-mac (SALPION-QA-SHARD.md). Infrastructure failures come back as
    {"ok": false, "error", "stage", "detail"}; a shard that ran reports its test results with "ok": true.
    `sandbox` is the sandbox-exec path; only the tests on non-Mac CI pass None (there is no Seatbelt there)."""
    validate_salpion(params)
    if sys.platform not in platforms:
        return {"ok": False, "error": "SALPION_QA_MAC_ONLY"}
    if sandbox is not None and not os.access(str(sandbox), os.X_OK):
        return {"ok": False, "error": "SANDBOX_UNAVAILABLE", "stage": "start"}  # never run the tests unconfined
    import fcntl
    memory = memory or memory_state
    home = Path(home) if home else Path.home() / "salpion-mac"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    shard, lim, commit = params["shard"], params["limits"], params["commit"]
    run_id = job_id if re.fullmatch(r"[0-9a-f-]{8,64}", str(job_id)) else "manual-%d" % int(clock())
    lock = open(home / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        return {"ok": False, "error": "SALPION_QA_BUSY"}
    t0, sec, how = clock(), {}, {}
    base = {"shard": shard["id"], "commit": commit, "repo": SALPION_REPO, "host": socket.gethostname()}
    try:
        free_gib = shutil.disk_usage(str(home)).free / 2**30
        if free_gib < SALPION_MIN_DISK_GIB:
            return {"ok": False, "error": "DISK_SPACE_LOW", "stage": "start", "free_gib": round(free_gib, 1), **base}
        give_up = t0 + SALPION_HOLD_SECONDS
        if deadline:
            give_up = min(give_up, deadline - SALPION_DEADLINE_MARGIN - lim["timeout_s"])
        why, st, load = _salpion_ready(lim, memory, cancelled, progress, clock, sleep, give_up)
        if why:
            return {"ok": False, "error": why, "stage": "start", "needed_mib": lim["max_rss_mib"] + SALPION_START_FREE_MIB,
                    "memory": {k: st.get(k) for k in ("available_mib", "total_mib", "os_level")}, "cpu_load_per_core": round(load, 2), **base}
        sec["wait"] = round(clock() - t0, 1)
        ignores = [a[len("--ignore="):] for a in shard["pytest_args"] if a.startswith("--ignore=")]
        t = clock()
        repo, tree = _salpion_source(home, commit, list(shard["paths"]) + ignores, cancelled, progress, url=source_url)
        sec["source"] = round(clock() - t, 1)
        t = clock()
        if python:
            py, how["python"], pyver = python, "given", _py_version(python)
        else:
            py, how["python"], pyver = _salpion_python(home, progress)
        if setup:   # tests: a prepared venv instead of PyPI and the Playwright CDN
            vpy, reqs, how["venv"] = setup(home, py, repo, params)
        else:
            vpy, reqs, how["venv"] = _salpion_venv(home, py, repo, params, cancelled, progress)
            if "playwright==1.60.0" in params["test_only_deps"]:
                _salpion_browser(home, vpy, cancelled, progress)
        sec["setup"] = round(clock() - t, 1)
        run_dir = home / "runs" / run_id
        shutil.rmtree(run_dir, ignore_errors=True)
        run_dir.mkdir(parents=True)
        started = clock()
        run = _salpion_pytest(home, repo, vpy, params, run_dir, cancelled, progress, memory, clock, sleep, deadline,
                              None if sandbox is None else str(sandbox))
        sec["tests"] = run.pop("seconds")
        sec["total"] = round(clock() - t0, 1)
        text = (run_dir / "stdout.log").read_text("utf-8", "replace") if (run_dir / "stdout.log").exists() else ""
        hit = re.search(r"^=+ slowest[^\n]*durations[^\n]*=+$.*?(?=^=+ |\Z)", text, re.M | re.S)
        (run_dir / "durations.txt").write_text(hit.group(0) if hit else "", "utf-8")
        try:
            counts, rows = _junit_rows(run_dir / "junit.xml")
        except (OSError, ValueError, SyntaxError):
            counts, rows = None, []
        pk = _run([str(vpy), "-m", "pip", "list", "--isolated", "--format=json", "--disable-pip-version-check"], timeout=120)
        try:
            packages = [{"name": x["name"], "version": x["version"]} for x in json.loads(pk)] if pk else None
        except (ValueError, KeyError, TypeError):
            packages = None
        versions = {x["name"].lower(): x["version"] for x in packages or []}
        browser = _browser_info(home / "ms-playwright")
        mem = memory()
        manifest = {"schema": "rian-salpion-qa-env/2", "repo": SALPION_REPO, "commit": commit, "tree": tree, "shard": shard,
                    "host": socket.gethostname(), "os": platform.platform(), "macos": platform.mac_ver()[0] or None,
                    "machine": platform.machine(), "cpu_count": os.cpu_count(), "memory_total_mib": mem.get("total_mib"),
                    "python": {"version": _py_version(vpy), "source": how.get("python"), "base_version": pyver},
                    "requirements": reqs, "packages": packages, "browser": browser, "playwright": versions.get("playwright"),
                    "limits": lim, "env": params["env"], "threads": lim["max_threads"], "priority": "nice 10 (below normal)",
                    "sandbox": {"kind": "macOS sandbox-exec" if run["sandbox_sha256"] else "none (CI only)", "profile_sha256": run["sandbox_sha256"]},
                    "network": "package index and GitHub during setup only; tests reach loopback only",
                    "not_fetched": SALPION_SPARSE[1:], "started_at": _iso(started), "finished_at": _iso(clock()),
                    "seconds": sec, "max_rss_mib": run["max_rss_mib"], "max_rss_method": "sum over the run's process tree (Chromium included), sampled every 2 s",
                    "pauses": run["pauses"], "exit_code": run["exit_code"], "stopped": run["stopped"]}
        failures = [{"id": ("%s::%s" % (c, n))[:200], "outcome": o, "message": _redact(m, secrets)[:200]}
                    for o, c, n, _s, m in rows if o in ("failed", "error")]
        skips = [{"id": ("%s::%s" % (c, n))[:200], "reason": _redact(m, secrets)[:160]} for o, c, n, _s, m in rows if o == "skipped"]
        result = {"ok": run["stopped"] is None, **({"error": run["stopped"]} if run["stopped"] else {}), **base, "tree": tree,
                  "exit_code": run["exit_code"], "counts": counts,
                  "passed": bool(counts) and run["stopped"] is None and run["exit_code"] == 0 and not counts["failed"] and not counts["error"],
                  "failures": failures[:50], "skips": skips[:200], "seconds": sec, "max_rss_mib": run["max_rss_mib"],
                  "paused_seconds": run["paused_seconds"],
                  "env": {"python": _py_version(vpy), "playwright": versions.get("playwright"), "imageio_ffmpeg": versions.get("imageio-ffmpeg"),
                          "chromium": ((browser or {}).get((browser or {}).get("used_by_headless_tests") or "", {}) or {}).get("version"),
                          "os": platform.platform(), "setup": how, "sandbox": bool(run["sandbox_sha256"])},
                  "kept_on_mac": "~/salpion-mac/runs/" + run_id}
        _salpion_files(result, run_dir, rows, manifest, secrets)
        return result
    except _SalpionFail as err:
        return {"ok": False, "error": err.code, "stage": err.stage, "detail": _clean_detail(err.detail, secrets), "seconds": sec, **base}
    finally:
        runs = sorted((p for p in (home / "runs").glob("*") if p.is_dir()), key=lambda p: p.stat().st_mtime) if (home / "runs").is_dir() else []
        for old in runs[:-SALPION_KEEP_RUNS]:
            shutil.rmtree(old, ignore_errors=True)
        lock.close()


# ------------------------------------------------------------------ owner-run read-only CLI
SECURITY_PS = r"""
$o = [ordered]@{}
$o.tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'GoogleUpdate*' -or $_.TaskPath -like '*Google*' } | ForEach-Object {
  $a = $_.Actions | Select-Object -First 1
  $exe = if ($a.Execute) { [Environment]::ExpandEnvironmentVariables($a.Execute.Trim('"')) } else { $null }
  $sig = if ($exe -and (Test-Path -LiteralPath $exe)) { Get-AuthenticodeSignature -LiteralPath $exe } else { $null }
  $info = Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue
  [ordered]@{ name = $_.TaskName; path = $_.TaskPath; state = [string]$_.State; principal = $_.Principal.UserId; run_level = [string]$_.Principal.RunLevel
    exe = $exe; exe_exists = [bool]($exe -and (Test-Path -LiteralPath $exe)); signature = if ($sig) { [string]$sig.Status } else { $null }
    signer = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    sha256 = if ($exe -and (Test-Path -LiteralPath $exe)) { (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash } else { $null }
    arguments_present = [bool]$a.Arguments; last_run = if ($info) { [string]$info.LastRunTime } else { $null }; last_result = if ($info) { $info.LastTaskResult } else { $null } } })
$o.gpu_engine_top = @(Get-Counter '\GPU Engine(*)\Utilization Percentage' -ErrorAction SilentlyContinue | ForEach-Object { $_.CounterSamples } |
  Where-Object { $_.CookedValue -gt 1 } | Sort-Object CookedValue -Descending | Select-Object -First 10 |
  ForEach-Object { $pid_ = if ($_.InstanceName -match 'pid_(\d+)') { [int]$Matches[1] } else { $null }
    [ordered]@{ pid = $pid_; process = if ($pid_) { (Get-Process -Id $pid_ -ErrorAction SilentlyContinue).ProcessName } else { $null }; util_pct = [math]::Round($_.CookedValue, 1) } })
$o.defender = try { $m = Get-MpComputerStatus -ErrorAction Stop; [ordered]@{ realtime = $m.RealTimeProtectionEnabled; antivirus = $m.AntivirusEnabled; signature_age_days = $m.AntivirusSignatureAge; last_quick_scan = [string]$m.QuickScanEndTime } } catch { 'UNREADABLE' }
$o.listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ port = $_.LocalPort; address = $_.LocalAddress; process = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } } | Sort-Object port -Unique)
$o
"""


def security_inventory():
    if not WIN:
        return {"ok": False, "error": "WINDOWS_ONLY"}
    data = _ps(SECURITY_PS, timeout=120)
    return {"ok": data is not None, "host": socket.gethostname(), "security": data,
            "note": "read-only: names, paths, signatures and hashes only; nothing stopped or changed"}


def _cli(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="RIAN fleet read-only inventory (owner-run; no network, nothing changed)")
    ap.add_argument("what", choices=["inventory", "security"])
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    res = inventory(lambda **k: None) if a.what == "inventory" else security_inventory()
    res["collected_at"] = int(time.time())
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1), "utf-8")
    print(json.dumps({"written": a.out, "ok": res.get("ok")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
