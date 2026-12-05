"""Opt-in device metadata only. No shell, subprocess, model import or installation.

Profiles are provisioned locally by the owner. Every request pins their digest;
no request supplies a path, PID, executable, URL or extra field. File holdings
report existence/size, never claim a new SHA256 verification from metadata.
"""
import ast
import ctypes as c
import hashlib
import json
import math
import os
import platform
import re
import stat
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SHA = re.compile(r"^[a-f0-9]{64}$")
SCHEMA = "rian-ai-inventory-v1"


class InventoryError(ValueError):
    pass


def exact(obj, keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise InventoryError("INVALID_INVENTORY_PROFILE")


def checked_path(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 500 or raw.startswith(("\\\\", "//")):
        raise InventoryError("INVALID_LOCAL_PATH")
    p = Path(raw)
    if not p.is_absolute() or ".." in p.parts:
        raise InventoryError("INVALID_LOCAL_PATH")
    # Refuse symlinks and Windows junctions in every existing ancestor, not only
    # the final leaf. Missing registered files can be reported without discovery.
    for item in [p, *p.parents]:
        try:
            s = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
            raise InventoryError("REPARSE_PATH_DENIED")
    return p


def profile_digest(profile):
    # Same immutable JSON bytes in JS and Python for these ASCII keyed profiles.
    raw = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_profile(profile, expected):
    exact(profile, ("schema", "code_sha256", "roots", "environments", "workers", "models"))
    if profile["schema"] != SCHEMA or not isinstance(expected, str) or not SHA.fullmatch(expected):
        raise InventoryError("INVALID_PROFILE_PIN")
    if profile_digest(profile) != expected:
        raise InventoryError("INVENTORY_PROFILE_CHANGED")
    exact(profile["code_sha256"], ("ai_inventory.py", "rian-v2-agent.py"))
    if profile["code_sha256"] != code_hashes():
        raise InventoryError("INVENTORY_CODE_CHANGED")
    specs = {"roots": (16, {"id", "path"}), "environments": (8, {"id", "root_id", "relative_path"}),
             "workers": (16, {"id", "root_id", "relative_path"}),
             "models": (64, {"id", "root_id", "relative_path", "sha256", "size_bytes"})}
    roots = {}
    for kind, (limit, keys) in specs.items():
        rows = profile[kind]
        if not isinstance(rows, list) or len(rows) > limit:
            raise InventoryError("INVENTORY_SCOPE_LIMIT")
        ids = set()
        for row in rows:
            exact(row, keys)
            if not isinstance(row["id"], str) or not ID.fullmatch(row["id"]) or row["id"] in ids:
                raise InventoryError("INVALID_REGISTERED_ID")
            ids.add(row["id"])
            if kind == "roots":
                roots[row["id"]] = checked_path(row["path"])
            else:
                registered_path(row, roots)
            if kind == "models" and (not isinstance(row["sha256"], str) or not SHA.fullmatch(row["sha256"]) or
                                      type(row["size_bytes"]) is not int or not 0 < row["size_bytes"] <= 512*1024**3):
                raise InventoryError("INVALID_MODEL_METADATA")
    return roots


def registered_path(row, roots):
    root = roots.get(row["root_id"])
    raw = row["relative_path"]
    if root is None or not isinstance(raw, str) or not raw or len(raw) > 300 or "\\" in raw or ":" in raw:
        raise InventoryError("UNREGISTERED_PATH")
    rel = Path(raw)
    if rel.is_absolute() or any(part in ("", ".", "..") for part in raw.split("/")):
        raise InventoryError("UNREGISTERED_PATH")
    return checked_path(str(root / rel))


def bounded_text(path, limit=65536):
    checked_path(str(path))
    with path.open("rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise InventoryError("REGULAR_FILE_REQUIRED")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise InventoryError("METADATA_SIZE_LIMIT")
    return data.decode("utf-8")


def memory():
    if os.name == "nt":
        class Memory(c.Structure):
            _fields_ = [("length", c.c_uint32), ("load", c.c_uint32)] + [(x, c.c_uint64) for x in
                ("total_ram", "available_ram", "commit_limit", "available_commit", "total_virtual", "available_virtual", "available_extended")]
        data = Memory(); data.length = c.sizeof(data)
        fn = c.WinDLL("kernel32", use_last_error=True).GlobalMemoryStatusEx
        fn.argtypes = [c.POINTER(Memory)]; fn.restype = c.c_int
        if not fn(c.byref(data)):
            raise InventoryError("MEMORY_QUERY_FAILED")
        return {"status": "OBSERVED", "source": "GlobalMemoryStatusEx", **{
            k + "_bytes": getattr(data, k) for k in ("total_ram", "available_ram", "commit_limit", "available_commit")}}
    if sys.platform.startswith("linux"):
        pairs = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            if k in {"MemTotal", "MemAvailable", "CommitLimit", "Committed_AS"}: pairs[k] = int(v.split()[0])*1024
        return {"status": "OBSERVED", "source": "proc_meminfo", "total_ram_bytes": pairs["MemTotal"],
                "available_ram_bytes": pairs["MemAvailable"], "commit_limit_bytes": pairs["CommitLimit"],
                "available_commit_bytes": max(0, pairs["CommitLimit"]-pairs["Committed_AS"])}
    return {"status": "UNSUPPORTED", "source": None}


def gpu():
    # Vendor library from fixed system locations only; no PATH or arbitrary DLL.
    locations = ([Path(os.environ.get("SystemRoot", r"C:\Windows"))/"System32/nvml.dll",
                  Path(os.environ.get("ProgramFiles", r"C:\Program Files"))/"NVIDIA Corporation/NVSMI/nvml.dll"]
                 if os.name == "nt" else [Path("/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1"), Path("/usr/lib64/libnvidia-ml.so.1")])
    lib = next((p for p in locations if p.is_file()), None)
    if lib is None: return {"status": "UNAVAILABLE", "reason": "NVML_NOT_INSTALLED", "devices": []}
    api = c.CDLL(str(lib))  # NVML uses cdecl on Windows as well.
    def fn(name, args):
        method = getattr(api, name); method.argtypes = args; method.restype = c.c_int
        def call(*values):
            if method(*values) != 0: raise InventoryError("NVML_QUERY_FAILED")
        return call
    fn("nvmlInit_v2", [])()
    try:
        count = c.c_uint(); fn("nvmlDeviceGetCount_v2", [c.POINTER(c.c_uint)])(c.byref(count))
        if count.value > 16: raise InventoryError("GPU_COUNT_LIMIT")
        class Mem(c.Structure): _fields_ = [(x, c.c_ulonglong) for x in ("total", "free", "used")]
        class Util(c.Structure): _fields_ = [("gpu", c.c_uint), ("memory", c.c_uint)]
        driver = c.create_string_buffer(96); cuda = c.c_int()
        fn("nvmlSystemGetDriverVersion", [c.c_char_p, c.c_uint])(driver, 96)
        fn("nvmlSystemGetCudaDriverVersion", [c.POINTER(c.c_int)])(c.byref(cuda))
        devices = []
        for i in range(count.value):
            h = c.c_void_p(); name = c.create_string_buffer(96); mem = Mem(); util = Util(); temp = c.c_uint()
            fn("nvmlDeviceGetHandleByIndex_v2", [c.c_uint, c.POINTER(c.c_void_p)])(i, c.byref(h))
            fn("nvmlDeviceGetName", [c.c_void_p, c.c_char_p, c.c_uint])(h, name, 96)
            fn("nvmlDeviceGetMemoryInfo", [c.c_void_p, c.POINTER(Mem)])(h, c.byref(mem))
            fn("nvmlDeviceGetUtilizationRates", [c.c_void_p, c.POINTER(Util)])(h, c.byref(util))
            fn("nvmlDeviceGetTemperature", [c.c_void_p, c.c_uint, c.POINTER(c.c_uint)])(h, 0, c.byref(temp))
            devices.append({"index": i, "name": name.value.decode("utf-8", "replace"), "total_bytes": mem.total,
                            "free_bytes": mem.free, "used_bytes": mem.used, "utilization_pct": util.gpu, "temperature_c": temp.value})
        return {"status": "OBSERVED", "source": "NVML", "driver_version": driver.value.decode(),
                "cuda_driver_api": cuda.value, "cuda_runtime_verified": False, "devices": devices}
    finally:
        fn("nvmlShutdown", [])()


def disk(root):
    checked_path(str(root))
    if not root.is_dir(): return {"status": "MISSING_REGISTERED_ROOT"}
    if os.name == "nt":
        available = c.c_ulonglong(); total = c.c_ulonglong(); free = c.c_ulonglong()
        k = c.WinDLL("kernel32", use_last_error=True)
        k.GetDiskFreeSpaceExW.argtypes = [c.c_wchar_p, c.POINTER(c.c_ulonglong), c.POINTER(c.c_ulonglong), c.POINTER(c.c_ulonglong)]
        if not k.GetDiskFreeSpaceExW(str(root), c.byref(available), c.byref(total), c.byref(free)):
            raise InventoryError("DISK_QUERY_FAILED")
        return {"status": "OBSERVED", "total_bytes": total.value, "available_bytes": available.value}
    s = os.statvfs(root)
    return {"status": "OBSERVED", "total_bytes": s.f_blocks*s.f_frsize, "available_bytes": s.f_bavail*s.f_frsize}


def environment(root):
    if not root.is_dir(): return {"status": "NOT_PRESENT"}
    # Read literal version constants, never import torch or execute an interpreter.
    version_file = root/"Lib/site-packages/torch/version.py" if os.name == "nt" else None
    result = {"status": "METADATA_ONLY", "torch": None, "cuda_build": None, "cuda_execution_verified": False}
    if version_file is None: return {**result, "status": "UNSUPPORTED_LAYOUT"}
    try: tree = ast.parse(bounded_text(version_file))
    except FileNotFoundError: return result
    for node in tree.body:
        target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else node.target if isinstance(node, ast.AnnAssign) else None
        value = getattr(node, "value", None)
        if isinstance(target, ast.Name) and target.id in {"__version__", "cuda"} and isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) <= 60:
            result["torch" if target.id == "__version__" else "cuda_build"] = value.value
    return result


def worker(path, now):
    try: record = json.loads(bounded_text(path))
    except FileNotFoundError: return {"status": "NOT_PRESENT"}
    if not isinstance(record, dict): raise InventoryError("INVALID_WORKER_STATUS")
    at = record.get("at"); phase = record.get("phase")
    if type(at) not in (float, int) or not math.isfinite(at) or not 0 <= now-at <= 60:
        return {"status": "STALE_OR_INVALID", "live_verified": False}
    phases = {"STARTING", "LOADING", "READY", "RUNNING", "COMPLETED", "FAILED", "STOPPED"}
    # A status file is not a liveness probe. No stale PID or HTTP field elevates it.
    return {"status": "RECENT_STATUS_FILE", "reported_phase": phase if phase in phases else "UNKNOWN",
            "at": at, "live_verified": False}


def model(path, row):
    try: s = path.stat()
    except FileNotFoundError: return {"status": "NOT_PRESENT", "content_verified": False}
    if not stat.S_ISREG(s.st_mode): raise InventoryError("REGULAR_FILE_REQUIRED")
    return {"status": "FILE_PRESENT", "size_bytes": s.st_size, "expected_sha256": row["sha256"],
            "size_matches": s.st_size == row["size_bytes"], "content_verified": False,
            "verification": "NOT_REHASHED", "execution_authorized": False}


def code_hashes():
    return {p: hashlib.sha256((HERE/p).read_bytes()).hexdigest() for p in ("ai_inventory.py", "rian-v2-agent.py")}


def observe(profile, expected, *, now=None):
    roots = validate_profile(profile, expected)
    start = time.monotonic(); now = time.time() if now is None else now
    def safe(call):
        if time.monotonic()-start > 20: return {"status": "UNKNOWN", "reason": "READ_DEADLINE"}
        try: return call()
        except InventoryError as exc: return {"status": "UNKNOWN", "reason": str(exc)}
        except Exception as exc: return {"status": "UNKNOWN", "reason": type(exc).__name__}
    result = {"schema": SCHEMA, "observed_at": now, "profile_sha256": expected,
              "host_platform": platform.system(), "memory": safe(memory), "gpu": safe(gpu),
              "disks": [{"root_id": k, **safe(lambda p=p: disk(p))} for k, p in roots.items()]}
    for kind, read in (("environments", environment), ("workers", lambda p: worker(p, now))):
        result[kind] = [{"id": row["id"], **safe(lambda row=row: read(registered_path(row, roots)))} for row in profile[kind]]
    result["models"] = [{"id": row["id"], **safe(lambda row=row: model(registered_path(row, roots), row))} for row in profile["models"]]
    result["collector_files"] = code_hashes()
    result["elapsed_ms"] = round((time.monotonic()-start)*1000, 2)
    return result
