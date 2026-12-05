"""Read only the explicitly provisioned model files and publish metadata via Commander."""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time

from direct_profile import d, control_client
from storage_inventory import volume_verifier


def gpu_sample():
    if platform.system() == "Darwin":
        try:
            raw = subprocess.check_output(["/usr/sbin/system_profiler", "SPDisplaysDataType", "-json"], timeout=12)
            devices = json.loads(raw).get("SPDisplaysDataType", [])
            return ", ".join(v["sppci_model"] for v in devices)[:240] or None, None
        except (ValueError, OSError, KeyError, subprocess.SubprocessError):
            return None, None
    if os.name == "nt":
        exe = Path(os.environ["SystemRoot"]) / "System32/nvidia-smi.exe"
        if exe.is_file():
            try:
                raw = subprocess.check_output([str(exe), "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                                              timeout=8, text=True)
                rows = [line.rsplit(",", 1) for line in raw.strip().splitlines()]
                # Capacity is per device. Never present multiple boards as one VRAM pool.
                names = ", ".join(row[0].strip() for row in rows)
                return names[:240] or None, min(int(row[1]) for row in rows) * 1024**2
            except (ValueError, IndexError, OSError, subprocess.SubprocessError):
                pass
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        try:
            names = subprocess.check_output([str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); (Get-CimInstance Win32_VideoController).Name -join ', '"],
                timeout=10).decode("utf-8-sig").strip()
            return names[:240] or None, None
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
    return None, None


def worker_sample(spec):
    executable = spec.get("worker_executable")
    if not executable:
        return None, "UNKNOWN", {}
    path = Path(executable)
    if not path.is_absolute() or not path.is_file():
        return False, "MISSING", {}
    heartbeat = spec.get("worker_heartbeat")
    if heartbeat and Path(heartbeat).is_absolute():
        try:
            with Path(heartbeat).open("rb") as stream:
                raw = stream.read(4097)
                if len(raw)>4096:
                    raise ValueError("WORKER_HEARTBEAT_TOO_LARGE")
                state = json.loads(raw)
            if (state["project"] == spec["project"] and state["ready"] is True and
                    0 <= time.time() - state["timestamp"] <= 60):
                states = {(m["model_id"],m["version"]):m["execution"] for m in state.get("models",[])
                          if isinstance(m,dict) and m.get("execution") in ("RUNNING","STOPPED")}
                return True, "READY", states
        except (ValueError, OSError, KeyError, TypeError):
            pass
    return True, "UNKNOWN", {}


def observe(spec, *, verify_files=False, verifier=volume_verifier):
    mount, root = Path(spec["mount"]), Path(spec["root_path"])
    if not (mount.is_absolute() and root.is_absolute() and mount in root.parents and spec["role"] in ("COMPUTE","CENTRAL")):
        raise ValueError("APPROVED_PROJECT_ROOT_REQUIRED")
    def check():
        return (mounted(mount) and root.resolve(strict=True)==root and root.is_dir()
                and root.stat().st_dev==mount.stat().st_dev)
    try:
        mounted = verifier(mount, spec["volume_id"], role=spec["role"])
        available = check()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        available = False
    installed,ready,executions = worker_sample(spec)
    models = []
    if available and verify_files:
        for item in spec.get("models", []):
            files = []
            for name in item["files"]:
                try:
                    path = d.scoped_path(root, item["directory"]+"/"+name, source=True)
                    before = path.stat()
                    sha = d.file_sha(path)
                    after = path.stat()
                    if (before.st_size,before.st_mtime_ns,before.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino):
                        files.append({"path":name,"size_bytes":after.st_size,"sha256":sha})
                except (OSError,d.DirectError):
                    continue
            models.append({"model_id":item["model_id"],"version":item["version"],"layout":item["layout"],
                           "execution":executions.get((item["model_id"],item["version"]),"UNKNOWN"),"files":files})
    try:
        available = available and check()
        usage = shutil.disk_usage(root) if available else None
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        available,usage = False,None
    gpu,vram = gpu_sample()
    return {"project":spec["project"],"root":spec["root"],"volume_id":spec["volume_id"],
            "resources":{"gpu":gpu,"vram_bytes":vram,"worker":ready,"worker_installed":installed,
                         "mounted":available,"free_bytes":usage.free if usage else None,"total_bytes":usage.total if usage else None},
            "models":models if available else []}


def publish(config, bearer, *, verify_files=False):
    client = control_client(config, bearer)
    reports = config["direct_transfer"].get("registry_observations", [])
    if not reports:
        raise ValueError("REGISTRY_OBSERVATIONS_NOT_CONFIGURED")
    for scope in reports:
        client.request("POST", "/v2/direct-requests/registry/observe", observe(scope, verify_files=verify_files))
    return len(reports)
