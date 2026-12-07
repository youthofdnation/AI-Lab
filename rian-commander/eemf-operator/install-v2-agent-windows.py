#!/usr/bin/env python3
"""RIAN Commander V2 agent: one-time, owner-run, per-user install on a Windows PC (first target: 1Q).

Run it in the PC owner's own PowerShell on that PC: that local run is the explicit owner approval.
No administrator rights, listening port, firewall or Tailscale change, mail access, remote execution
or fleet compute work. Only the RIAN V2 folder and its own logon task are ever touched.

  python install-v2-agent-windows.py                                 # status: read-only, the default
  python install-v2-agent-windows.py prepare --device DESKTOP-1QGT8D6 --relay https://<server> --commit <40-hex>
  python install-v2-agent-windows.py install --device DESKTOP-1QGT8D6 --relay https://<server> --commit <40-hex>
  python install-v2-agent-windows.py uninstall                       # the logon task only; files and token stay

prepare (writes local files, starts nothing):
  1. this PC's name must be --device; Python 3.10+ with pythonw.exe (not the Microsoft Store alias)
  2. stop if a RIAN V2 job journal is pending, the agent is running, or an existing install belongs to
     another device or server
  3. take the agent files from the pinned commit on GitHub (or --source, a local folder) and accept
     them only if every SHA-256 matches the values pinned below
  4. agent.json with the minimal profile: storage.inventory and diag.wait, plus fleet.inventory only
     with --fleet-denylist (this PC's copy of the fleet denylist). Never exec.*, file.*, mail.*, agent
     updates, GPU, benchmark or regression kinds
  5. the device token is created here once (kept if it exists) and never printed: only its SHA-256,
     which the owner registers on the server
  6. limit the folder to the current user, then validate the new agent with its own `status`
install: prepare, then register and start the per-user logon task and wait for the first server contact.
Never stops or changes another task or process (SALPION, CCTV, AI runners, the Fleet agent).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

TASK_NAME = "RIAN Commander V2 Agent"  # the same per-user logon task as install-v2-agent.ps1 (EEM)
REPO = "youthofdnation/AI-Lab"
BASE_PATH = "rian-commander/eemf-operator"
# SHA-256 (LF text) of the reviewed agent files. Left out on purpose: rian_exec.py (remote execution)
# and youngmin_qlora_measure.py (GPU probe); this installer enables neither.
FILES = {
    "rian-v2-agent.py": "4a9852c7b85d819309662d3ba27cd3134bb12bf3a6567c3a552dc42a711cb3df",
    "rian_mail_index.py": "03c8607d195285ab050bca3093f522f336d5b55b26cc1f83058575d08c1f8878",
    "tenant-artifact-agent.py": "01934c2dd9d8be560aa43a16b812497d617ec666361c1c8ec37be41ec1e6eab9",
    "storage_inventory.py": "b6590d3f894523b91b1c7cb3b4019fc3880ecb395861f6adc66ca51c03ac3904",
    "rian_maintenance.py": "cebffa8f8ce5343941f1f99c068d7c75c9463e5a0e70145f475a355cfb92b668",
    "rian_fleet_tasks.py": "f53ac2bf742ab7eefd73cbbf9a08d169949b77baded47b779c6b202667bac0c0",
    "rian_ai_worker.py": "a59c82835ad73a9a86dcbe1170976af60cf7415d08e7c6079392f8863dd3fc15",
}
BASE_KINDS = ["storage.inventory", "diag.wait"]
FLEET_INVENTORY = "fleet.inventory"
# The EEM research agent (--profile research): its own folder, token and task next to the mail agent, research kinds
# only (the agent refuses to start with mail kinds and research kinds together). Files: the agent, the two modules it
# loads at start (mail index, artifact agent), the fleet helpers (GPU readings) and the research module. SHA-256 of the LF text, this commit.
RESEARCH_FILES = {
    "rian-v2-agent.py": "4a9852c7b85d819309662d3ba27cd3134bb12bf3a6567c3a552dc42a711cb3df",
    "rian_mail_index.py": "03c8607d195285ab050bca3093f522f336d5b55b26cc1f83058575d08c1f8878",
    "tenant-artifact-agent.py": "01934c2dd9d8be560aa43a16b812497d617ec666361c1c8ec37be41ec1e6eab9",
    "rian_fleet_tasks.py": "f53ac2bf742ab7eefd73cbbf9a08d169949b77baded47b779c6b202667bac0c0",
    "rian_research_tasks.py": "d85c47b0ca6a9a52b927bccd9177786eb1bcc7d1547de746fd89c6f4de838dc5",
}
RESEARCH_KINDS = ["research.inventory", "research.model_hash", "youngmin.r11"]
MODEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(:[a-z0-9][a-z0-9._-]{0,63})?")
PROFILES = {
    "agent": {"folder": "RIAN-Commander-V2", "task": "RIAN Commander V2 Agent", "files": FILES, "kinds": BASE_KINDS},
    "research": {"folder": "RIAN-Commander-V2-Research", "task": "RIAN Commander V2 Research Agent", "files": RESEARCH_FILES,
                 "kinds": RESEARCH_KINDS},
}
FOLDER = "RIAN-Commander-V2"


def use_profile(name):
    """Point the installer at one agent instance: the default (mail/inventory) agent or the separate research agent."""
    global TASK_NAME, FILES, BASE_KINDS, FOLDER
    p = PROFILES[name]
    TASK_NAME, FILES, BASE_KINDS, FOLDER = p["task"], p["files"], p["kinds"], p["folder"]
    return name
TOKEN = re.compile(r"[A-Za-z0-9_-]{40,256}")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,62}")
MAX_FILE = 1024 * 1024
WAIT_SECONDS = 90

# Scheduled-task commands. Values travel in environment variables, never inside the script text.
PS_QUERY = ("$t=Get-ScheduledTask -TaskName $env:RIAN_TASK_NAME -ErrorAction SilentlyContinue;"
            "if(-not $t){'null'}else{$a=@($t.Actions)[0];"
            "[pscustomobject]@{state=[string]$t.State;execute=[string]$a.Execute;arguments=[string]$a.Arguments}"
            "|ConvertTo-Json -Compress}")
PS_REGISTER = ("$a=New-ScheduledTaskAction -Execute $env:RIAN_PYTHONW -Argument $env:RIAN_TASK_ARGS -WorkingDirectory $env:RIAN_AGENT_DIR;"
               "$t=New-ScheduledTaskTrigger -AtLogOn -User $env:RIAN_TASK_USER;"
               "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable"
               " -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999"
               " -RestartInterval (New-TimeSpan -Minutes 1);"
               "$p=New-ScheduledTaskPrincipal -UserId $env:RIAN_TASK_USER -LogonType Interactive -RunLevel Limited;"
               "Register-ScheduledTask -TaskName $env:RIAN_TASK_NAME -Action $a -Trigger $t -Settings $s -Principal $p -Force|Out-Null")
PS_START = "Start-ScheduledTask -TaskName $env:RIAN_TASK_NAME"
PS_STOP = "Stop-ScheduledTask -TaskName $env:RIAN_TASK_NAME"
PS_REMOVE = "Stop-ScheduledTask -TaskName $env:RIAN_TASK_NAME -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName $env:RIAN_TASK_NAME -Confirm:$false"


class System:
    """Everything outside the RIAN folder: this PC's names, Python, folder permissions, the task, the network.
    Tests replace it."""

    def __init__(self, environ=None):
        self.env = dict(os.environ if environ is None else environ)

    def computer(self):
        return self.env.get("COMPUTERNAME", "")

    def account(self):
        return "%s\\%s" % (self.env.get("USERDOMAIN") or self.computer(), self.env.get("USERNAME", ""))

    def base(self):
        local = self.env.get("LOCALAPPDATA")
        if not local or not Path(local).is_absolute():
            raise RuntimeError("LOCALAPPDATA_NOT_SET")
        return Path(local) / FOLDER

    def pythonw(self):
        """The windowless Python the task runs: the base installation's, never the Store alias."""
        if sys.version_info < (3, 10):
            raise RuntimeError("PYTHON_3_10_OR_NEWER_REQUIRED")
        for candidate in (Path(sys.base_prefix) / "pythonw.exe", Path(sys.executable).resolve().with_name("pythonw.exe")):
            if "windowsapps" not in str(candidate).lower() and candidate.is_file():
                return candidate
        raise RuntimeError("PYTHONW_NOT_FOUND")

    def restrict(self, folder):
        """Current user only, no inherited access for other local accounts (as install-v2-agent.ps1)."""
        icacls = Path(self.env.get("SystemRoot", "C:\\Windows")) / "System32" / "icacls.exe"
        r = subprocess.run([str(icacls), str(folder), "/inheritance:r", "/grant:r", self.account() + ":(OI)(CI)F"],
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError("FOLDER_PERMISSIONS_NOT_SET")

    def powershell(self, script, values):
        exe = Path(self.env.get("SystemRoot", "C:\\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        text = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script
        r = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-EncodedCommand",
                            base64.b64encode(text.encode("utf-16-le")).decode("ascii")],
                           env={**self.env, **values}, capture_output=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError("SCHEDULED_TASK_COMMAND_FAILED")
        return r.stdout.decode("utf-8", "replace")

    def fetch(self, url):
        with urllib.request.urlopen(url, timeout=60) as reply:
            data = reply.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise RuntimeError("DOWNLOAD_TOO_LARGE")
        return data

    def run_status(self, agent_file, config):
        return subprocess.run([sys.executable, str(agent_file), "status", "--config", str(config)],
                              cwd=str(Path(agent_file).parent), capture_output=True, text=True, timeout=90)


def sha_bytes(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def atomic(path, data):
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def is_link(path):
    """A symlink or a junction (any reparse point) is never followed for the RIAN folders."""
    if Path(path).is_symlink():
        return True
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def folder(path):
    if is_link(path):
        raise RuntimeError("LINKED_FOLDER_DENIED")
    path.mkdir(parents=True, exist_ok=True)
    return path


def paths(base):
    return {"base": base, "agent": base / "agent", "config": base / "agent.json", "state": base / "state",
            "token": base / "device-token", "staging": base / "staging-install", "backups": base / "backups"}


def relay_origin(value):
    parsed = urlsplit(value) if isinstance(value, str) else None
    if (not parsed or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
        raise RuntimeError("HTTPS_RELAY_ORIGIN_REQUIRED")
    return "https://" + parsed.netloc.lower()


def norm_host(name):
    name = str(name).strip().lower().rstrip(".")
    while name.endswith(".local"):
        name = name[:-6]
    return name


def journals(pp):
    jobs = pp["state"] / "jobs"
    try:
        return sorted(p.name for p in jobs.iterdir() if p.is_dir())
    except OSError:
        return []


def read_json(path):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return None


def task(system, pp):
    """This PC's RIAN task: None when absent. `ours` is False when the name runs something else."""
    out = system.powershell(PS_QUERY, {"RIAN_TASK_NAME": TASK_NAME}).strip()
    t = json.loads(out.splitlines()[-1]) if out else None
    if not t:
        return None
    agent = str(pp["agent"] / "rian-v2-agent.py").lower()
    return {"state": t.get("state"), "ours": agent in str(t.get("arguments") or "").lower()}


def files_from(system, commit, source):
    out = {}
    for name, pinned in FILES.items():
        if source:
            p = Path(source) / name
            if is_link(p) or not p.is_file():
                raise RuntimeError("SOURCE_FILE_MISSING")
            data = p.read_bytes()
        else:
            data = system.fetch("https://raw.githubusercontent.com/%s/%s/%s/%s" % (REPO, commit, BASE_PATH, name))
        data = data.replace(b"\r\n", b"\n")
        if sha_bytes(data) != pinned:
            raise RuntimeError("PACKAGE_DIGEST_MISMATCH")
        compile(data, name, "exec")
        out[name] = data
    return out


def agent_status(system, agent_file, config):
    r = system.run_status(agent_file, config)
    lines = (r.stdout or "").strip().splitlines()
    if r.returncode != 0 or not lines:
        last = ((r.stderr or "").strip().splitlines() or [""])[-1]
        code = re.match(r"^(?:[A-Za-z_.]+\.)?([A-Z][A-Za-z]*(?:Error|Exception))\b|^([A-Z][A-Z0-9_]{2,60})$", last)
        raise RuntimeError("AGENT_STATUS_FAILED:" + ((code.group(1) or code.group(2)) if code else "UNKNOWN"))
    return json.loads(lines[-1])


def token_sha(pp, cfg):
    """SHA-256 of the device token for the server's principal list. The token itself never leaves this PC."""
    path = Path(cfg.get("token_file") or pp["token"])
    try:
        token = path.read_text("utf-8").strip()
    except OSError:
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest() if TOKEN.fullmatch(token) else None


def registration(device, digest, kinds):
    """What the owner adds on the server (RIAN_STAGE_PRINCIPALS_JSON, _DEVICES_JSON, _FLEET_POLICY_JSON). With a fleet
    policy the kinds live only in the fleet entry: a device entry with allowedKinds stops the server
    (FLEET_POLICY_OWNS_DEVICE_KINDS)."""
    tenant = "<same tenantId as the Mac>"
    if FOLDER == PROFILES["research"]["folder"]:
        return {"principal": {"id": "agent-research-" + device.lower(), "tenantId": tenant, "kind": "agent", "deviceId": device,
                              "tokenSha256": digest},
                "device": {"id": device, "tenantId": tenant},
                "fleet_device": {"id": device, "hostname": device, "role": "EEM restricted AI research (separate from the mail agent)",
                                 "status": "ACTIVE", "maxConcurrent": 1, "gpuSlots": 1, "ramReserveMiB": 8192,
                                 # youngmin.r11 is added by the server itself once RIAN_STAGE_EEM_RESEARCH_JSON pins the model
                                 "allowedKinds": [k for k in kinds if k != "youngmin.r11"], "dataClasses": ["synthetic"]},
                "eem_research": {"device": device, "model": "<the pinned model>", "model_sha256": None},
                "note": "remove this PC from that server's fleet denylist only for this research device entry"}
    return {"principal": {"id": "agent-" + device.lower(), "tenantId": tenant, "kind": "agent", "deviceId": device,
                          "tokenSha256": digest},
            "device": {"id": device, "tenantId": tenant},
            "fleet_device": {"id": device, "hostname": device, "role": "SALPION production PC: read-only checks only",
                             "status": "ACTIVE", "maxConcurrent": 1, "gpuSlots": 0, "ramReserveMiB": 16384,
                             "allowedKinds": kinds, "dataClasses": ["synthetic", "storage_metadata"]}}


def research_section(existing, model, model_sha256, models_dir, ollama_exe):
    """agent.json "research" for the research profile: the pinned model (name; SHA-256 once the hash job showed it)."""
    old = (existing or {}).get("research") or {}
    model = model or old.get("model")
    if not isinstance(model, str) or not MODEL.fullmatch(model):
        raise RuntimeError("RESEARCH_MODEL_REQUIRED")
    pin = model_sha256 if model_sha256 is not None else old.get("model_sha256")
    if pin is not None and not re.fullmatch(r"[0-9a-f]{64}", str(pin)):
        raise RuntimeError("INVALID_MODEL_SHA256")
    out = {"model": model, "model_sha256": pin}
    for key, value in (("models_dir", models_dir or old.get("models_dir")), ("ollama_exe", ollama_exe or old.get("ollama_exe"))):
        if value:
            if not Path(value).is_absolute():
                raise RuntimeError("RESEARCH_PATH_NOT_ABSOLUTE")
            out[key] = str(value)
    return out


def prepare(system, device, relay, commit=None, source=None, fleet_denylist=None, research=None):
    if not isinstance(device, str) or not DEVICE.fullmatch(device):
        raise RuntimeError("INVALID_DEVICE_ID")
    if (FOLDER == PROFILES["research"]["folder"]) != (research is not None):
        raise RuntimeError("RESEARCH_SETTINGS_ONLY_WITH_THE_RESEARCH_PROFILE")
    if research is not None and fleet_denylist is not None:
        raise RuntimeError("NO_FLEET_INVENTORY_ON_THE_RESEARCH_AGENT")
    if norm_host(system.computer()) != norm_host(device):
        raise RuntimeError("DEVICE_MISMATCH")
    relay = relay_origin(relay)
    if (commit is None) == (source is None) or (commit is not None and not re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise RuntimeError("COMMIT_OR_SOURCE_REQUIRED")
    denied = None
    if fleet_denylist is not None:
        denied = list(dict.fromkeys(h.strip() for h in fleet_denylist if h.strip()))
        if not denied or not all(HOST.fullmatch(h) for h in denied):
            raise RuntimeError("INVALID_FLEET_DENYLIST")
        if norm_host(device) in {norm_host(h) for h in denied}:
            raise RuntimeError("THIS_PC_IS_ON_THE_FLEET_DENYLIST")
    system.pythonw()
    pp = paths(system.base())
    for key in ("base", "agent", "state"):
        if is_link(pp[key]):
            raise RuntimeError("LINKED_FOLDER_DENIED")
    pending = journals(pp)
    if pending:
        raise RuntimeError("ACTIVE_JOB_JOURNAL_PRESENT_RETRY_WHEN_IDLE")
    current = task(system, pp)
    if current and not current["ours"]:
        raise RuntimeError("TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM")
    if current and current["state"] == "Running":
        raise RuntimeError("AGENT_RUNNING_USE_INSTALL")
    existing = read_json(pp["config"]) if pp["config"].is_file() else None
    if pp["config"].exists() and not isinstance(existing, dict):
        raise RuntimeError("EXISTING_CONFIG_INVALID")
    if existing and (existing.get("device_id") != device or existing.get("relay_url") != relay):
        raise RuntimeError("EXISTING_AGENT_IDENTITY_MISMATCH")
    if existing and not isinstance(existing.get("token_file"), str):
        raise RuntimeError("EXISTING_CONFIG_TOKEN_NOT_A_FILE")
    data = files_from(system, commit, source)
    kinds = BASE_KINDS + ([FLEET_INVENTORY] if denied else [])
    if existing:
        # An earlier install: keep every setting and kind, add only what this profile lists.
        cfg = {**existing, "allowed_kinds": list(dict.fromkeys([*existing.get("allowed_kinds", []), *kinds]))}
        if denied and not (existing.get("fleet") or {}).get("denied_hosts"):
            cfg["fleet"] = {**(existing.get("fleet") or {}), "denied_hosts": denied}
    else:
        cfg = {"relay_url": relay, "device_id": device, "state_dir": str(pp["state"]), "token_file": str(pp["token"]),
               "allowed_kinds": kinds, "poll_seconds": 5, **({"fleet": {"denied_hosts": denied}} if denied else {})}
    if research is not None:
        cfg["research"] = research_section(existing, **research)
        if not research_section(existing, **research)["model_sha256"]:
            # Inventory and hashing first; R11 only once the model's SHA-256 is pinned (run prepare again with it).
            cfg["allowed_kinds"] = [k for k in cfg["allowed_kinds"] if k != "youngmin.r11"]
    config_bytes = json.dumps(cfg, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8")

    folder(pp["base"])
    system.restrict(pp["base"])  # before anything private is written into it
    for key in ("agent", "state"):
        folder(pp[key])
    staging = folder(pp["staging"])
    try:
        for name, blob in data.items():
            atomic(staging / name, blob)
        atomic(staging / "agent.json", config_bytes)
        staged = agent_status(system, staging / "rian-v2-agent.py", staging / "agent.json")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    if sorted(staged.get("allowed_kinds") or []) != sorted(cfg["allowed_kinds"]):
        raise RuntimeError("STAGED_AGENT_VALIDATION_FAILED")
    created = False
    if Path(cfg["token_file"]) == pp["token"] and not pp["token"].exists():
        atomic(pp["token"], secrets.token_urlsafe(48).encode("ascii"))
        created = True
    digest = token_sha(pp, cfg)
    if not digest:
        raise RuntimeError("DEVICE_TOKEN_FILE_INVALID")
    before = {n: sha_bytes((pp["agent"] / n).read_bytes()) for n in FILES if (pp["agent"] / n).is_file()}
    changed = sorted(n for n in FILES if before.get(n) != FILES[n])
    backup = None
    if before and (changed or existing != cfg):
        backup = folder(pp["backups"] / ("install-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
        for name in before:
            atomic(backup / name, (pp["agent"] / name).read_bytes())
        if pp["config"].is_file():
            atomic(backup / "agent.json", pp["config"].read_bytes())
    for name in changed:
        atomic(pp["agent"] / name, data[name])
    atomic(pp["config"], config_bytes)
    return {"prepared": True, "device": device, "allowed_kinds": cfg["allowed_kinds"], "files_written": changed,
            "token_created": created, "token_sha256": digest, "backup": backup.name if backup else None,
            "task_started": False, "register_on_server": registration(device, digest, cfg["allowed_kinds"])}


def wait_online(pp, since, clock=time.time, sleep=time.sleep, seconds=None):
    deadline = clock() + (WAIT_SECONDS if seconds is None else seconds)
    while clock() < deadline:
        m = pp["state"] / "maintenance"
        st, on = read_json(m / "agent-started.json") or {}, read_json(m / "agent-online.json") or {}
        if (st.get("at", 0) >= since and st.get("agent_sha256") == FILES["rian-v2-agent.py"]
                and on.get("pid") == st.get("pid") and on.get("at", 0) >= st.get("at", 0)):
            return {"started_after_seconds": round(st["at"] - since, 1), "server_contact_after_seconds": round(on["at"] - since, 1)}
        sleep(2)
    return None


def install(system, device, relay, commit=None, source=None, fleet_denylist=None, clock=time.time, sleep=time.sleep, research=None):
    pp = paths(system.base())
    if journals(pp):
        raise RuntimeError("ACTIVE_JOB_JOURNAL_PRESENT_RETRY_WHEN_IDLE")
    current = task(system, pp)
    if current and not current["ours"]:
        raise RuntimeError("TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM")
    values = {"RIAN_TASK_NAME": TASK_NAME}
    stopped = bool(current and current["state"] == "Running")
    try:
        if stopped:
            # Only this agent's own task; its detached job runners are idle (no journal above).
            system.powershell(PS_STOP, values)
            deadline = clock() + 30
            while (task(system, pp) or {}).get("state") == "Running":
                if clock() >= deadline:
                    raise RuntimeError("AGENT_DID_NOT_STOP")
                sleep(1)
        prepared = prepare(system, device, relay, commit, source, fleet_denylist, research)
    except Exception:
        if stopped:
            system.powershell(PS_START, values)  # the earlier agent keeps running unchanged
        raise
    pythonw = system.pythonw()
    system.powershell(PS_REGISTER, {**values, "RIAN_TASK_USER": system.account(), "RIAN_PYTHONW": str(pythonw),
                                    "RIAN_AGENT_DIR": str(pp["agent"]),
                                    "RIAN_TASK_ARGS": '"%s" run --config "%s"' % (pp["agent"] / "rian-v2-agent.py", pp["config"])})
    registered = task(system, pp)
    if not registered or not registered["ours"]:
        raise RuntimeError("TASK_NOT_REGISTERED")
    since = clock()
    system.powershell(PS_START, values)
    contact = wait_online(pp, since, clock, sleep)
    return {**prepared, "task_started": True, "task": TASK_NAME, "server_contact": contact is not None, "reconnected": contact,
            **({} if contact else {"next": "register token_sha256 on the server, then run status again"})}


def uninstall(system):
    pp = paths(system.base())
    if journals(pp):
        raise RuntimeError("ACTIVE_JOB_JOURNAL_PRESENT_DO_NOT_STOP")
    current = task(system, pp)
    if current and not current["ours"]:
        raise RuntimeError("TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM")
    if current:
        system.powershell(PS_REMOVE, {"RIAN_TASK_NAME": TASK_NAME})
    # Never deletes the token, config, journal, backups or agent files.
    return {"uninstalled": True, "task_removed": bool(current), "local_data_preserved": True}


def status(system, clock=time.time):
    """Read-only: changes nothing, prints no path and no token."""
    out = {"platform": sys.platform, "computer": system.computer(), "python": "%d.%d.%d" % sys.version_info[:3]}
    try:
        system.pythonw()
        out["pythonw"] = True
    except RuntimeError as err:
        out["pythonw"] = str(err)
    pp = paths(system.base())
    out["files"] = {n: ("missing" if not (pp["agent"] / n).is_file() else
                        "pinned" if sha_bytes((pp["agent"] / n).read_bytes()) == h else "differs") for n, h in FILES.items()}
    cfg = read_json(pp["config"]) if pp["config"].is_file() else None
    if isinstance(cfg, dict):
        out["config"] = {"device": cfg.get("device_id"), "relay_host": urlsplit(str(cfg.get("relay_url", ""))).hostname,
                         "allowed_kinds": cfg.get("allowed_kinds")}
        out["token_sha256"] = token_sha(pp, cfg)
    else:
        out["config"] = None
    try:
        out["task"] = task(system, pp) or "NOT_REGISTERED"
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as err:
        out["task"] = str(err) if isinstance(err, RuntimeError) else "TASK_QUERY_FAILED"
    online = read_json(pp["state"] / "maintenance" / "agent-online.json") or {}
    out["server_contact_age_seconds"] = round(clock() - online["at"], 1) if isinstance(online.get("at"), (int, float)) else None
    out["journal_jobs"] = len(journals(pp))
    return out


def main(argv=None, system=None):
    parser = argparse.ArgumentParser(description="RIAN Commander V2 agent installer for one Windows PC (owner-run)")
    parser.add_argument("action", nargs="?", default="status", choices=["status", "prepare", "install", "uninstall"])
    parser.add_argument("--device", help="this PC's name, e.g. DESKTOP-1QGT8D6")
    parser.add_argument("--relay", help="https origin of the RIAN Commander V2 server")
    parser.add_argument("--commit", help="40-hex commit the pinned files are downloaded from")
    parser.add_argument("--source", help="local folder with the same files instead of a download (still SHA-256 checked)")
    parser.add_argument("--fleet-denylist", help="comma-separated copy of the server's fleet denylist; adds fleet.inventory")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="agent",
                        help="agent (default) or research: the separate EEM research agent (own folder, token and task)")
    parser.add_argument("--model", help="research: the pinned Ollama model, e.g. gemma3:4b-it-qat")
    parser.add_argument("--model-sha256", help="research: the model's SHA-256 (manifest digest) once research.model_hash showed it")
    parser.add_argument("--models-dir", help="research: the Ollama models folder if not %%USERPROFILE%%\\.ollama\\models")
    parser.add_argument("--ollama-exe", help="research: ollama.exe if not in the default place")
    args = parser.parse_args(argv)
    use_profile(args.profile)
    research = ({"model": args.model, "model_sha256": args.model_sha256, "models_dir": args.models_dir, "ollama_exe": args.ollama_exe}
                if args.profile == "research" else None)
    try:
        if system is None:
            if sys.platform != "win32":
                raise RuntimeError("WINDOWS_ONLY")
            system = System()
        if args.action == "status":
            result = status(system)
        elif args.action == "uninstall":
            result = uninstall(system)
        else:
            denylist = args.fleet_denylist.split(",") if args.fleet_denylist is not None else None
            if args.action == "prepare":
                result = prepare(system, args.device, args.relay, args.commit, args.source, denylist, research)
            else:
                result = install(system, args.device, args.relay, args.commit, args.source, denylist, research=research)
        print(json.dumps({"ok": True, **result}, ensure_ascii=True, sort_keys=True, indent=1))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        # Error code only: never a path, a token or configuration content.
        code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__.upper()
        print(json.dumps({"ok": False, "error": code if re.fullmatch(r"[A-Z][A-Z0-9_:]{2,100}", code) else "INSTALL_FAILED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
