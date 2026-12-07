"""RIAN Commander V2 self-maintenance of this PC's own agent: status, health, pinned updates, rollback.

The server only names a pinned release (repository, 40-hex commit, agent file names with SHA-256,
job kinds to add) or an update id. Everything else is fixed here: which files may be replaced,
where they are downloaded from, how only this agent restarts and how the previous version comes back.
No argv, shell string, path or URL is accepted from the server.

agent.update.apply runs inside the job's detached runner, which keeps going while the agent restarts:
  device and account -> current hashes -> no other running job -> back up files and config ->
  download release files -> verify SHA-256 -> keep the config, add only the release's kinds ->
  validate the staged agent with its own `status` -> swap files -> restart only this agent ->
  wait until the new agent has started and reached the server -> health check.
Any failure after the swap restores the backup and restarts the previous agent.
Never touches the device token, mail index, job journal, other launchd jobs or other processes.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

AGENT_FILES = ("rian-v2-agent.py", "rian_maintenance.py", "rian_exec.py", "rian_mail_index.py", "tenant-artifact-agent.py",
               "storage_inventory.py", "rian_fleet_tasks.py", "rian_ai_worker.py", "youngmin_qlora_measure.py")
MAINT_KINDS = frozenset({"agent.status", "agent.health", "agent.update.check", "agent.update.plan",
                         "agent.update.apply", "agent.update.status", "agent.update.rollback"})
RELEASE_KINDS = frozenset({"agent.update.check", "agent.update.plan", "agent.update.apply"})
UPDATE_ID_KINDS = frozenset({"agent.update.status", "agent.update.rollback"})
RELEASE_KEYS = frozenset({"id", "device", "platform", "repo", "commit", "base_path", "files", "add_kinds"})
# Optional: the PC's local remote-execution policy (agent.json "exec"), required with exec.*/file.* kinds.
POLICY_KEYS = frozenset({"roots", "shells", "max_timeout_seconds", "allow_stdin", "max_parallel"})
PLATFORM_SHELLS = {"darwin": ("zsh", "bash", "sh"), "win32": ("powershell", "cmd"), "linux": ("bash", "sh", "zsh")}
BROAD_EXACT = {"posix": ("/", "/users", "/volumes", "/opt", "/home"), "win32": ("c:\\users",)}
SYSTEM_UNDER = {"posix": ("/system", "/library", "/applications", "/usr", "/bin", "/sbin", "/etc", "/private", "/var", "/dev", "/cores",
                          "/proc", "/sys", "/boot", "/root"),
                "win32": ("c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata")}
# One level below these is a whole home folder (keys, keychains, browser profiles) or a whole volume.
ONE_BELOW = {"posix": ("/users", "/home", "/volumes"), "win32": ("c:\\users",)}


def root_too_broad(root, platform):
    """Same rule as the server and rian_exec (exec-policy-cases.json "roots"): no disk, system folder,
    all-users folder, whole home folder or whole volume as a root."""
    family = "win32" if platform == "win32" else "posix"
    sep = "\\" if family == "win32" else "/"
    r = re.sub(r"[\\/]+" if family == "win32" else r"/+", lambda m: sep, root).rstrip(sep).lower()
    if not r or (family == "win32" and re.fullmatch(r"[a-z]:", r)):
        return True
    return (r in BROAD_EXACT[family] or any(r == s or r.startswith(s + sep) for s in SYSTEM_UNDER[family])
            or any(r.startswith(s + sep) and sep not in r[len(s) + 1:] for s in ONE_BELOW[family]))


# A root may name a work folder under the agent user's home ("~/rian-exec-test", macOS and Linux only): the owner
# does not need the account name, and the apply step creates that one folder (empty, private) if it is missing.
HOME_ROOT = re.compile(r"~/(?!\.\.?(?:/|$))[^/\0\r\n]+(?:/[^/\0\r\n]+)*/?")


def expand_root(root):
    return os.path.join(os.path.expanduser("~"), root[2:].rstrip("/")) if root.startswith("~/") else root


def expanded_policy(policy):
    """The policy as the agent stores and enforces it: every root an absolute path."""
    return {**policy, "roots": [expand_root(r) for r in policy["roots"]]}


def validate_exec_policy(policy, platform):
    if not isinstance(policy, dict) or set(policy) != POLICY_KEYS or platform not in PLATFORM_SHELLS:
        raise MaintenanceError("INVALID_EXEC_POLICY")
    roots, shells = policy["roots"], policy["shells"]
    absolute = re.compile(r"[A-Za-z]:[\\/]" if platform == "win32" else r"/")
    if (not isinstance(roots, list) or not 1 <= len(roots) <= 16 or len(set(roots)) != len(roots) or
            any(not isinstance(r, str) or len(r) > 1024 or any(c in r for c in "\0\r\n")
                or not (absolute.match(r) or (platform != "win32" and HOME_ROOT.fullmatch(r)))
                or re.search(r"(^|[\\/])\.\.?([\\/]|$)", r) for r in roots)):
        raise MaintenanceError("INVALID_EXEC_POLICY")
    if any(root_too_broad(r, platform) for r in roots):
        raise MaintenanceError("EXEC_POLICY_ROOT_TOO_BROAD")
    for key, lo, hi in (("max_timeout_seconds", 1, 43200), ("max_parallel", 1, 16)):
        v = policy[key]
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise MaintenanceError("INVALID_EXEC_POLICY")
    if (not isinstance(shells, list) or not shells or len(set(shells)) != len(shells)
            or any(s not in PLATFORM_SHELLS[platform] for s in shells) or not isinstance(policy["allow_stdin"], bool)):
        raise MaintenanceError("INVALID_EXEC_POLICY")
    return policy
DEFAULT_REPO = "youthofdnation/AI-Lab"
DEFAULT_BASE = "rian-commander/eemf-operator"
LABEL = "company.rian.commander.v2.agent"
MAX_FILE = 1024 * 1024
RECONNECT_SECONDS = 150
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class MaintenanceError(Exception):
    pass


# ------------------------------------------------------------------ small helpers
def sha_bytes(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def sha_file(path):
    return sha_bytes(Path(path).read_bytes())


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
            os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def private_dir(path):
    path = Path(path)
    if path.is_symlink():
        raise MaintenanceError("SYMLINK_DIRECTORY_DENIED")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path


def read_json(path):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return None


def _norm_host(name):
    name = str(name).strip().lower().rstrip(".")
    while name.endswith(".local"):
        name = name[:-6]
    return name


def maint_dir(cfg):
    return Path(cfg["state_dir"]) / "maintenance"


def write_marker(cfg, name, value):
    atomic_write(private_dir(maint_dir(cfg)) / (name + ".json"), json.dumps(value).encode("utf-8"))


def read_marker(cfg, name):
    return read_json(maint_dir(cfg) / (name + ".json"))


def installed_files(agent_dir):
    out = {}
    for name in AGENT_FILES:
        path = Path(agent_dir) / name
        if path.is_symlink():
            raise MaintenanceError("SYMLINK_AGENT_FILE_DENIED")
        if path.is_file():
            out[name] = sha_file(path)
    return out


def other_jobs(cfg, own_job_id):
    jobs = Path(cfg["state_dir"]) / "jobs"
    return sorted(p.name for p in jobs.iterdir() if p.is_dir() and p.name != own_job_id) if jobs.exists() else []


# ------------------------------------------------------------------ this agent's service only
def restart_target():
    if sys.platform == "darwin":
        return "launchd:" + LABEL
    return "unsupported:" + sys.platform


def service_state():
    if sys.platform != "darwin":
        return {"manager": "unsupported"}
    try:
        r = subprocess.run(["launchctl", "print", "gui/%d/%s" % (os.getuid(), LABEL)], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return {"manager": "launchd", "error": "SERVICE_QUERY_FAILED"}
    if r.returncode != 0:
        return {"manager": "launchd", "loaded": False}
    state = re.search(r"^\s*state = (\S+)", r.stdout, re.M)
    pid = re.search(r"^\s*pid = (\d+)", r.stdout, re.M)
    return {"manager": "launchd", "loaded": True, "state": state.group(1) if state else None,
            "pid": int(pid.group(1)) if pid else None}


def restart_service():
    """Restart only this agent's own LaunchAgent. Runners and workers live in their own sessions."""
    if sys.platform != "darwin":
        # A scheduled-task restart may end this runner with it: not supported until verified on Windows.
        raise MaintenanceError("RESTART_NOT_SUPPORTED_ON_THIS_PLATFORM")
    subprocess.run(["launchctl", "kickstart", "-k", "gui/%d/%s" % (os.getuid(), LABEL)],
                   check=True, capture_output=True, timeout=30)


def fetch_url(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as reply:
            return reply.read(MAX_FILE + 1)
    except OSError:
        if sys.platform != "darwin" or not Path("/usr/bin/curl").exists():
            raise
        # python.org builds on macOS may lack root certificates; curl uses the system store.
        return subprocess.run(["/usr/bin/curl", "-fsSL", "--max-time", "30", "--max-filesize", str(MAX_FILE), url],
                              check=True, capture_output=True, timeout=45).stdout


# ------------------------------------------------------------------ validation
def validate_release(release, cfg):
    if not isinstance(release, dict) or set(release) - {"exec_policy"} != RELEASE_KEYS:
        raise MaintenanceError("INVALID_RELEASE")
    if not isinstance(release["id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{2,63}", release["id"]):
        raise MaintenanceError("INVALID_RELEASE")
    if release["device"] != cfg["device_id"]:
        raise MaintenanceError("RELEASE_DEVICE_MISMATCH")
    if release["platform"] != sys.platform:
        raise MaintenanceError("RELEASE_PLATFORM_MISMATCH")
    m = cfg.get("maintenance") or {}
    if release["repo"] != m.get("repo", DEFAULT_REPO) or release["base_path"] != m.get("base_path", DEFAULT_BASE):
        raise MaintenanceError("RELEASE_SOURCE_NOT_ALLOWED")
    if not isinstance(release["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", release["commit"]):
        raise MaintenanceError("INVALID_RELEASE")
    files = release["files"]
    if (not isinstance(files, dict) or not 1 <= len(files) <= len(AGENT_FILES) or
            any(n not in AGENT_FILES or not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h) for n, h in files.items())):
        raise MaintenanceError("RELEASE_FILES_NOT_ALLOWED")
    kinds = release["add_kinds"]
    if (not isinstance(kinds, list) or len(kinds) > 32 or len(set(kinds)) != len(kinds) or
            any(not isinstance(k, str) or not re.fullmatch(r"[a-z][a-z0-9_.]{2,63}", k) for k in kinds)):
        raise MaintenanceError("INVALID_RELEASE")
    if any(k.startswith(("exec.", "file.")) for k in kinds) and "exec_policy" not in release:
        raise MaintenanceError("EXEC_POLICY_REQUIRED_FOR_EXEC_KINDS")
    if "exec_policy" in release:
        validate_exec_policy(release["exec_policy"], release["platform"])
    return release


def validate_params(kind, params, cfg):
    if kind not in MAINT_KINDS or not isinstance(params, dict):
        raise MaintenanceError("INVALID_PARAMS")
    if kind in RELEASE_KINDS:
        if set(params) != {"release"}:
            raise MaintenanceError("INVALID_PARAMS")
        validate_release(params["release"], cfg)
    elif kind in UPDATE_ID_KINDS:
        if set(params) != {"update_id"} or not isinstance(params["update_id"], str) or not UUID.fullmatch(params["update_id"]):
            raise MaintenanceError("INVALID_PARAMS")
    elif params:
        raise MaintenanceError("INVALID_PARAMS")


# ------------------------------------------------------------------ read-only reports
def agent_status(cfg, agent_file, known_kinds, version=None):
    agent_dir = Path(agent_file).parent
    updates = []
    for path in sorted((maint_dir(cfg) / "updates").glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:10]:
        j = read_json(path) or {}
        updates.append({k: j.get(k) for k in ("update_id", "kind", "release", "state", "started_at", "finished_at", "error")})
    return {"ok": True, "device": cfg["device_id"], "version": version, "platform": sys.platform,
            "python": "%d.%d.%d" % sys.version_info[:3], "agent_sha256": sha_file(agent_file), "files": installed_files(agent_dir), "known_kinds": sorted(known_kinds),
            "allowed_kinds": sorted(cfg["allowed_kinds"]), "exec": cfg.get("exec"), "service": service_state(), "restart_target": restart_target(),
            "started": read_marker(cfg, "agent-started"), "online": read_marker(cfg, "agent-online"), "updates": updates}


def run_status(agent_file, config_path, timeout=60):
    """The agent's own offline `status`: config, known kinds and imports of every shipped module."""
    r = subprocess.run([sys.executable, str(agent_file), "status", "--config", str(config_path)],
                       cwd=str(Path(agent_file).parent), capture_output=True, text=True, timeout=timeout)
    lines = r.stdout.strip().splitlines()
    if r.returncode != 0 or not lines:
        # Error class or code only: a traceback line may carry a local path.
        last = ((r.stderr or "").strip().splitlines() or [""])[-1]
        code = re.match(r"^(?:[A-Za-z_.]+\.)?([A-Z][A-Za-z]*(?:Error|Exception))\b|^([A-Z][A-Z0-9_]{2,60})$", last)
        return {"ok": False, "error": (code.group(1) or code.group(2)) if code else "STATUS_FAILED"}
    out = json.loads(lines[-1])
    return {"ok": True, "allowed_kinds": out.get("allowed_kinds"), "journal_jobs": len(out.get("journal_jobs") or []),
            "mail_index": out.get("mail_index")}


def agent_health(cfg, agent_file, config_path, own_job_id=None, clock=time.time):
    online = read_marker(cfg, "agent-online") or {}
    age = clock() - online["at"] if isinstance(online.get("at"), (int, float)) else None
    checks = {"status": run_status(agent_file, config_path), "service": service_state(),
              "server_contact_age_seconds": round(age, 1) if age is not None else None,
              "storage_collector": (Path(agent_file).parent / "storage_inventory.py").is_file(),
              "other_jobs": len(other_jobs(cfg, own_job_id))}
    ok = checks["status"]["ok"] and age is not None and age < 120
    return {"ok": ok, "device": cfg["device_id"], "agent_sha256": sha_file(agent_file), "checks": checks}


def compare(agent_dir, release, cfg):
    installed = installed_files(agent_dir)
    files = release["files"]
    return {"same": sorted(n for n, h in files.items() if installed.get(n) == h),
            "changed": sorted(n for n, h in files.items() if n in installed and installed[n] != h),
            "missing": sorted(n for n in files if n not in installed),
            "kinds_to_add": [k for k in release["add_kinds"] if k not in cfg["allowed_kinds"]],
            "policy_change": "exec_policy" in release and expanded_policy(release["exec_policy"]) != cfg.get("exec"),
            "installed": installed}


def _pending(c):
    return bool(c["changed"] or c["missing"] or c["kinds_to_add"] or c["policy_change"])


def update_check(cfg, agent_file, release):
    c = compare(Path(agent_file).parent, release, cfg)
    return {"ok": True, "release": release["id"], "commit": release["commit"],
            "up_to_date": not _pending(c),
            "files": {k: c[k] for k in ("same", "changed", "missing")}, "kinds_to_add": c["kinds_to_add"],
            "installed": c["installed"], "target": release["files"],
            **({"exec_policy": {"current": cfg.get("exec"), "target": expanded_policy(release["exec_policy"]), "changes": c["policy_change"]}}
               if "exec_policy" in release else {})}


def update_plan(cfg, agent_file, release, own_job_id=None):
    out = update_check(cfg, agent_file, release)
    out.update({"restart": restart_target(), "restart_supported": sys.platform == "darwin",
                "other_jobs_running": len(other_jobs(cfg, own_job_id)),
                "steps": ["verify device and account", "record current hashes", "require no other running job",
                          "back up agent files and agent.json", "download release files from the pinned commit",
                          "verify every SHA-256",
                          "keep agent.json, add only the listed kinds and set the local exec policy if the release carries one",
                          "validate the staged agent with its own status", "swap files", "restart only this agent",
                          "wait for the new agent to start and reach the server", "health check",
                          "restore the backup and restart on any failure"],
                "preserved": ["device token file", "all other agent.json settings", "mail index", "job journal",
                              "other launchd jobs and processes (SALPION worker, Ollama, MLX, training)"]})
    return out


# ------------------------------------------------------------------ updates
class Journal:
    def __init__(self, cfg, update_id, kind, release_id):
        self.path = private_dir(maint_dir(cfg) / "updates") / (update_id + ".json")
        self.data = {"update_id": update_id, "kind": kind, "release": release_id, "state": "RUNNING",
                     "started_at": int(time.time()), "steps": []}
        self.save()

    def step(self, name, **fields):
        self.data["steps"].append({"step": name, "at": int(time.time()), **fields})
        self.save()

    def finish(self, state, **fields):
        self.data.update(state=state, finished_at=int(time.time()), **fields)
        self.save()

    def save(self):
        atomic_write(self.path, json.dumps(self.data, ensure_ascii=True).encode("utf-8"))


def assert_device(cfg, agent_dir):
    if _norm_host(socket.gethostname()) != _norm_host(cfg["device_id"]):
        raise MaintenanceError("DEVICE_MISMATCH")
    if os.name != "nt" and Path(agent_dir).stat().st_uid != os.getuid():
        raise MaintenanceError("ACCOUNT_MISMATCH")


def wait_for_agent(cfg, since, expected_sha, old_pid, clock, sleep, timeout=RECONNECT_SECONDS):
    """The restarted agent writes agent-started at start and agent-online after each server contact."""
    deadline = clock() + timeout
    while clock() < deadline:
        st = read_marker(cfg, "agent-started") or {}
        on = read_marker(cfg, "agent-online") or {}
        if (st.get("pid") not in (None, old_pid) and st.get("at", 0) >= since and st.get("agent_sha256") == expected_sha
                and on.get("pid") == st.get("pid") and on.get("at", 0) >= st.get("at", 0)):
            return {"pid": st["pid"], "started_after_seconds": round(st["at"] - since, 1),
                    "server_contact_after_seconds": round(on["at"] - since, 1)}
        sleep(2)
    raise MaintenanceError("AGENT_DID_NOT_RECONNECT")


def _swap(agent_dir, config_path, files, config_bytes):
    for name, data in files.items():
        target = Path(agent_dir) / name
        atomic_write(target, data, mode=0o600)
    atomic_write(config_path, config_bytes, mode=0o600)


def _restore(agent_dir, config_path, backup, added):
    for name in added:
        (Path(agent_dir) / name).unlink(missing_ok=True)
    for path in sorted(backup.iterdir()):
        if path.name in AGENT_FILES:
            atomic_write(Path(agent_dir) / path.name, path.read_bytes(), mode=0o600)
    atomic_write(config_path, (backup / "agent.json").read_bytes(), mode=0o600)


def _backup(cfg, update_id, agent_dir, config_path, journal):
    backup = private_dir(maint_dir(cfg) / "backups" / update_id)
    hashes = {}
    for name in AGENT_FILES:
        src = Path(agent_dir) / name
        if src.is_file():
            atomic_write(backup / name, src.read_bytes())
            hashes[name] = sha_file(src)
    atomic_write(backup / "agent.json", Path(config_path).read_bytes())
    atomic_write(backup / "manifest.json", json.dumps({"files": hashes, "config_sha256": sha_file(config_path)}).encode("utf-8"))
    journal.step("backup", files=len(hashes))
    return backup, hashes


def _replace_and_restart(cfg, agent_dir, config_path, files, config_bytes, backup, added, expected_sha, journal,
                         service, clock, sleep):
    """Swap, restart only this agent, wait for it, check health; on failure restore and restart."""
    agent_file = Path(agent_dir) / "rian-v2-agent.py"
    old_pid = (read_marker(cfg, "agent-started") or {}).get("pid")
    try:
        _swap(agent_dir, config_path, files, config_bytes)
        journal.step("swapped", files=sorted(files))
        since = clock()
        service["restart"]()
        journal.step("restart_requested", target=restart_target())
        joined = wait_for_agent(cfg, since, expected_sha, old_pid, clock, sleep)
        journal.step("reconnected", **joined)
        health = run_status(agent_file, config_path)
        if not health["ok"]:
            raise MaintenanceError("HEALTH_CHECK_FAILED")
        journal.step("health", ok=True)
        return joined, health
    except Exception as err:  # noqa: BLE001 - restore whatever happened
        code = str(err) if isinstance(err, MaintenanceError) else "RUNNER_" + type(err).__name__.upper()
        journal.step("restoring", error=code)
        restored = False
        try:
            previous = (read_marker(cfg, "agent-started") or {}).get("pid")
            _restore(agent_dir, config_path, backup, added)
            since = clock()
            service["restart"]()
            wait_for_agent(cfg, since, sha_file(backup / "rian-v2-agent.py") if (backup / "rian-v2-agent.py").exists() else None,
                           previous, clock, sleep)
            restored = True
        except Exception:  # noqa: BLE001 - reported below
            pass
        journal.finish("ROLLED_BACK" if restored else "ROLLBACK_FAILED", error=code)
        raise MaintenanceError(code + ("_ROLLED_BACK" if restored else "_ROLLBACK_FAILED")) from None


def update_apply(cfg, config_path, agent_file, release, job_id, progress=lambda **k: None,
                 service=None, fetch=fetch_url, clock=time.time, sleep=time.sleep):
    service = service or {"restart": restart_service}
    agent_dir = Path(agent_file).parent
    journal = Journal(cfg, job_id, "agent.update.apply", release["id"])
    try:
        progress(stage="verify", percent=5)
        assert_device(cfg, agent_dir)
        validate_release(release, cfg)
        if sys.platform != "darwin" and service.get("restart") is restart_service:
            raise MaintenanceError("RESTART_NOT_SUPPORTED_ON_THIS_PLATFORM")
        c = compare(agent_dir, release, cfg)
        journal.step("current", files=c["installed"])
        if other_jobs(cfg, job_id):
            raise MaintenanceError("OTHER_JOBS_RUNNING")
        policy = expanded_policy(release["exec_policy"]) if "exec_policy" in release else None
        if policy:
            roots = policy["roots"]
            for given, root in zip(release["exec_policy"]["roots"], roots):
                # Only a folder named under the home folder is created, and only that folder (its parent must exist).
                if given.startswith("~/") and not os.path.lexists(root) and os.path.isdir(os.path.dirname(root)):
                    os.mkdir(root, 0o700)
                    journal.step("root_created", root=root)
            if not all(os.path.isdir(r) for r in roots):
                raise MaintenanceError("EXEC_POLICY_ROOT_NOT_FOUND")  # a mistyped root must not become the scope
            if any(root_too_broad(os.path.realpath(r), release["platform"]) for r in roots):
                raise MaintenanceError("EXEC_POLICY_ROOT_TOO_BROAD")  # a link (/Volumes/Macintosh HD -> /) must not widen a root
        if not _pending(c):
            journal.finish("UP_TO_DATE")
            return {"ok": True, "update_id": job_id, "release": release["id"], "up_to_date": True}
        progress(stage="download", percent=20)
        files = {}
        for name in c["changed"] + c["missing"]:
            url = "https://raw.githubusercontent.com/%s/%s/%s/%s" % (release["repo"], release["commit"], release["base_path"], name)
            data = fetch(url)
            if len(data) > MAX_FILE or sha_bytes(data) != release["files"][name]:
                raise MaintenanceError("PACKAGE_DIGEST_MISMATCH")
            compile(data, name, "exec")
            files[name] = data
        journal.step("downloaded", files=sorted(files))
        cfg_now = json.loads(Path(config_path).read_text("utf-8"))
        new_cfg = {**cfg_now, "allowed_kinds": list(dict.fromkeys([*cfg_now["allowed_kinds"], *release["add_kinds"]]))}
        if "exec_policy" in release:
            # The owner approved this exact policy with the release; the staged agent checks it below.
            new_cfg["exec"] = policy
        config_bytes = json.dumps(new_cfg, ensure_ascii=False, sort_keys=True).encode("utf-8")
        progress(stage="validate", percent=40)
        staging = maint_dir(cfg) / "staging" / job_id
        shutil.rmtree(staging, ignore_errors=True)
        private_dir(staging)
        for name in AGENT_FILES:
            if (agent_dir / name).is_file():
                atomic_write(staging / name, (agent_dir / name).read_bytes())
        for name, data in files.items():
            atomic_write(staging / name, data)
        atomic_write(staging / "agent.json", config_bytes)
        staged = run_status(staging / "rian-v2-agent.py", staging / "agent.json")
        shutil.rmtree(staging, ignore_errors=True)
        if not staged["ok"] or not set(release["add_kinds"]) <= set(staged.get("allowed_kinds") or []):
            raise MaintenanceError("STAGED_AGENT_VALIDATION_FAILED")
        journal.step("validated")
        backup, before = _backup(cfg, job_id, agent_dir, config_path, journal)
        expected = sha_bytes(files["rian-v2-agent.py"]) if "rian-v2-agent.py" in files else sha_file(agent_file)
        progress(stage="restart", percent=60)
        joined, health = _replace_and_restart(cfg, agent_dir, config_path, files, config_bytes, backup, c["missing"],
                                              expected, journal, service, clock, sleep)
        result = {"ok": True, "update_id": job_id, "release": release["id"], "commit": release["commit"],
                  "changed": c["changed"], "added": c["missing"], "kinds_added": c["kinds_to_add"],
                  "exec_policy_set": bool(c["policy_change"]), **({"exec_policy": policy} if policy else {}),
                  "from_agent_sha256": before.get("rian-v2-agent.py"), "to_agent_sha256": expected,
                  "backup": job_id, "restart": restart_target(), "reconnected": joined, "health": health}
        journal.finish("SUCCEEDED", to=installed_files(agent_dir))
        return result
    except MaintenanceError as err:
        if journal.data["state"] == "RUNNING":
            journal.finish("FAILED", error=str(err))
        raise


def update_rollback(cfg, config_path, agent_file, update_id, job_id, service=None, clock=time.time, sleep=time.sleep):
    """Owner-approved return to the version saved before `update_id`, itself backed up first."""
    service = service or {"restart": restart_service}
    agent_dir = Path(agent_file).parent
    old = read_json(maint_dir(cfg) / "updates" / (update_id + ".json")) or {}
    source = maint_dir(cfg) / "backups" / update_id
    journal = Journal(cfg, job_id, "agent.update.rollback", old.get("release"))
    try:
        assert_device(cfg, agent_dir)
        if old.get("state") != "SUCCEEDED" or not (source / "manifest.json").is_file():
            raise MaintenanceError("ROLLBACK_SOURCE_NOT_FOUND")
        if other_jobs(cfg, job_id):
            raise MaintenanceError("OTHER_JOBS_RUNNING")
        now = installed_files(agent_dir)
        if any(now.get(n) != h for n, h in (old.get("to") or {}).items()):
            raise MaintenanceError("ROLLBACK_STATE_CHANGED_SINCE_UPDATE")
        saved = (read_json(source / "manifest.json") or {}).get("files") or {}
        files = {n: (source / n).read_bytes() for n in saved}
        if any(sha_bytes(d) != saved[n] for n, d in files.items()) or "rian-v2-agent.py" not in files:
            raise MaintenanceError("ROLLBACK_BACKUP_DAMAGED")
        backup, _ = _backup(cfg, job_id, agent_dir, config_path, journal)
        added = [n for n in now if n not in saved]
        for name in added:
            (agent_dir / name).unlink()
        joined, health = _replace_and_restart(cfg, agent_dir, config_path, files, (source / "agent.json").read_bytes(),
                                              backup, [], saved["rian-v2-agent.py"], journal, service, clock, sleep)
        journal.finish("SUCCEEDED", to=installed_files(agent_dir))
        return {"ok": True, "update_id": job_id, "rolled_back_update": update_id, "removed": added,
                "to_agent_sha256": saved["rian-v2-agent.py"], "reconnected": joined, "health": health}
    except MaintenanceError as err:
        if journal.data["state"] == "RUNNING":
            journal.finish("FAILED", error=str(err))
        raise


def update_status(cfg, update_id):
    j = read_json(maint_dir(cfg) / "updates" / (update_id + ".json"))
    if not j:
        raise MaintenanceError("UPDATE_NOT_FOUND")
    return {"ok": True, **{k: j.get(k) for k in ("update_id", "kind", "release", "state", "started_at", "finished_at", "error", "steps")}}


def run(kind, params, cfg, config_path, agent_file, job_id, known_kinds, progress=lambda **k: None, version=None):
    if kind == "agent.status":
        return agent_status(cfg, agent_file, known_kinds, version)
    if kind == "agent.health":
        return agent_health(cfg, agent_file, config_path, job_id)
    if kind == "agent.update.check":
        return update_check(cfg, agent_file, params["release"])
    if kind == "agent.update.plan":
        return update_plan(cfg, agent_file, params["release"], job_id)
    if kind == "agent.update.apply":
        return update_apply(cfg, config_path, agent_file, params["release"], job_id, progress)
    if kind == "agent.update.status":
        return update_status(cfg, params["update_id"])
    return update_rollback(cfg, config_path, agent_file, params["update_id"], job_id)
