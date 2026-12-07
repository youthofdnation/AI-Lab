#!/usr/bin/env python3
"""
RIAN Commander V2 long-running job agent (outbound HTTPS only, no listener).

  python rian-v2-agent.py run --config agent.json        # supervisor loop
  python rian-v2-agent.py status --config agent.json     # local doctor, no network

The relay only ever sends (kind, bounded params). This agent keeps its own
local allowlist (config "allowed_kinds") and builds every operation itself:
no argv, shell, path or credential is accepted from the server.

Durability
  Each claimed job gets a journal directory. The work runs in a detached
  runner process that keeps going if the supervisor restarts, writes progress
  and finally result.json atomically. A restarted supervisor finds the journal,
  resumes heartbeats and reports the result ("automatic result collection").
  If the runner died without a result, the job is reported INTERRUPTED and is
  never re-executed locally. A job id is executed at most once per PC.
  While the relay is unreachable (e.g. redeploy) the supervisor keeps the work
  running and retries heartbeats/results with backoff.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rian_mail_index as mail  # noqa: E402  (shipped next to this file)

_spec = importlib.util.spec_from_file_location("rian_tenant_artifact_agent", HERE / "tenant-artifact-agent.py")
_artifact = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_artifact)
Client, TransferError = _artifact.Client, _artifact.TransferError

AGENT_VERSION = "2026.12.07-exec.1"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
AI_WORKER_KINDS = {"salpion.worker.status", "salpion.worker.start", "salpion.worker.stop"}
FLEET_KINDS = {"fleet.inventory", "fleet.cpu_bench", "fleet.blob_verify", "dev.test_shard", "fleet.gpu_probe", "youngmin.qlora_probe"} | AI_WORKER_KINDS
# Self-maintenance of this agent (rian_maintenance.py): pinned releases only, never argv or paths.
MAINT_KINDS = {"agent.status", "agent.health", "agent.update.check", "agent.update.plan",
               "agent.update.apply", "agent.update.status", "agent.update.rollback"}
# Restricted AI research (rian_research_tasks.py): only in a separate research agent, never next to mail.
RESEARCH_KINDS = {"research.inventory", "research.model_hash", "youngmin.r11"}
# Owner-approved remote execution (rian_exec.py, loaded only when used): commands and file operations,
# only with a local "exec" policy (allowed roots, shells, limits) - see load_config and REMOTE-EXECUTION.md.
EXEC_KINDS = {"exec.run", "exec.processes", "file.read", "file.list", "file.info", "file.search",
              "file.write", "file.edit", "file.mkdir", "file.move"}
KNOWN_KINDS = {"storage.inventory", "mail.sync", "mail.search", "mail.read", "diag.wait"} | FLEET_KINDS | MAINT_KINDS | RESEARCH_KINDS | EXEC_KINDS
MAX_OUTPUT = 96 * 1024
# The result travels as an ASCII-escaped JSON string (Korean = 6 bytes/char) inside a
# request the relay caps at 110,000 bytes, so bound the *wire* size, not the UTF-8 size.
MAX_WIRE = 90_000
ALIVE_STALE_SECONDS = 20
ALREADY_RUNNING_EXIT = 75  # EX_TEMPFAIL: another supervisor already owns this state directory


def log(event, **fields):
    # Ids, kinds and states only. Never params, mail data, tokens or paths.
    print(json.dumps({"event": event, "at": int(time.time()), **fields}), flush=True)


def write_json(path, value):
    mail.atomic_write(path, json.dumps(value, ensure_ascii=False).encode("utf-8"))


def read_json(path):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return None


def load_config(path):
    cfg = json.loads(Path(path).read_text("utf-8"))
    for key in ("relay_url", "device_id", "state_dir", "allowed_kinds"):
        if key not in cfg:
            raise SystemExit("CONFIG_MISSING_" + key.upper())
    if not set(cfg["allowed_kinds"]) <= KNOWN_KINDS:
        raise SystemExit("CONFIG_UNKNOWN_KIND")
    if set(cfg["allowed_kinds"]) & RESEARCH_KINDS:
        # Mail rights and AI research rights never share one agent (own folder, token and task each).
        if not set(cfg["allowed_kinds"]) <= RESEARCH_KINDS | {"diag.wait"}:
            raise SystemExit("CONFIG_RESEARCH_AGENT_MUST_BE_SEPARATE")
        import rian_research_tasks as research
        try:
            research.settings(cfg)
        except research.ResearchError:
            raise SystemExit("CONFIG_RESEARCH_SETTINGS_INVALID") from None
    # On a Mac, dev.test_shard alone needs no fleet section: its SALPION repo form refuses every OS but macOS (so never
    # 1Q, the PC the denylist exists for), and its suite form needs this PC's own fleet.test_suites to do anything.
    needs_denylist = (set(cfg["allowed_kinds"]) & FLEET_KINDS) - ({"dev.test_shard"} if sys.platform == "darwin" else set())
    if needs_denylist:
        f = cfg.get("fleet")
        # Fleet work needs this PC's own copy of the denylist: fail closed without one.
        if not isinstance(f, dict) or not isinstance(f.get("denied_hosts"), list) or not f["denied_hosts"]:
            raise SystemExit("CONFIG_FLEET_DENYLIST_REQUIRED")
    if (cfg.get("fleet") or {}).get("quarantined") is True and set(cfg["allowed_kinds"]) != {"fleet.inventory"}:
        raise SystemExit("CONFIG_QUARANTINE_INVENTORY_ONLY")
    if set(cfg["allowed_kinds"]) & EXEC_KINDS:
        # Remote execution needs the owner's local policy on this PC: fail closed without one.
        try:
            import rian_exec
        except ImportError:
            raise SystemExit("CONFIG_EXEC_MODULE_MISSING")
        try:
            rian_exec.local_policy(cfg)
        except rian_exec.ExecError:
            raise SystemExit("CONFIG_EXEC_POLICY_REQUIRED")
    assert_host_allowed(cfg)
    return cfg


def _norm_host(name):
    # macOS reports "name.local" already; a denylist entry may carry ".local" too - strip every one.
    name = str(name).strip().lower().rstrip(".")
    while name.endswith(".local"):
        name = name[:-6]
    return name


def assert_host_allowed(cfg):
    """A denylisted PC never runs this agent, whatever the server says (defence in depth)."""
    denied = {_norm_host(h) for h in ((cfg.get("fleet") or {}).get("denied_hosts") or [])}
    if denied & {_norm_host(socket.gethostname()), _norm_host(cfg.get("device_id", ""))}:
        raise SystemExit("HOST_DENIED")


def device_token(cfg):
    token = os.environ.get("RIAN_V2_DEVICE_TOKEN")
    if not token and cfg.get("token_file"):
        token = Path(cfg["token_file"]).read_text("utf-8").strip()
    if not token:
        raise SystemExit("DEVICE_TOKEN_MISSING")
    return token


def validate_local(kind, params, cfg):
    """Second, independent allowlist on the PC (defence against a compromised relay)."""
    if (cfg.get("fleet") or {}).get("quarantined") is True and kind != "fleet.inventory":
        raise mail.MailError("LOCAL_QUARANTINE_INVENTORY_ONLY")
    if kind not in cfg["allowed_kinds"] or not isinstance(params, dict):
        raise mail.MailError("KIND_NOT_ALLOWED_ON_THIS_PC")
    if kind in AI_WORKER_KINDS and (sys.platform != "darwin" or not isinstance((cfg.get("fleet") or {}).get("ai_worker"), dict)):
        raise mail.MailError("MAC_WORKER_NOT_CONFIGURED")
    keys = set(params)
    if kind == "storage.inventory":
        if keys:
            raise mail.MailError("INVALID_PARAMS")
    elif kind in MAINT_KINDS:
        import rian_maintenance as maint
        try:
            maint.validate_params(kind, params, cfg)
        except maint.MaintenanceError as err:
            raise mail.MailError(str(err))
    elif kind in EXEC_KINDS:
        import rian_exec
        try:
            rian_exec.local_policy(cfg)
            rian_exec.validate(kind, params)
        except rian_exec.ExecError as err:
            raise mail.MailError(str(err))
    elif kind == "diag.wait":
        if keys != {"seconds"} or not isinstance(params["seconds"], int) or not 1 <= params["seconds"] <= 900:
            raise mail.MailError("INVALID_PARAMS")
    elif kind == "mail.sync":
        if keys != {"days", "maxMessages"}:
            raise mail.MailError("INVALID_PARAMS")
        mail._bounded_int(params["days"], 1, mail.MAX_SYNC_DAYS, "SYNC_SCOPE_EXCEEDED")
        mail._bounded_int(params["maxMessages"], 1, mail.MAX_SYNC_MESSAGES, "SYNC_SCOPE_EXCEEDED")
    elif kind == "mail.search":
        if not keys <= {"query", "limit"} or "query" not in keys:
            raise mail.MailError("INVALID_PARAMS")
    elif kind == "mail.read":
        if keys != {"messageId"} or not mail.MESSAGE_ID.fullmatch(str(params["messageId"])):
            raise mail.MailError("INVALID_MESSAGE_ID")
    elif kind in RESEARCH_KINDS:
        import rian_research_tasks as research
        r = research.settings(cfg)
        want = {"research.inventory": {}, "research.model_hash": {"model": r["model"]},
                "youngmin.r11": {"campaign": "R11", "model": r["model"], "model_sha256": r["model_sha256"]}}[kind]
        # Exactly this PC's own pinned model (and, for R11, its pinned digest): the server cannot pick another.
        if params != want or (kind == "youngmin.r11" and not r["model_sha256"]):
            raise mail.MailError("RESEARCH_PARAMS_NOT_ALLOWED_ON_THIS_PC")
    elif kind == "dev.test_shard" and "repo" in params:
        # SALPION's regression shard (repo form): Mac only, its own strict rules in rian_fleet_tasks.
        import rian_fleet_tasks as fleet
        if sys.platform != "darwin":
            raise mail.MailError("SALPION_QA_MAC_ONLY")
        try:
            fleet.validate_salpion(params)
        except fleet.FleetError:
            raise mail.MailError("INVALID_PARAMS") from None
    elif kind in FLEET_KINDS:
        bounds = {"fleet.inventory": {}, "fleet.cpu_bench": {"chunk": (0, 9999), "units": (1, 200)},
                  "fleet.blob_verify": {"store": "STORE", "shard": (0, 63), "shards": (1, 64)},
                  "dev.test_shard": {"suite": "STORE", "commit": "COMMIT", "shard": (0, 63), "shards": (1, 64)},
                  "fleet.gpu_probe": {"mib": (16, 2048)},
                  "youngmin.qlora_probe": {"seqLen": (64, 2048), "batch": (1, 8), "steps": (1, 20), "rank": (4, 64), "gradCheckpointing": None},
                  **{k: {} for k in AI_WORKER_KINDS}}[kind]
        if keys != set(bounds):
            raise mail.MailError("INVALID_PARAMS")
        for k, b in bounds.items():
            v = params[k]
            if b is None:
                ok = isinstance(v, bool)
            elif b == "COMMIT":
                ok = isinstance(v, str) and re.fullmatch(r"[0-9a-f]{40}", v) is not None
            elif b == "STORE":
                ok = isinstance(v, str) and re.fullmatch(r"[a-z][a-z0-9-]{1,31}", v) is not None
            else:
                ok = isinstance(v, int) and not isinstance(v, bool) and b[0] <= v <= b[1]
            if not ok:
                raise mail.MailError("INVALID_PARAMS")


# ------------------------------------------------------------------ runner
def run_job(job_dir, cfg, config_path=None):
    job_dir = Path(job_dir)
    job = read_json(job_dir / "job.json")
    stop = threading.Event()

    def keep_alive():
        while not stop.is_set():
            try:
                (job_dir / "alive").write_text(str(os.getpid()))
            except OSError:
                pass
            stop.wait(2)

    threading.Thread(target=keep_alive, daemon=True).start()
    deadline = job["runDeadline"]

    def progress(stage=None, percent=None, done=None, total=None):
        value = {k: v for k, v in {"stage": stage, "percent": percent, "done": done, "total": total}.items() if v is not None}
        write_json(job_dir / "progress.json", value)

    def cancelled():
        return (job_dir / "cancel").exists() or time.time() >= deadline

    outcome, code, output = "FAILED", 1, {"ok": False, "error": "UNEXPECTED"}
    try:
        validate_local(job["kind"], job["params"], cfg)
        params = job["params"]
        if job["kind"] in FLEET_KINDS:
            import rian_fleet_tasks as fleet  # only fleet installs ship it
            import rian_ai_worker as ai_worker  # fixed Mac worker lifecycle, no relay-supplied command
            f = cfg.get("fleet") or {}
            if f.get("low_priority", True):
                fleet.lower_priority()  # the PC's own services win over fleet work
            # Checked here, on the PC, at start: the relay's placement used an inventory that may be minutes old.
            salpion = job["kind"] == "dev.test_shard" and "repo" in params  # waits for memory itself, then pauses
            hold = fleet.memory_hold(job["kind"], int(f.get("min_available_mib", 1024))) if job["kind"] not in ("salpion.worker.status", "salpion.worker.stop") and not salpion else None
            try:
                if hold:
                    output = hold
                elif salpion:
                    try:
                        secrets = [device_token(cfg)]  # never echoed back, whatever the tests print
                    except SystemExit:
                        secrets = []
                    output = fleet.salpion_shard(params, job["jobId"], progress, cancelled, deadline=deadline, secrets=secrets)
                elif job["kind"] in AI_WORKER_KINDS:
                    if job["kind"] == "salpion.worker.status":
                        output = ai_worker.status(f)
                    elif job["kind"] == "salpion.worker.start":
                        output = ai_worker.start(f, progress, cancelled)
                    else:
                        output = ai_worker.stop(f)
                elif job["kind"] == "fleet.inventory":
                    output = fleet.inventory(progress)
                elif job["kind"] == "fleet.cpu_bench":
                    output = fleet.cpu_bench(params["chunk"], params["units"], progress, cancelled)
                elif job["kind"] == "fleet.blob_verify":
                    if params["shard"] >= params["shards"]:
                        raise fleet.FleetError("INVALID_PARAMS")
                    output = fleet.blob_verify(params["store"], params["shard"], params["shards"], f, progress, cancelled)
                elif job["kind"] == "dev.test_shard":
                    if params["shard"] >= params["shards"]:
                        raise fleet.FleetError("INVALID_PARAMS")
                    output = fleet.test_shard(params["suite"], params["commit"], params["shard"], params["shards"], f, progress, cancelled)
                elif job["kind"] == "fleet.gpu_probe":
                    output = fleet.gpu_probe(params["mib"], f, progress, cancelled)
                else:
                    output = fleet.qlora_probe(params, f, progress, cancelled)
            except ai_worker.WorkerError as err:
                raise mail.MailError(str(err))
            except fleet.FleetCancelled:
                raise mail.MailCancelled("CANCELLED")
            except fleet.FleetError as err:
                raise mail.MailError(str(err))
            if not output.get("ok", False):
                # A refused or failed probe still carries its gpu_release measurement.
                outcome, code = "FAILED", 2
                text = json.dumps(output, ensure_ascii=False)
                write_json(job_dir / "result.json", {"outcome": outcome, "exitCode": code, "output": text})
                stop.set()
                return 0
        elif job["kind"] in EXEC_KINDS:
            import rian_exec
            try:
                # "approval" and "scope" come from the claim: a dangerous command needs approval "owner".
                outcome, code, output = rian_exec.run(job["kind"], params, cfg, job.get("scope"), job.get("approval") or "grant",
                                                      job_dir, cancelled, progress, deadline)
            except rian_exec.ExecError as err:
                raise mail.MailError(str(err))
            text = json.dumps(output, ensure_ascii=False)
            if len(text.encode("utf-8")) > MAX_OUTPUT or len(json.dumps(text)) > MAX_WIRE:
                text, outcome, code = json.dumps({"ok": False, "error": "OUTPUT_TOO_LARGE"}), "FAILED", 3
            write_json(job_dir / "result.json", {"outcome": outcome, "exitCode": code, "output": text})
            stop.set()
            return 0
        elif job["kind"] == "storage.inventory":
            from storage_inventory import inventory
            output = inventory()
        elif job["kind"] in RESEARCH_KINDS:
            import rian_research_tasks as research
            try:
                if job["kind"] == "research.inventory":
                    output = research.inventory(cfg, progress)
                elif job["kind"] == "research.model_hash":
                    output = research.model_hash(cfg, params, progress, cancelled)
                else:
                    # The owner's cancel (not the server's run deadline) is part of the R11 scope: the run stops its
                    # own server, verifies the release and reports it as CANCELLED with that evidence.
                    output = research.r11_run(cfg, params, job["jobId"], progress, cancelled,
                                              lambda: (job_dir / "cancel").exists() and time.time() < deadline - 5)
            except research.ResearchCancelled:
                raise mail.MailCancelled("CANCELLED")
            except research.ResearchError as err:
                raise mail.MailError(str(err))
        elif job["kind"] in MAINT_KINDS:
            import rian_maintenance as maint
            if not config_path:
                raise mail.MailError("CONFIG_PATH_REQUIRED")
            try:
                # An update restarts the supervisor; this detached runner keeps going and the
                # restarted supervisor reports the result from the journal.
                output = maint.run(job["kind"], params, cfg, config_path, Path(__file__).resolve(), job["jobId"],
                                   KNOWN_KINDS, progress, version=AGENT_VERSION)
            except maint.MaintenanceError as err:
                raise mail.MailError(str(err))
        elif job["kind"] == "diag.wait":
            total = params["seconds"]
            start = time.time()
            for i in range(total):
                if cancelled():
                    raise mail.MailCancelled("CANCELLED")
                progress(stage="waiting", percent=int(100 * i / total), done=i, total=total)
                time.sleep(max(0.0, start + i + 1 - time.time()))
            output = {"ok": True, "waited_seconds": total, "runner_pid": os.getpid()}
        else:
            mcfg = cfg.get("mail") or {}
            data_dir = mcfg.get("data_dir")
            if not data_dir:
                raise mail.MailError("MAIL_DATA_DIR_REQUIRED")
            if job["kind"] == "mail.sync":
                output = mail.sync(data_dir, mail.source_from_config(mcfg.get("source")), params["days"], params["maxMessages"],
                                   legacy_index=mcfg.get("legacy_index"), progress=progress, should_cancel=cancelled)
            elif job["kind"] == "mail.search":
                output = mail.search(data_dir, params["query"], params.get("limit", 20))
            else:
                limit = mail.MAX_BODY_RETURN_BYTES
                output = mail.read_message(data_dir, params["messageId"], max_bytes=limit)
                while len(json.dumps(json.dumps(output, ensure_ascii=False))) > MAX_WIRE and limit > 1024:
                    limit //= 2
                    output = mail.read_message(data_dir, params["messageId"], max_bytes=limit)
        outcome, code = "SUCCEEDED", 0
        if isinstance(output, dict) and output.get("cancelled_by_owner") is True:
            outcome, code = "CANCELLED", 130  # with the run's own evidence (server stopped, memory returned)
    except mail.MailCancelled:
        outcome = "TIMED_OUT" if time.time() >= deadline else "CANCELLED"
        code, output = 130, {"ok": False, "error": outcome}
    except mail.MailError as err:
        code, output = 2, {"ok": False, "error": str(err)}
    except Exception as err:  # noqa: BLE001 - only the exception type is reported
        code, output = 1, {"ok": False, "error": "RUNNER_" + type(err).__name__.upper()}
    text = json.dumps(output, ensure_ascii=False)
    if len(text.encode("utf-8")) > MAX_OUTPUT or len(json.dumps(text)) > MAX_WIRE:
        text = json.dumps({"ok": False, "error": "OUTPUT_TOO_LARGE"})
        outcome, code = "FAILED", 3
    write_json(job_dir / "result.json", {"outcome": outcome, "exitCode": code, "output": text})
    stop.set()
    return 0


# ------------------------------------------------------------------ supervisor
def pid_running(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            ok = kernel.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)  # POSIX only: signal 0 does not terminate
        return True
    except OSError:
        return False


def private_dir(path):
    """Create the directory (or tighten one left by an older agent) as owner-only on POSIX."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path


def single_instance(state_dir):
    """Exclusive, non-blocking lock so two supervisors never share one journal.

    The OS releases it when the process exits, including SIGKILL/TerminateProcess.
    Python descriptors are non-inheritable and the runner is spawned with
    close_fds=True, so a detached runner never keeps the lock across a restart.
    Returns the open lock file (keep a reference) or None if another supervisor holds it.
    """
    state = private_dir(state_dir)
    fd = os.open(state / "supervisor.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    handle = os.fdopen(fd, "r+b")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def maintenance_marker(state_dir, name, value):
    """agent-started / agent-online: how an update runner sees the restarted agent reach the server."""
    try:
        write_json(private_dir(Path(state_dir) / "maintenance") / (name + ".json"), value)
    except OSError:
        pass  # a marker must never stop the supervisor


class Supervisor:
    def __init__(self, cfg, config_path, client):
        # Absolute: the detached runner starts in the job directory, where a relative path breaks.
        self.cfg, self.config_path, self.client = cfg, str(Path(config_path).resolve()), client
        self.state = Path(cfg["state_dir"])
        self.jobs = self.state / "jobs"
        private_dir(self.state)
        private_dir(self.jobs)
        self.seen_file = self.state / "executed-job-ids.json"
        self.backoff = 1
        # Runners started by THIS supervisor are its children: they must be reaped, or a runner that
        # died without a result stays a zombie that pid_running() reports as alive forever.
        self.children, self.exited = {}, set()
        self.online_marked = 0.0

    def online(self):
        if time.time() - self.online_marked >= 5:
            self.online_marked = time.time()
            maintenance_marker(self.state, "agent-online", {"pid": os.getpid(), "at": self.online_marked})

    def reap(self):
        for job_id, proc in list(self.children.items()):
            if proc.poll() is not None:
                del self.children[job_id]
                self.exited.add(job_id)

    def executed(self):
        return set(read_json(self.seen_file) or [])

    def remember(self, job_id):
        ids = list(self.executed() | {job_id})[-500:]
        write_json(self.seen_file, ids)

    def spawn(self, job_dir):
        args = [sys.executable, str(Path(__file__).resolve()), "run-job", "--job-dir", str(job_dir), "--config", self.config_path]
        kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True, "cwd": str(job_dir)}
        if os.name == "nt":
            kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(args, **kwargs)
        self.children[job_dir.name] = proc
        meta = read_json(job_dir / "job.json")
        meta["runnerPid"] = proc.pid
        write_json(job_dir / "job.json", meta)
        return proc

    def claim(self):
        reply = self.client.request("POST", "/v2/agent/claim", {"deviceId": self.cfg["device_id"]})
        self.online()
        job = reply.get("job")
        if not job:
            return None
        job_id = job.get("jobId", "")
        if not UUID.fullmatch(job_id) or job_id in self.executed():
            # Exactly-once on this PC: never execute an id twice, even if the relay misbehaves.
            log("JOB_REFUSED_DUPLICATE", job=job_id)
            return None
        job_dir = self.jobs / job_id
        job_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        record = {"jobId": job_id, "kind": job["kind"], "params": job["params"], "leaseToken": job["leaseToken"],
                  "leaseSeconds": job["leaseSeconds"], "runDeadline": time.time() + job["maxRuntimeSeconds"], "claimedAt": time.time()}
        if job["kind"] in EXEC_KINDS:
            # How the owner approved this job (one approval, or a session scope) bounds what the PC runs.
            record["approval"] = job.get("approval") if job.get("approval") in ("owner", "grant") else "grant"
            record["scope"] = job.get("scope") if isinstance(job.get("scope"), dict) else None
        try:
            validate_local(job["kind"], job["params"], self.cfg)
        except mail.MailError as err:
            write_json(job_dir / "job.json", record)
            write_json(job_dir / "result.json", {"outcome": "FAILED", "exitCode": 2, "output": json.dumps({"ok": False, "error": str(err)})})
            self.remember(job_id)
            log("JOB_REJECTED_LOCALLY", job=job_id, kind=job["kind"])
            return job_id
        write_json(job_dir / "job.json", record)
        self.remember(job_id)
        self.spawn(job_dir)
        log("JOB_STARTED", job=job_id, kind=job["kind"])
        return job_id

    def supervise(self, job_dir):
        job = read_json(job_dir / "job.json")
        if not job:
            shutil.rmtree(job_dir, ignore_errors=True)
            return
        path = "/v2/agent/jobs/" + job["jobId"]
        result = read_json(job_dir / "result.json")
        if result is None:
            alive = job_dir / "alive"
            fresh = alive.exists() and time.time() - alive.stat().st_mtime < ALIVE_STALE_SECONDS
            self.reap()
            gone = job["jobId"] in self.exited or not pid_running(job.get("runnerPid"))
            if not fresh and gone and time.time() - job.get("claimedAt", 0) > 10:
                result = {"outcome": "INTERRUPTED", "exitCode": -1, "output": json.dumps({"ok": False, "error": "RUNNER_LOST_DURING_AGENT_RESTART"})}
                write_json(job_dir / "result.json", result)
                log("JOB_INTERRUPTED", job=job["jobId"])
        if result is not None:
            if job.get("kind") == "exec.run" and not self._drained(job_dir, job, path):
                return  # the rest of the command's output goes up first; the result follows next round
            try:
                self.client.request("POST", path + "/complete", {"leaseToken": job["leaseToken"], **result})
                log("JOB_REPORTED", job=job["jobId"], outcome=result["outcome"])
            except TransferError as err:
                small = {"outcome": "FAILED", "exitCode": 3, "output": json.dumps({"ok": False, "error": "OUTPUT_TOO_LARGE"})}
                if str(err) == "BROKER_HTTP_413" and result != small:
                    # Never loop on an oversized result: replace it once with a small, explicit failure.
                    write_json(job_dir / "result.json", small)
                    log("JOB_RESULT_TOO_LARGE", job=job["jobId"])
                    return
                if str(err) in ("BROKER_HTTP_409", "BROKER_HTTP_404", "BROKER_HTTP_400", "BROKER_HTTP_413"):
                    log("JOB_RESULT_REFUSED", job=job["jobId"], code=str(err))
                else:
                    raise  # relay unreachable: keep journal, retry later
            shutil.rmtree(job_dir, ignore_errors=True)
            return
        due = job.get("nextHeartbeat", 0)
        if time.time() < due:
            return
        try:
            self._heartbeat(job_dir, job, path)
        except TransferError as err:
            if str(err) in ("BROKER_HTTP_409", "BROKER_HTTP_404"):
                # Relay no longer holds this lease: stop the work; the result is still reported once.
                (job_dir / "cancel").write_text("LEASE_LOST")
            else:
                raise
        # A running command streams its output and takes input: once a second instead of every 2-15 s.
        fast = job.get("kind") == "exec.run"
        job["nextHeartbeat"] = time.time() + (1 if fast else max(2, min(15, job["leaseSeconds"] // 3)))
        write_json(job_dir / "job.json", job)

    OUT_WIRE = 60_000                  # ASCII-escaped JSON bytes of output per heartbeat (relay body cap 110,000)
    OUT_BACKLOG = 4 * 1024 * 1024      # beyond this backlog only the newest output is sent

    @staticmethod
    def _output_left(job_dir, job):
        if job.get("outPending"):
            return True
        try:
            return (job_dir / "output.jsonl").stat().st_size > job.get("outCommitted", 0)
        except OSError:
            return False

    def _next_output(self, job_dir, job):
        """The next output chunk. A chunk that was sent but not acknowledged is resent byte for byte."""
        if job.get("outPending"):
            return job["outPending"]
        path = job_dir / "output.jsonl"
        try:
            size = path.stat().st_size
        except OSError:
            return None
        start, note = job.get("outCommitted", 0), None
        try:
            with open(path, "rb") as fh:
                if size - start > self.OUT_BACKLOG:
                    # Far behind (e.g. after a long disconnection): keep the newest output, say what was skipped.
                    fh.seek(size - self.OUT_BACKLOG // 2)
                    fh.readline()
                    note = "[RIAN: %d bytes of earlier output not sent]\n" % (fh.tell() - start)
                    start = fh.tell()
                fh.seek(start)
                data = fh.read(512 * 1024)
        except OSError:
            return None
        end = data.rfind(b"\n") + 1
        chunks, used, consumed = ([{"stream": "system", "text": note}] if note else []), 0, 0
        for raw in data[:end].splitlines(keepends=True):
            try:
                rec = json.loads(raw.decode("utf-8"))
                stream, text = ("stdout" if rec["s"] == "o" else "stderr"), str(rec["t"])
            except (ValueError, KeyError, TypeError):
                consumed += len(raw)
                continue
            cost = len(json.dumps(text))
            if chunks and used + cost > self.OUT_WIRE:
                break
            if chunks and chunks[-1]["stream"] == stream:
                chunks[-1]["text"] += text
            else:
                chunks.append({"stream": stream, "text": text})
            used += cost
            consumed += len(raw)
        if not chunks:
            if consumed:
                job["outCommitted"] = start + consumed  # only unreadable lines: skip them
            return None
        job["outPending"] = {"seq": job.get("outSeq", 0) + 1, "end": start + consumed, "chunks": chunks}
        write_json(job_dir / "job.json", job)  # persisted before sending, so a resend is identical
        return job["outPending"]

    def _heartbeat(self, job_dir, job, path):
        body = {"leaseToken": job["leaseToken"], "progress": read_json(job_dir / "progress.json") or {}}
        out = None
        if job.get("kind") == "exec.run":
            out = self._next_output(job_dir, job)
            if out:
                body["output"] = {"seq": out["seq"], "chunks": out["chunks"]}
            body["inputAck"] = job.get("inAck", 0)
        reply = self.client.request("POST", path + "/heartbeat", body)
        self.online()
        if out and isinstance(reply.get("outputSeq"), int) and reply["outputSeq"] >= out["seq"]:
            job["outCommitted"], job["outSeq"] = out["end"], out["seq"]
            job.pop("outPending", None)
        items = reply.get("input") if job.get("kind") == "exec.run" else None
        if isinstance(items, list) and items:
            with open(job_dir / "input.jsonl", "a", encoding="utf-8") as fh:
                for item in sorted((i for i in items if isinstance(i, dict) and isinstance(i.get("seq"), int)), key=lambda i: i["seq"]):
                    if item["seq"] > job.get("inAck", 0):
                        fh.write(json.dumps({"seq": item["seq"], "text": str(item.get("text") or ""), "eof": item.get("eof") is True},
                                            ensure_ascii=False) + "\n")
                        job["inAck"] = item["seq"]
        if reply.get("cancel"):
            (job_dir / "cancel").write_text(str(reply.get("reason") or "CANCEL"))
        return reply

    def _drained(self, job_dir, job, path):
        """Send what is left of a finished command's output before its result is reported."""
        for _ in range(8):
            if job.get("drained") or not self._output_left(job_dir, job):
                return True
            try:
                reply = self._heartbeat(job_dir, job, path)
            except TransferError as err:
                if str(err) not in ("BROKER_HTTP_409", "BROKER_HTTP_404", "BROKER_HTTP_400"):
                    raise
                reply = {"reason": "NOT_RUNNING"}
            if reply.get("reason") == "NOT_RUNNING" or not isinstance(reply.get("outputSeq"), int):
                # The relay takes no more output for this job (lease lost, or a relay without streaming).
                job["drained"] = True
            write_json(job_dir / "job.json", job)
        return job.get("drained") or not self._output_left(job_dir, job)

    def active(self):
        return sorted(p for p in self.jobs.iterdir() if p.is_dir())

    @property
    def max_parallel(self):
        n = self.cfg.get("max_parallel", 1)
        n = n if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 16 else 1
        if set(self.cfg["allowed_kinds"]) & EXEC_KINDS:
            import rian_exec  # a long-running command must not hold back every other job
            n = max(n, rian_exec.local_policy(self.cfg)["max_parallel"])
        return n

    def loop(self, poll_seconds=5, max_seconds=None):
        started = time.time()
        maintenance_marker(self.state, "agent-started", {"pid": os.getpid(), "at": started, "version": AGENT_VERSION,
                                                         "agent_sha256": hashlib.sha256(Path(__file__).resolve().read_bytes().replace(b"\r\n", b"\n")).hexdigest()})
        log("AGENT_STARTED", device=self.cfg["device_id"], recovered=len(self.active()))
        while max_seconds is None or time.time() - started < max_seconds:
            try:
                self.reap()
                for job_dir in self.active():
                    self.supervise(job_dir)
                # One job at a time unless this PC's own config allows more (the server limits it too).
                if len(self.active()) < self.max_parallel:
                    if self.claim():
                        continue
                self.backoff = 1
                time.sleep(1 if self.active() else poll_seconds)
            except TransferError as err:
                log("RELAY_UNAVAILABLE", code=str(err), retry_in=self.backoff)
                time.sleep(self.backoff)
                self.backoff = min(30, self.backoff * 2)


def status(cfg):
    state = Path(cfg["state_dir"]) / "jobs"
    jobs = [p.name for p in state.iterdir() if p.is_dir()] if state.exists() else []
    out = {"device": cfg["device_id"], "allowed_kinds": cfg["allowed_kinds"], "journal_jobs": jobs}
    if set(cfg["allowed_kinds"]) & EXEC_KINDS:
        import rian_exec
        p = rian_exec.local_policy(cfg)  # counts and limits only: no paths
        out["exec"] = {"roots": len(p["roots"]), "shells": p["shells"], "max_timeout_seconds": p["max_timeout_seconds"],
                       "allow_stdin": p["allow_stdin"], "max_parallel": p["max_parallel"]}
    if (cfg.get("mail") or {}).get("data_dir"):
        try:
            out["mail_index"] = mail.doctor(cfg["mail"]["data_dir"])
        except mail.MailError as err:
            out["mail_index"] = {"ok": False, "error": str(err)}
    print(json.dumps(out))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="RIAN Commander V2 job agent")
    p.add_argument("command", choices=["run", "run-job", "status"])
    p.add_argument("--config", required=True)
    p.add_argument("--job-dir")
    p.add_argument("--max-seconds", type=float)
    a = p.parse_args(argv)
    cfg = load_config(a.config)
    if a.command == "run-job":
        return run_job(a.job_dir, cfg, str(Path(a.config).resolve()))
    if a.command == "status":
        return status(cfg)
    lock = single_instance(cfg["state_dir"])
    if lock is None:
        # e.g. a manual start while launchd/the logon task already runs the agent
        log("AGENT_ALREADY_RUNNING", device=cfg["device_id"])
        return ALREADY_RUNNING_EXIT
    try:
        client = Client(cfg["relay_url"], device_token(cfg), allow_test_loopback=cfg.get("allow_test_loopback") is True, timeout=25)
        Supervisor(cfg, a.config, client).loop(cfg.get("poll_seconds", 5), a.max_seconds)
    finally:
        lock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
