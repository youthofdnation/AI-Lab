"""Add only the approved storage inventory kind to the existing per-user V2 agent on EEMFO3L.

One owner-approved run, well inside the relay's 90 s command limit:
  1. Report the install without secrets: agent revision and SHA-256, collector, allowed kinds,
     pending journal jobs and the logon task state.
  2. Accept only a known installed agent revision and add the three reviewed storage.inventory
     hunks to THAT revision, keeping its mail modules as they are. 1ce091a plus the hunks is
     byte-identical to the reviewed 9d712f0 agent; every result must match a pinned SHA-256.
  3. Back up the agent file and agent.json next to the install, install the hash-pinned
     collector, add storage.inventory to allowed_kinds, validate the new agent with its own
     `status` command, restart the logon task and confirm that it keeps running.
Any failure after the agent is stopped restores the previous files and restarts the previous
agent. No credential, mailbox content, existing grant or other device is read or changed.
Windows only: the device below is a Windows PC.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

DEVICE = "DESKTOP-EEMFO3L"
TASK = "RIAN Commander V2 Agent"
REVISION = "9d712f081cafda9893f80b5e88b5f7d97403d13d"
COLLECTOR_SHA256 = "b6590d3f894523b91b1c7cb3b4019fc3880ecb395861f6adc66ca51c03ac3904"
# Installed rian-v2-agent.py (SHA-256 of LF text) -> (revision, SHA-256 after the storage hunks).
PATCHED = {
    "b586e29b2b59cb78f9bce5cd699539c082ed05704cb5a87a48d728f2cd9e0b95": ("a9e6979", "a2caa9f01d43c1d8ca2a29e0b0d0b7b4867250c7cf0310a6e72e11801a933935"),
    "8e44b4a0878d5b6aedd7413a138285f45728e2589b900c780db12e438ece513f": ("584afeb", "02789c80a785e90b78e52409412f2ed96c28e662da15b0f82c5e025fd09b5345"),
    "8b5d60820a5ebb6af4976a7cdab7c51e44050cf464084d5aec5ac4a87483da3e": ("1ce091a", "4cd3d18a37299f61a73ffd64302acc42758ebf0ea1b17c649fa34763ea447722"),
}
DONE = {after: ("9d712f0" if rev == "1ce091a" else rev + "+storage") for rev, after in PATCHED.values()}
# The reviewed 1ce091a -> 9d712f0 change, applied to the installed text (each anchor exactly once).
HUNKS = (
    ('KNOWN_KINDS = {', 'KNOWN_KINDS = {"storage.inventory", '),
    ('    keys = set(params)\n    if kind == "diag.wait":',
     '    keys = set(params)\n    if kind == "storage.inventory":\n        if keys:\n'
     '            raise mail.MailError("INVALID_PARAMS")\n    elif kind == "diag.wait":'),
    ('        params = job["params"]\n        if job["kind"] == "diag.wait":',
     '        params = job["params"]\n        if job["kind"] == "storage.inventory":\n'
     '            from storage_inventory import inventory\n            output = inventory()\n'
     '        elif job["kind"] == "diag.wait":'),
)
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_hash(data):
    return digest(data.replace(b"\r\n", b"\n"))


def report(stage, **fields):
    """One JSON line per stage, flushed at once so a later timeout cannot hide it. No secrets."""
    print(json.dumps({"stage": stage, **fields}, ensure_ascii=True), flush=True)


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        staged = Path(f.name)
    if path.exists():
        os.chmod(staged, path.stat().st_mode & 0o777)
    os.replace(staged, path)


def hostnames():
    return {socket.gethostname().casefold(), os.environ.get("COMPUTERNAME", "").casefold()}


def install_base():
    if os.name != "nt":
        raise RuntimeError("UNSUPPORTED_PLATFORM")
    return Path(os.environ["LOCALAPPDATA"]) / "RIAN-Commander-V2"


def powershell(command):
    return subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", command],
                          check=True, capture_output=True, text=True, timeout=30).stdout.strip()


def task_state():
    """Logon task state (Running, Ready, Disabled...) or NOT_REGISTERED."""
    return powershell("$t=Get-ScheduledTask -TaskName '" + TASK + "' -ErrorAction SilentlyContinue;"
                      "if($t){[string]$t.State}else{'NOT_REGISTERED'}") or "UNKNOWN"


def service(start):
    powershell(("Start" if start else "Stop") + "-ScheduledTask -TaskName '" + TASK + "' -ErrorAction Stop")


def wait_running():
    """Running shortly after the start and still running a few seconds later (a bad start exits at once)."""
    seen = []
    for pause in (2, 3):
        time.sleep(pause)
        seen.append(task_state())
    if seen != ["Running", "Running"]:
        raise RuntimeError("AGENT_TASK_NOT_RUNNING")
    return seen[-1]


def fetch(url):
    with urllib.request.urlopen(url, timeout=20) as reply:
        return reply.read(256 * 1024 + 1)


def patch_agent(source):
    text = source.replace(b"\r\n", b"\n").decode("utf-8")
    for old, new in HUNKS:
        if text.count(old) != 1:
            raise RuntimeError("AGENT_PATCH_ANCHOR_MISSING")
        text = text.replace(old, new)
    return text.encode("utf-8")


def journal_jobs(cfg):
    jobs = Path(cfg["state_dir"]) / "jobs"
    return sorted(p.name for p in jobs.iterdir() if p.is_dir()) if jobs.exists() else []


def validate(agent, cfgpath):
    """The new agent's own `status`: config, KNOWN_KINDS and imports of the installed mail modules."""
    run = subprocess.run([sys.executable, str(agent), "status", "--config", str(cfgpath)], cwd=agent.parent,
                         capture_output=True, text=True, timeout=45)
    lines = run.stdout.strip().splitlines()
    if run.returncode != 0 or not lines:
        raise RuntimeError("NEW_AGENT_VALIDATION_FAILED")
    out = json.loads(lines[-1])
    if "storage.inventory" not in out.get("allowed_kinds", []):
        raise RuntimeError("NEW_AGENT_VALIDATION_FAILED")
    return {"allowed_kinds": out["allowed_kinds"], "journal_jobs": len(out.get("journal_jobs") or []),
            "mail_index": out.get("mail_index")}


def local_inventory(agent_dir):
    sys.path.insert(0, str(agent_dir))
    from storage_inventory import inventory
    return inventory()


def main():
    if DEVICE.casefold() not in hostnames():
        raise RuntimeError("DEVICE_MISMATCH")
    base = install_base()
    cfgpath = base / "agent.json"
    agent = base / "agent" / "rian-v2-agent.py"
    collector = agent.with_name("storage_inventory.py")
    if any(p.is_symlink() or getattr(p, "is_junction", lambda: False)() for p in (base, agent.parent, cfgpath, agent, collector)):
        raise RuntimeError("INVALID_INSTALL_PATH")
    oldcfg = cfgpath.read_bytes()
    cfg = json.loads(oldcfg.decode("utf-8-sig"))
    if cfg.get("device_id") != DEVICE or not isinstance(cfg.get("allowed_kinds"), list):
        raise RuntimeError("PROFILE_MISMATCH")
    old = agent.read_bytes()
    installed = source_hash(old)
    collector_hash = source_hash(collector.read_bytes()) if collector.exists() else None
    state = task_state()
    pending = journal_jobs(cfg)
    report("inspect", device=DEVICE, task=state, agent_sha256=installed,
           agent_revision=PATCHED[installed][0] if installed in PATCHED else DONE.get(installed, "UNKNOWN"),
           collector_sha256=collector_hash, allowed_kinds=cfg["allowed_kinds"], journal_jobs=pending)
    if installed not in PATCHED and installed not in DONE:
        raise RuntimeError("INSTALLED_AGENT_REVISION_UNKNOWN")
    if collector_hash not in (None, COLLECTOR_SHA256):
        raise RuntimeError("EXISTING_COLLECTOR_DIFFERS")

    if installed in DONE and collector_hash and "storage.inventory" in cfg["allowed_kinds"]:
        report("already_installed", task=state)
    else:
        if state != "Running":
            raise RuntimeError("AGENT_TASK_NOT_RUNNING")
        if pending:
            raise RuntimeError("ACTIVE_AGENT_JOB")
        patched = None
        if installed in PATCHED:
            patched = patch_agent(old)
            if source_hash(patched) != PATCHED[installed][1]:
                raise RuntimeError("PATCHED_AGENT_DIGEST_MISMATCH")
            compile(patched, agent.name, "exec")
        payload = None
        if collector_hash is None:
            payload = fetch("https://raw.githubusercontent.com/youthofdnation/AI-Lab/" + REVISION +
                            "/rian-commander/eemf-operator/storage_inventory.py")
            if len(payload) > 256 * 1024 or digest(payload) != COLLECTOR_SHA256:
                raise RuntimeError("PACKAGE_DIGEST_MISMATCH")
            compile(payload, collector.name, "exec")
        newcfg = {**cfg, "allowed_kinds": list(dict.fromkeys([*cfg["allowed_kinds"], "storage.inventory"]))}

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = base / "backups" / ("storage-inventory-" + stamp)
        backup.mkdir(parents=True, mode=0o700)
        (backup / agent.name).write_bytes(old)
        (backup / cfgpath.name).write_bytes(oldcfg)
        (backup / "manifest.json").write_text(json.dumps({"agent_sha256": installed, "config_sha256": digest(oldcfg),
                                                          "created_utc": stamp}), "utf-8")
        report("backup", path=str(backup.relative_to(base)), agent_sha256=installed, config_sha256=digest(oldcfg))

        written = []
        service(False)
        try:
            if journal_jobs(cfg):
                raise RuntimeError("ACTIVE_AGENT_JOB")
            if cfgpath.read_bytes() != oldcfg or agent.read_bytes() != old:
                raise RuntimeError("PROFILE_CHANGED_DURING_INSTALL")
            if payload is not None:
                atomic(collector, payload)
                written.append("collector")
            if patched is not None:
                atomic(agent, patched)
                written.append("agent")
            atomic(cfgpath, json.dumps(newcfg, ensure_ascii=False, indent=2).encode("utf-8"))
            written.append("config")
            checked = validate(agent, cfgpath)
            service(True)
            running = wait_running()
        except BaseException as err:
            try:
                service(False)
            except Exception:  # noqa: BLE001 - the previous agent is restarted below either way
                pass
            if "config" in written:
                atomic(cfgpath, oldcfg)
            if "agent" in written:
                atomic(agent, old)
            if "collector" in written:
                collector.unlink()
            try:
                service(True)
                after = task_state()
            except Exception:  # noqa: BLE001 - report the original failure, not the restart error
                after = "RESTART_FAILED"
            report("rolled_back", error=str(err) if isinstance(err, RuntimeError) else type(err).__name__,
                   restored=written, task=after)
            raise
        report("installed", agent_sha256=source_hash(agent.read_bytes()),
               agent_revision=DONE[source_hash(agent.read_bytes())], collector_sha256=COLLECTOR_SHA256,
               validated=checked, task=running)

    report("inventory", device=DEVICE, revision=REVISION, inventory=local_inventory(agent.parent))


if __name__ == "__main__":
    main()
