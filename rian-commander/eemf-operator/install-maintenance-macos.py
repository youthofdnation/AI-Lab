#!/usr/bin/env python3
"""One-time, owner-run enablement of storage inventory and self-maintenance on the enrolled Mac.

Run once in Terminal on the Mac by its owner (that local run is the explicit owner approval).
Afterwards every agent update goes through RIAN Commander itself: agent.update.* jobs, each one
approved once with the owner's passkey in the permission center.

  python install-maintenance-macos.py <commit>     # commit the pinned files are downloaded from

What it does, and only this:
  1. report the install without secrets: agent version and SHA-256 of every file, allowed kinds,
     LaunchAgent state, pending job journals
  2. stop without changes while any job journal is pending
  3. download the reviewed agent files from <commit> and accept them only if each SHA-256 matches
     the values pinned below
  4. keep agent.json, add only storage.inventory and the agent.* maintenance kinds, and pin the
     release source (repository, path) for later self-updates
  5. validate the new agent with its own `status` using the LaunchAgent's Python, before any change
  6. back up the agent files and agent.json, swap them, restart only the RIAN LaunchAgent
  7. confirm the new agent started and reached the server; otherwise restore and restart the old one
  8. print a local storage summary
Never reads or prints the device token or mail; never touches other LaunchAgents, the SALPION
worker, Ollama, MLX or training processes.
"""
import hashlib
import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

DEVICE = "Oui-MacStudio.local"
LABEL = "company.rian.commander.v2.agent"
REPO = "youthofdnation/AI-Lab"
BASE_PATH = "rian-commander/eemf-operator"
# SHA-256 (LF text) of the reviewed files at the release commit.
FILES = {
    "rian-v2-agent.py": "0222d77bcfc89e49a5d2a96540ea19f527b27acdff57c612b6c40d3311460b44",
    "rian_maintenance.py": "7d9674c949481fe05901c600d919427164e804585b9b9377e8e419660d30080e",
    "rian_mail_index.py": "03c8607d195285ab050bca3093f522f336d5b55b26cc1f83058575d08c1f8878",
    "tenant-artifact-agent.py": "01934c2dd9d8be560aa43a16b812497d617ec666361c1c8ec37be41ec1e6eab9",
    "storage_inventory.py": "b6590d3f894523b91b1c7cb3b4019fc3880ecb395861f6adc66ca51c03ac3904",
    "rian_fleet_tasks.py": "2f534c2eed3cc9ff98a6a6d06d7c50b9a70166e9611d68695db5ef5639d16b8f",
    "rian_ai_worker.py": "a59c82835ad73a9a86dcbe1170976af60cf7415d08e7c6079392f8863dd3fc15",
    "youngmin_qlora_measure.py": "81c33c06cef8d3342338e2e4ae9ed737258b196fef1a8497e7c135ea01ed54d5",
    "rian_exec.py": "ebba73f1597c72aaac07e3ce1a7e2c6cdadfd9a003c42e01a395ef77558cd16a",
}
ADD_KINDS = ["storage.inventory", "agent.status", "agent.health", "agent.update.check", "agent.update.plan",
             "agent.update.apply", "agent.update.status", "agent.update.rollback"]
# Earlier rian-v2-agent.py builds on the Mac line (SHA-256 of LF text), for the report only.
KNOWN_AGENTS = {
    "c63ca0c66517b6728497c533a3d0e6477ff470596f63891f57b62194b94c864d": "d066a08",
    "83b758490d26331e8bdba7b7d4b91323854b41384ec0cd16ba37d3596ef0be3b": "13108a0",
    "85c48c58f2aa22afa3d2cb8b8d01921561252d9a809792e7994f47887cc95ab6": "2cca40d",
    "b828d7f845b091a8bcc85a07e3def7f3ac1bcdff70d64864e997c723caaee91d": "edeae38",
    "26d1fe40485ce79fdef48ca60a40b85657e565069c72d45830f8604d8fda28a1": "85dc307",
    "6f0c8823399a71d0ac8ea81bf55e25e0d25fa2c02cc6ccb6e1bbccc1062f5c12": "3afb4c3",
    "a642e4c748819aa9851e631a4a7d91f855f019e6bb848c00de8557d9b8259515": "463b3a6",
    "9e6b5a36f6a02379e2b629ec30e5e00a588b32e971b46c140bbd4099eedcb3d7": "9df12ec",
    "9634bc5a04877919471e5ceb5166cc5e767a0065666a31473b871fb401689c4e": "46e589a",
    "8164e2573bd0b64a5a22342ed7a7c67d48f7e2b64234bc621ba67fb0ed7e56e1": "2325b5b",
    "0c280d582558215e8f29b4a0c7ed31705e5e7a356baa5a791766c05503e15eef": "deae789",
    "fd1dc92ecc890343ed0ab037cc8ddea24f48e8fd65b6a6e724b40d4385f12a42": "e280d1e",
    "cda1c39c6f88e0750d5683f610bcd1e3eae59d48921fd2c7a1de3d41f390f2bb": "1ae4a46",
    "f62f181d30d31bf654a0b24dd4d69900bb4b8bb52bcd600b33120ea19b28689e": "032d614",
}
WAIT_SECONDS = 150


def sha_bytes(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def report(stage, **fields):
    print(json.dumps({"stage": stage, **fields}, ensure_ascii=True), flush=True)


def atomic(path, data, mode=0o600):
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def private(path):
    if path.is_symlink():
        raise RuntimeError("SYMLINK_DIRECTORY_DENIED")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)
    return path


def norm_host(name):
    name = str(name).strip().lower().rstrip(".")
    while name.endswith(".local"):
        name = name[:-6]
    return name


def paths():
    home = Path.home().resolve()
    base = home / "Library" / "Application Support" / "RIAN-Commander-V2"
    return {"base": base, "agent": base / "agent", "config": base / "agent.json", "state": base / "state",
            "plist": home / "Library" / "LaunchAgents" / (LABEL + ".plist")}


def hostnames():
    names = {norm_host(socket.gethostname())}
    try:
        names.add(norm_host(subprocess.run(["/usr/sbin/scutil", "--get", "LocalHostName"], capture_output=True,
                                           text=True, timeout=10).stdout))
    except (OSError, subprocess.SubprocessError):
        pass
    return names


def launchd():
    """(loaded, state, pid) of the RIAN LaunchAgent only."""
    r = subprocess.run(["launchctl", "print", "gui/%d/%s" % (os.getuid(), LABEL)], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return {"loaded": False, "state": None, "pid": None}
    state = re.search(r"^\s*state = (\S+)", r.stdout, re.M)
    pid = re.search(r"^\s*pid = (\d+)", r.stdout, re.M)
    return {"loaded": True, "state": state.group(1) if state else None, "pid": int(pid.group(1)) if pid else None}


def restart():
    subprocess.run(["launchctl", "kickstart", "-k", "gui/%d/%s" % (os.getuid(), LABEL)], check=True,
                   capture_output=True, timeout=30)


def fetch(url):
    # curl uses the macOS certificate store (python.org builds may lack root certificates).
    return subprocess.run(["/usr/bin/curl", "-fsSL", "--max-time", "60", "--max-filesize", str(1024 * 1024), url],
                          check=True, capture_output=True, timeout=90).stdout


def interpreter(pp):
    """The Python launchd runs the agent with, so validation matches what will really start."""
    args = plistlib.loads(pp["plist"].read_bytes()).get("ProgramArguments") or []
    exe = Path(args[0]) if args else None
    if not exe or not exe.is_absolute() or not exe.is_file():
        raise RuntimeError("LAUNCHAGENT_PYTHON_NOT_FOUND")
    return str(exe)


def installed(agent_dir):
    out = {}
    for name in FILES:
        p = agent_dir / name
        if p.is_symlink():
            raise RuntimeError("SYMLINK_AGENT_FILE_DENIED")
        if p.is_file():
            out[name] = sha_bytes(p.read_bytes())
    return out


def agent_status(python, agent_file, config):
    r = subprocess.run([python, str(agent_file), "status", "--config", str(config)], cwd=str(agent_file.parent),
                       capture_output=True, text=True, timeout=90)
    lines = r.stdout.strip().splitlines()
    if r.returncode != 0 or not lines:
        last = ((r.stderr or "").strip().splitlines() or [""])[-1]
        code = re.match(r"^(?:[A-Za-z_.]+\.)?([A-Z][A-Za-z]*(?:Error|Exception))\b|^([A-Z][A-Z0-9_]{2,60})$", last)
        raise RuntimeError("AGENT_STATUS_FAILED:" + ((code.group(1) or code.group(2)) if code else "UNKNOWN"))
    out = json.loads(lines[-1])
    return {"allowed_kinds": out.get("allowed_kinds"), "journal_jobs": len(out.get("journal_jobs") or []),
            "mail_index": out.get("mail_index")}


def marker(pp, name):
    try:
        return json.loads((pp["state"] / "maintenance" / (name + ".json")).read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def wait_new_agent(pp, since, expected_sha, old_pid, clock=time.time, sleep=time.sleep):
    deadline = clock() + WAIT_SECONDS
    while clock() < deadline:
        st, on = marker(pp, "agent-started"), marker(pp, "agent-online")
        if (st.get("pid") not in (None, old_pid) and st.get("at", 0) >= since and st.get("agent_sha256") == expected_sha
                and on.get("pid") == st.get("pid") and on.get("at", 0) >= st.get("at", 0)):
            return {"pid": st["pid"], "started_after_seconds": round(st["at"] - since, 1),
                    "server_contact_after_seconds": round(on["at"] - since, 1)}
        sleep(2)
    raise RuntimeError("AGENT_DID_NOT_RECONNECT")


def wait_running(old_pid, clock=time.time, sleep=time.sleep, seconds=60):
    """Previous builds write no markers: a running LaunchAgent with a new pid is the check."""
    deadline = clock() + seconds
    while clock() < deadline:
        s = launchd()
        if s["state"] == "running" and s["pid"] not in (None, old_pid):
            return s
        sleep(2)
    raise RuntimeError("PREVIOUS_AGENT_NOT_RUNNING")


def local_inventory(python, agent_dir):
    r = subprocess.run([python, "-c", "import json,sys;sys.path.insert(0,sys.argv[1]);from storage_inventory import inventory;"
                        "print(json.dumps(inventory()))", str(agent_dir)], capture_output=True, text=True, timeout=120)
    inv = json.loads(r.stdout.strip().splitlines()[-1])
    return {"disks": [{k: d.get(k) for k in ("number", "name", "bus", "bytes", "external", "health")} for d in inv["disks"]],
            "volumes": [{k: v.get(k) for k in ("disk", "mounts", "fs", "bytes", "used", "free", "external", "encryption")}
                        for v in inv["volumes"] if v.get("mounts")]}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or not re.fullmatch(r"[0-9a-f]{40}", argv[0]):
        raise RuntimeError("USAGE_COMMIT_REQUIRED")
    commit = argv[0]
    if sys.platform != "darwin":
        raise RuntimeError("MACOS_ONLY")
    if norm_host(DEVICE) not in hostnames():
        raise RuntimeError("DEVICE_MISMATCH")
    pp = paths()
    agent_file = pp["agent"] / "rian-v2-agent.py"
    for p in (pp["base"], pp["agent"], pp["config"], agent_file, pp["plist"]):
        if p.is_symlink() or not p.exists():
            raise RuntimeError("AGENT_NOT_INSTALLED")
    if pp["agent"].stat().st_uid != os.getuid():
        raise RuntimeError("ACCOUNT_MISMATCH")
    old_cfg_bytes = pp["config"].read_bytes()
    cfg = json.loads(old_cfg_bytes.decode("utf-8"))
    if cfg.get("device_id") != DEVICE or not isinstance(cfg.get("allowed_kinds"), list):
        raise RuntimeError("PROFILE_MISMATCH")
    python = interpreter(pp)
    before = installed(pp["agent"])
    state = launchd()
    jobs = pp["state"] / "jobs"
    pending = sorted(p.name for p in jobs.iterdir() if p.is_dir()) if jobs.exists() else []
    report("inspect", device=DEVICE, launchd=state, agent_sha256=before.get("rian-v2-agent.py"),
           agent_revision=KNOWN_AGENTS.get(before.get("rian-v2-agent.py"), "UNKNOWN"), files=before,
           allowed_kinds=cfg["allowed_kinds"], journal_jobs=pending)
    if pending:
        raise RuntimeError("ACTIVE_JOB_JOURNAL_PRESENT_RETRY_WHEN_IDLE")
    if not state["loaded"]:
        raise RuntimeError("LAUNCHAGENT_NOT_LOADED")
    change = sorted(n for n, h in FILES.items() if before.get(n) != h)
    add = [k for k in ADD_KINDS if k not in cfg["allowed_kinds"]]
    if not change and not add:
        report("already_installed", launchd=state)
        report("inventory", device=DEVICE, inventory=local_inventory(python, pp["agent"]))
        return 0
    downloads = {}
    for name in change:
        data = fetch("https://raw.githubusercontent.com/%s/%s/%s/%s" % (REPO, commit, BASE_PATH, name))
        if sha_bytes(data) != FILES[name]:
            raise RuntimeError("PACKAGE_DIGEST_MISMATCH")
        compile(data, name, "exec")
        downloads[name] = data
    new_cfg = {**cfg, "allowed_kinds": list(dict.fromkeys([*cfg["allowed_kinds"], *ADD_KINDS]))}
    new_cfg.setdefault("maintenance", {"repo": REPO, "base_path": BASE_PATH})
    new_cfg_bytes = json.dumps(new_cfg, ensure_ascii=False, sort_keys=True).encode("utf-8")
    staging = private(pp["base"] / "staging-maintenance")
    try:
        for name in FILES:
            if (pp["agent"] / name).is_file():
                atomic(staging / name, (pp["agent"] / name).read_bytes())
        for name, data in downloads.items():
            atomic(staging / name, data)
        atomic(staging / "agent.json", new_cfg_bytes)
        staged = agent_status(python, staging / "rian-v2-agent.py", staging / "agent.json")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    if not set(ADD_KINDS) <= set(staged["allowed_kinds"] or []):
        raise RuntimeError("STAGED_AGENT_VALIDATION_FAILED")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = private(pp["base"] / "backups" / ("maintenance-bootstrap-" + stamp))
    for name in before:
        atomic(backup / name, (pp["agent"] / name).read_bytes())
    atomic(backup / "agent.json", old_cfg_bytes)
    report("backup", path=str(backup.relative_to(pp["base"])), files=sorted(before))
    expected = sha_bytes(downloads["rian-v2-agent.py"]) if "rian-v2-agent.py" in downloads else before["rian-v2-agent.py"]
    added = [n for n in downloads if n not in before]
    old_pid = state["pid"]
    try:
        for name, data in downloads.items():
            atomic(pp["agent"] / name, data)
        atomic(pp["config"], new_cfg_bytes)
        since = time.time()
        restart()
        joined = wait_new_agent(pp, since, expected, old_pid)
        health = agent_status(python, agent_file, pp["config"])
    except Exception as err:  # noqa: BLE001 - restore whatever happened
        code = str(err) if isinstance(err, RuntimeError) else type(err).__name__.upper()
        failed_pid = launchd()["pid"]
        for name in added:
            (pp["agent"] / name).unlink(missing_ok=True)
        for name in before:
            atomic(pp["agent"] / name, (backup / name).read_bytes())
        atomic(pp["config"], old_cfg_bytes)
        try:
            restart()
            after = wait_running(failed_pid)
        except Exception:  # noqa: BLE001
            after = {"state": "RESTART_FAILED"}
        report("rolled_back", error=code, launchd=after)
        raise RuntimeError(code + "_ROLLED_BACK") from None
    report("installed", agent_sha256=expected, files=installed(pp["agent"]), kinds_added=add,
           reconnected=joined, validated=health)
    report("inventory", device=DEVICE, inventory=local_inventory(python, pp["agent"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        # Error code only: never a path, a token or configuration content.
        code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__.upper()
        report("error", error=code if re.fullmatch(r"[A-Z][A-Z0-9_:]{2,100}", code) else "INSTALL_FAILED")
        sys.exit(1)
