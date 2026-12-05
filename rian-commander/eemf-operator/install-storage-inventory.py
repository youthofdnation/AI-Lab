"""Install only the approved storage inventory extension in an existing per-user V2 agent."""
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import urllib.request

DEVICE = "DESKTOP-EEMFO3L"
REVISION = "9d712f081cafda9893f80b5e88b5f7d97403d13d"
ORIGINAL = "8b5d60820a5ebb6af4976a7cdab7c51e44050cf464084d5aec5ac4a87483da3e"
DIGESTS = {"rian-v2-agent.py":"4cd3d18a37299f61a73ffd64302acc42758ebf0ea1b17c649fa34763ea447722","storage_inventory.py":"b6590d3f894523b91b1c7cb3b4019fc3880ecb395861f6adc66ca51c03ac3904"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_hash(data):
    return digest(data.replace(b"\r\n", b"\n"))


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        staged = Path(f.name)
    if path.exists():
        os.chmod(staged, path.stat().st_mode & 0o777)
    os.replace(staged, path)


def service(start, base):
    if os.name == "nt":
        verb = "Start" if start else "Stop"
        exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        argv = [str(exe), "-NoProfile", "-NonInteractive", "-Command",
                verb + "-ScheduledTask -TaskName 'RIAN Commander V2 Agent' -ErrorAction Stop"]
    else:
        target = "gui/" + str(os.getuid())
        label = "company.rian.commander.v2.agent"
        argv = (["/bin/launchctl","bootstrap",target,str(Path.home()/"Library/LaunchAgents"/(label+".plist"))] if start
                else ["/bin/launchctl","bootout",target+"/"+label])
    subprocess.run(argv,check=True,capture_output=True,timeout=30)


def main():
    mac = platform.system() == "Darwin"
    if os.name != "nt" and not mac:
        raise RuntimeError("UNSUPPORTED_PLATFORM")
    hosts = {socket.gethostname().casefold(), socket.getfqdn().casefold()}
    if mac:
        hosts.add(subprocess.check_output(["/usr/sbin/scutil","--get","LocalHostName"],text=True).strip().casefold()+".local")
    if DEVICE.casefold() not in hosts:
        raise RuntimeError("DEVICE_MISMATCH")
    base = (Path.home()/"Library/Application Support" if mac else Path(os.environ["LOCALAPPDATA"]))/"RIAN-Commander-V2"
    cfgpath = base/"agent.json"
    agent = base/"agent"/"rian-v2-agent.py"
    collector = agent.with_name("storage_inventory.py")
    if any(p.is_symlink() or getattr(p,"is_junction",lambda:False)() for p in (base,agent.parent,cfgpath,agent,collector)):
        raise RuntimeError("INVALID_INSTALL_PATH")
    oldcfg = cfgpath.read_bytes()
    cfg = json.loads(oldcfg.decode("utf-8-sig"))
    if cfg["device_id"] != DEVICE or not isinstance(cfg["allowed_kinds"],list):
        raise RuntimeError("PROFILE_MISMATCH")
    old = agent.read_bytes()
    if source_hash(old) not in (ORIGINAL,DIGESTS[agent.name]):
        raise RuntimeError("INSTALLED_AGENT_REVISION_DIFFERS")
    if collector.exists() and source_hash(collector.read_bytes()) != DIGESTS[collector.name]:
        raise RuntimeError("EXISTING_COLLECTOR_DIFFERS")
    if "storage.inventory" not in cfg["allowed_kinds"] or source_hash(old)!=DIGESTS[agent.name] or not collector.exists():
        payload = {}
        for name, expected in DIGESTS.items():
            url = "https://raw.githubusercontent.com/youthofdnation/AI-Lab/"+REVISION+"/rian-commander/eemf-operator/"+name
            with urllib.request.urlopen(url,timeout=20) as reply:
                data = reply.read(256*1024+1)
            if len(data)>256*1024 or digest(data)!=expected:
                raise RuntimeError("PACKAGE_DIGEST_MISMATCH")
            compile(data,name,"exec")
            payload[name] = data
        jobs = Path(cfg["state_dir"])/"jobs"
        def idle():
            if jobs.exists() and any(p.is_dir() for p in jobs.iterdir()):
                raise RuntimeError("ACTIVE_AGENT_JOB")
        idle()
        newcfg = {**cfg,"allowed_kinds":list(dict.fromkeys([*cfg["allowed_kinds"],"storage.inventory"]))}
        backup = base/"backups"/("inventory-"+ORIGINAL[:12])
        backup.mkdir(parents=True,mode=0o700,exist_ok=True)
        rollback = backup/agent.name
        if not rollback.exists():
            with rollback.open("xb") as f:
                f.write(old)
        service(False,base)
        edited_config = False
        try:
            idle()
            if cfgpath.read_bytes()!=oldcfg or agent.read_bytes()!=old:
                raise RuntimeError("PROFILE_CHANGED_DURING_INSTALL")
            atomic(collector,payload[collector.name])
            atomic(agent,payload[agent.name])
            atomic(cfgpath,json.dumps(newcfg,ensure_ascii=False,indent=2).encode("utf-8"))
            edited_config = True
            service(True,base)
        except BaseException:
            if edited_config:
                atomic(cfgpath,oldcfg)
            if source_hash(agent.read_bytes())==DIGESTS[agent.name]:
                atomic(agent,old)
            service(True,base)
            raise
    sys.path.insert(0,str(agent.parent))
    from storage_inventory import inventory
    print(json.dumps({"device":DEVICE,"inventory":inventory(),"revision":REVISION},ensure_ascii=True))


if __name__ == "__main__":
    main()
