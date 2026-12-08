"""Owner-run Mac enrollment for the Commander direct transfer profile."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading

DEVICE = "Oui-MacStudio.local"
LABEL = "company.rian.commander.direct-transfer"
ENGINE = "639244127f453b25d851834150abeccf943d0c60"
ORIGIN = "https://raw.githubusercontent.com/youthofdnation/AI-Lab"
FILES = {
    "direct_profile.py": "2a85a52502b37ad67e627de6cf724d1374f30653d8b47659996ed6ad268c6b9e",
    "storage_inventory.py": "6071b0425094ec1101b29213e8357b78cacbb5cd208b3558e228bf2e6f14badd",
    "direct_credentials.py": "93bde088c399c1de6a992e3de12a8e9aa300331a929966d069be0f53b021cb57",
    "direct-transfer.py": "59adf63f14a8ecc51fbb5209d46dc31360cfd53e731d5a0f8dd0fe86dc557d7f",
}
VOLUME = "C9BC39D0-1DBA-4837-A9C2-09DBE73BCE62"
MOUNT = Path("/Volumes/Samsung MZVL22T0HBLB-00B00 Media")
BASE = Path.home() / "Library/Application Support/RIAN-Commander-Direct"
EXCHANGE = Path.home() / "RIAN-Direct-Enrollment"
TAILNET = ipaddress.ip_network("100.64.0.0/10")
OPENSSL = "/usr/bin/openssl"


def private_directory(path):
    if path != path.resolve():
        raise ValueError("SYMLINK_DENIED")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("PRIVATE_DIRECTORY_REQUIRED")


def install_once(path, data):
    """Publish a complete new file exclusively; retries verify the original."""
    if path.is_symlink():
        raise ValueError("SYMLINK_DENIED")
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(data)
        temp.flush()
        os.fsync(temp.fileno())
        try:
            os.link(temp.name, path)
        except FileExistsError:
            if not path.is_file() or path.read_bytes() != data:
                raise ValueError("EXISTING_FILE_CONFLICT: " + path.name)


def command(args, timeout=25):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout).stdout


def tailscale_identity():
    for name in ("/Applications/Tailscale.app/Contents/MacOS/Tailscale",
                 "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"):
        if Path(name).is_file():
            details = json.loads(command([name, "status", "--json"]))
            peer = details.get("Self") or {}
            if details.get("BackendState") == "Running" and peer.get("HostName","").lower().removesuffix(".local") == DEVICE.lower().removesuffix(".local"):
                for value in peer.get("TailscaleIPs", []):
                    if ipaddress.ip_address(value) in TAILNET:
                        return name, value
    raise ValueError("REGISTERED_TAILSCALE_IDENTITY_REQUIRED")


def csr_request(base, address):
    if ipaddress.ip_address(address) not in TAILNET:
        raise ValueError("TAILNET_IPV4_REQUIRED")
    dest = base / "identity"
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=base) as scratch:
            stage = Path(scratch) / "identity"
            stage.mkdir(mode=0o700)
            key, csr, config = stage/"device.key", stage/"device.csr", stage/"openssl.cnf"
            config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\nCN="+DEVICE+
                              "\n[ext]\nsubjectAltName=IP:"+address+"\n", encoding="ascii")
            command([OPENSSL,"ecparam","-name","prime256v1","-genkey","-noout","-out",str(key)])
            key.chmod(0o600)
            install_once(stage/"agent.token",secrets.token_urlsafe(48).encode("ascii"))
            command([OPENSSL,"req","-new","-sha256","-key",str(key),"-config",str(config),"-out",str(csr)])
            (stage/"address").write_text(address, encoding="ascii")
            stage.rename(dest)
    private_directory(dest)
    for name in ("device.key","device.csr","address","agent.token"):
        path=dest/name
        if path.is_symlink() or not path.is_file() or path.stat().st_uid!=os.getuid():
            raise ValueError("INVALID_LOCAL_IDENTITY")
    if any((dest/name).stat().st_mode & 0o077 for name in ("device.key","agent.token")) or (dest/"address").read_text("ascii") != address:
        raise ValueError("IDENTITY_CHANGED_REENROLLMENT_REQUIRED")
    csr = str(dest/"device.csr")
    command([OPENSSL,"req","-in",csr,"-verify","-noout"])
    if command([OPENSSL,"req","-in",csr,"-noout","-pubkey"]) != command([OPENSSL,"pkey","-in",str(dest/"device.key"),"-pubout"]):
        raise ValueError("CSR_KEY_MISMATCH")
    der = command([OPENSSL,"req","-in",csr,"-outform","DER"])
    return {"device":DEVICE,"address":address,"roles":["source","receiver"],
            "csr_sha256":hashlib.sha256(der).hexdigest(),"csr_pem":Path(csr).read_text("ascii"),
            "agent_token_sha256":hashlib.sha256((dest/"agent.token").read_bytes()).hexdigest(),
            "requested_volume_id":VOLUME,"engine_commit":ENGINE}


def ensure_engine(base):
    library = base / ENGINE
    private_directory(library)
    for name, digest in FILES.items():
        target = library / name
        if target.is_symlink():
            raise ValueError("SYMLINK_DENIED")
        data = target.read_bytes() if target.exists() else command(
            ["/usr/bin/curl","--fail","--silent","--show-error","--proto","=https","--max-time","40",
             f"{ORIGIN}/{ENGINE}/rian-commander/eemf-operator/{name}"], timeout=45)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("ENGINE_HASH_MISMATCH: " + name)
        if not target.exists():
            install_once(target, data)
    return library


def publish_request(address):
    private_directory(EXCHANGE)
    request = csr_request(BASE, address)
    install_once(EXCHANGE/"mac-request.json", (json.dumps(request,indent=2)+"\n").encode())
    return request["csr_sha256"]


def validate_profile(cfg, address, tailscale):
    if cfg.get("device_id") != DEVICE or set(cfg) != {"device_id","relay_url","direct_transfer"}:
        raise ValueError("INVALID_DEVICE_PROFILE")
    profile = cfg["direct_transfer"]
    if not isinstance(profile,dict) or set(profile)-{"control_origin","token_file","source","receiver"}:
        raise ValueError("INVALID_DIRECT_PROFILE")
    if not profile.get("control_origin") or profile["control_origin"] != cfg["relay_url"] or not profile["control_origin"].startswith("https://"):
        raise ValueError("ISOLATED_CONTROL_REQUIRED")
    def credential(path):
        p=Path(path)
        if not p.is_absolute() or p!=p.resolve(strict=True) or not p.is_relative_to(BASE) or not p.is_file():
            raise ValueError("LOCAL_DIRECT_CREDENTIAL_REQUIRED")
    if Path(profile["token_file"])!=BASE/"identity/agent.token":
        raise ValueError("DEDICATED_DEVICE_TOKEN_REQUIRED")
    credential(profile["token_file"])
    def project_root(path):
        p=Path(path)
        if p!=p.resolve(strict=True) or not p.is_dir() or (MOUNT/"RIAN-Storage") not in p.parents:
            raise ValueError("APPROVED_EXTERNAL_PROJECT_REQUIRED")
    roles = [r for r in ("source","receiver") if r in profile]
    if not roles:
        raise ValueError("DIRECT_ROLE_REQUIRED")
    for role in roles:
        spec=profile[role]
        if Path(spec["key"])!=BASE/"identity/device.key":
            raise ValueError("DEVICE_KEY_REQUIRED")
        for field in ("ca","crl","certificate","key"):
            credential(spec[field])
        if role=="receiver":
            if spec["address"]!=address or spec["mount"]!=str(MOUNT) or spec["volume_id"]!=VOLUME or spec.get("storage_role","CENTRAL")!="CENTRAL":
                raise ValueError("RECEIVER_IDENTITY_MISMATCH")
            credential(spec["verification_key_file"])
            project_root(spec["root"])
        else:
            if spec["tailscale_binary"]!=tailscale:
                raise ValueError("REGISTERED_TAILSCALE_REQUIRED")
            for root_id,path in spec["roots"].items():
                project_root(path)
                binding=spec.get("volume_roots",{}).get(root_id,{})
                if binding.get("role")!="CENTRAL" or binding.get("volume_id")!=VOLUME or binding.get("mount")!=str(MOUNT):
                    raise ValueError("SOURCE_VOLUME_MISMATCH")


def worker():
    import fcntl
    private_directory(BASE)
    lock_path=BASE/"agent.lock"
    fd=os.open(lock_path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    with os.fdopen(fd,"rb") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return
        ts, address=tailscale_identity()
        digest=publish_request(address)
        config=BASE/"profile.json"
        if not config.exists():
            print("AWAITING_OWNER_ENROLLMENT",digest,flush=True)
            return
        if config.is_symlink() or config.stat().st_uid!=os.getuid() or config.stat().st_mode & 0o077:
            raise ValueError("PRIVATE_PROFILE_REQUIRED")
        cfg=json.loads(config.read_text("utf-8"))
        validate_profile(cfg,address,ts)
        library=ensure_engine(BASE)
        sys.path.insert(0,str(library))
        import direct_profile
        import storage_inventory
        # Bind source-only and receiver roles to the approved disk before opening a socket.
        if not storage_inventory.volume_verifier(MOUNT,VOLUME)(MOUNT):
            raise ValueError("EXTERNAL_VOLUME_NOT_VERIFIED")
        done=threading.Event()
        signal.signal(signal.SIGTERM,lambda *_:done.set())
        close=direct_profile.start(cfg,None)
        try:
            done.wait()
        finally:
            close()


def worker_python():
    interpreter=BASE/"venv/bin/python"
    if not (BASE/"venv").exists():
        command([sys.executable,"-I","-m","venv",str(BASE/"venv")],timeout=120)
    probe=[str(interpreter),"-I","-c","import cryptography; assert cryptography.__version__ == '50.0.2'"]
    if subprocess.run(probe,capture_output=True).returncode:
        command([str(interpreter),"-I","-m","pip","--isolated","install","--disable-pip-version-check",
                 "--only-binary=:all:","--index-url","https://pypi.org/simple","cryptography==50.0.2"],timeout=240)
        command(probe)
    return str(interpreter)


def install():
    if os.getuid()==0:
        raise ValueError("RUN_AS_ENROLLED_USER")
    if DEVICE.lower().removesuffix(".local") not in {v.lower().removesuffix(".local") for v in
            (socket.gethostname(),socket.getfqdn(),command(["/usr/sbin/scutil","--get","LocalHostName"]).decode().strip())}:
        raise ValueError("WRONG_DEVICE")
    private_directory(BASE)
    ensure_engine(BASE)
    interpreter=worker_python()
    runner=BASE/"direct-mac-enroll.py"
    install_once(runner,Path(__file__).read_bytes())
    agents=Path.home()/"Library/LaunchAgents"
    if agents != agents.resolve():
        raise ValueError("SYMLINK_DENIED")
    agents.mkdir(mode=0o700,exist_ok=True)
    plist=agents/(LABEL+".plist")
    install_once(plist,plistlib.dumps({"Label":LABEL,"ProgramArguments":[interpreter,"-I","-B",str(runner),"run"],
        "RunAtLoad":True,"StartInterval":120,"ProcessType":"Background","Umask":0o077}))
    domain="gui/"+str(os.getuid())
    if subprocess.run(["/bin/launchctl","print",domain+"/"+LABEL],capture_output=True).returncode:
        command(["/bin/launchctl","bootstrap",domain,str(plist)])
    try:
        _,address=tailscale_identity()
    except (ValueError,subprocess.SubprocessError):
        print("INSTALLED_WAITING_FOR_TAILSCALE",flush=True)
        return
    # launchd may already be publishing the request. Use its same per-device lock.
    command(["/bin/launchctl","kickstart",domain+"/"+LABEL])
    import time
    request=EXCHANGE/"mac-request.json"
    for _ in range(20):
        if request.is_file() and not request.is_symlink():
            public=json.loads(request.read_text("utf-8"))
            if public.get("address")==address and public.get("device")==DEVICE:
                print("CSR_READY",public["csr_sha256"],request,flush=True)
                return
        time.sleep(0.5)
    print("INSTALLED_ENROLLMENT_PENDING",flush=True)


if __name__=="__main__":
    if sys.platform!="darwin" or sys.version_info<(3,10):
        raise SystemExit("macOS with Python 3.10+ required")
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["install","run"],default="install",nargs="?")
    if parser.parse_args().action=="install":
        install()
    else:
        worker()

