"""Opt-in loopback mTLS benchmark with disposable keys and a temporary volume."""
import argparse
import importlib.util
import json
from pathlib import Path
import os
import shutil
import time
import subprocess
import sys
import ssl

spec = importlib.util.spec_from_file_location("harness", Path(__file__).with_name("direct-transfer.test.py"))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
d = harness.direct

def serve_synthetic_peer():
    cfg = json.loads(sys.stdin.readline())
    base = Path(cfg["base"])
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH,cafile=str(base/"ca.pem"))
    ctx.load_cert_chain(base/"server.pem",base/"server.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    with d.DirectReceiver(("127.0.0.1",cfg["port"]),tls_context=ctx,public_key=d.Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public_key"])),
                          target_device="eem",root_id="external-1",destination_root=base/"dest",
                          mount_anchor=base.anchor,allow_loopback=True) as server:
        print("READY",flush=True)
        server.serve_forever()


def spawn_peer(case):
    peer = subprocess.Popen([sys.executable,"-B",__file__,"--synthetic-peer"],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    def close():
        if peer.poll() is None:
            peer.terminate()
        peer.wait(timeout=10)
        peer.stdout.close()
    case.addCleanup(close)
    try:
        peer.stdin.write(json.dumps(dict(base=case.tmp.name,port=case.server.server_address[1],
                                         public_key=case.public_key.public_bytes_raw().hex()))+"\n")
    finally:
        peer.stdin.close()
    if peer.stdout.readline().strip() != "READY":
        raise RuntimeError("SYNTHETIC_PEER_START_FAILED")
    return peer


def bench(gb, *, gib=False, interrupt_mib=None):
    case = harness.DirectTransferTest()
    try:
        case.setUp()
        n = gb * (1024**3 if gib else 10**9)
        if shutil.disk_usage(case.dest).free < 2*n + 10*1024**3:
            raise RuntimeError("INSUFFICIENT_BENCHMARK_SPACE")
        path = case.source / "bench.bin"
        buf = os.urandom(d.CHUNK)
        with path.open("xb") as f:
            remaining = n
            while remaining:
                remaining -= f.write(buf[:min(remaining, len(buf))])
        token, claims = case.grant(path.name, expires=int(time.time()) + 895)
        peer = None
        receiver_pids = []
        if interrupt_mib:
            case.server.shutdown()
            case.server.server_close()
            peer = spawn_peer(case)
            receiver_pids.append(peer.pid)
        start = time.perf_counter()
        cpu = time.process_time()
        rates = []
        cut = interrupt_mib * 1024**2 if interrupt_mib else 0
        if cut and not 0 < cut < n:
            raise ValueError("INVALID_INTERRUPTION_OFFSET")
        first_after_restart = None
        disconnected = False
        def observe(index,size,dt):
            nonlocal first_after_restart, disconnected
            if resumed and first_after_restart is None:
                first_after_restart = index*d.CHUNK
            rates.append(size/max(dt, 1e-9))
            if cut and not resumed and not disconnected and (index+1)*d.CHUNK >= cut:
                peer.terminate()
                peer.wait(timeout=10)
                disconnected = True
        def renew(old):
            return harness.issue_grant(case.signer,dict(old,expires=int(time.time())+895))
        args = dict(address=case.url,tls_context=case.client_tls,grant=token,
                    source_root=case.source,relative_path=path.name,progress=observe,renew=renew)
        resumed = False
        try:
            result = d.send_file(public_key=case.public_key, **args)
        except (OSError,d.http.client.HTTPException):
            if not disconnected:
                raise
            peer = spawn_peer(case)
            receiver_pids.append(peer.pid)
            resumed = True
            result = d.send_file(public_key=case.public_key, **args)
            if first_after_restart != ((cut+d.CHUNK-1)//d.CHUNK)*d.CHUNK:
                raise RuntimeError("RESUME_POSITION_MISMATCH")
        if cut and not resumed:
            raise RuntimeError("SYNTHETIC_DISCONNECT_NOT_OBSERVED")
        wall = time.perf_counter() - start
        spent = time.process_time() - cpu
        if result["state"] != "DELIVERED" or d.file_sha(case.dest/path.name) != claims["sha256"]:
            raise RuntimeError("INTEGRITY_CHECK_FAILED")
        return dict(bytes=n, receiver_pids=receiver_pids, resumed_from_bytes=first_after_restart, elapsed_s=wall, sender_process_cpu_s=spent, mean_MB_s=n/wall/1e6,
                    fastest_chunk_MB_s=max(rates)/1e6, sha256=claims["sha256"], transport="loopback-mTLS")
    finally:
        case.doCleanups()

if __name__ == "__main__":
    if sys.argv[1:] == ["--synthetic-peer"]:
        serve_synthetic_peer()
        sys.exit()
    args = argparse.ArgumentParser()
    args.add_argument("gb", type=int, choices=[1,10,30,50], nargs="+")
    args.add_argument("--gib",action="store_true")
    args.add_argument("--interrupt-mib",type=int)
    options = args.parse_args()
    for size in options.gb:
        print(json.dumps(bench(size,gib=options.gib,interrupt_mib=options.interrupt_mib)), flush=True)
