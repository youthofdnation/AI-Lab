"""Opt-in local mTLS benchmark; both endpoints share this process and temporary volume."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import shutil
import time
import threading

spec = importlib.util.spec_from_file_location("harness", Path(__file__).with_name("direct-transfer.test.py"))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
d = harness.direct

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
        start = time.perf_counter()
        cpu = time.process_time()
        rates = []
        cut = interrupt_mib * 1024**2 if interrupt_mib else 0
        if cut and not 0 < cut < n:
            raise ValueError("INVALID_INTERRUPTION_OFFSET")
        first_after_restart = None
        def observe(index,size,dt):
            nonlocal first_after_restart
            if resumed and first_after_restart is None:
                first_after_restart = index*d.CHUNK
            rates.append(size/max(dt, 1e-9))
            if cut and not resumed and (index+1)*d.CHUNK >= cut:
                raise ConnectionAbortedError("TEST_DISCONNECT_AFTER_ACK")
        def renew(old):
            return d.issue_grant(case.secret,dict(old,expires=int(time.time())+895))
        args = dict(address=case.url,tls_context=case.client_tls,grant=token,
                    source_root=case.source,relative_path=path.name,progress=observe,renew=renew)
        resumed = False
        try:
            result = d.send_file(**args)
        except ConnectionAbortedError as exc:
            if str(exc) != "TEST_DISCONNECT_AFTER_ACK":
                raise
            address = case.server.server_address
            case.server.shutdown()
            case.server.server_close()
            receiver = d.DirectReceiver(address,tls_context=case.server_tls,secret=case.secret,target_device="eem",
                root_id="external-1",destination_root=case.dest,mount_anchor=case.dest.anchor,allow_loopback=True)
            threading.Thread(target=receiver.serve_forever,daemon=True).start()
            case.addCleanup(receiver.server_close)
            case.addCleanup(receiver.shutdown)
            resumed = True
            result = d.send_file(**args)
            if first_after_restart != ((cut+d.CHUNK-1)//d.CHUNK)*d.CHUNK:
                raise RuntimeError("RESUME_POSITION_MISMATCH")
        wall = time.perf_counter() - start
        spent = time.process_time() - cpu
        if result["state"] != "DELIVERED" or d.file_sha(case.dest/path.name) != claims["sha256"]:
            raise RuntimeError("INTEGRITY_CHECK_FAILED")
        return dict(bytes=n, resumed_from_bytes=first_after_restart, elapsed_s=wall, cpu_s=spent, mean_MB_s=n/wall/1e6,
                    fastest_chunk_MB_s=max(rates)/1e6, sha256=claims["sha256"], transport="loopback-mTLS")
    finally:
        case.doCleanups()

if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("gb", type=int, choices=[1,10,30,50], nargs="+")
    args.add_argument("--gib",action="store_true")
    args.add_argument("--interrupt-mib",type=int)
    options = args.parse_args()
    for size in options.gb:
        print(json.dumps(bench(size,gib=options.gib,interrupt_mib=options.interrupt_mib)), flush=True)
