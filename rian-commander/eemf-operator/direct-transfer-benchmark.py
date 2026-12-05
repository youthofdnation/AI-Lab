"""Opt-in dense synthetic loopback mTLS benchmark; never a device-pair claim.

Uses the existing test CA/receiver, no public bind or production grant. Output
contains resource measurements and hashes, never keys, tokens or real data.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import time
from uuid import uuid4

import psutil


def run(size_gb, work_root, result_path, rate_mib_s=128):
    root = Path(work_root).resolve(strict=True)
    if root.name != ".synthetic-transfer" or root.is_symlink():
        raise RuntimeError("EXPLICIT_SYNTHETIC_WORKSPACE_REQUIRED")
    size = size_gb * 1_000_000_000  # Decimal GB, not GiB.
    required = 2 * size + 64 * 1024**3
    if shutil.disk_usage(root).free < required:
        raise RuntimeError("BENCHMARK_DISK_HEADROOM_REQUIRED")
    if psutil.virtual_memory().available < 4 * 1024**3:
        raise RuntimeError("BENCHMARK_RAM_HEADROOM_REQUIRED")
    proc = psutil.Process()
    if os.name == "nt":
        proc.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    spec = importlib.util.spec_from_file_location("direct_tests", Path(__file__).with_name("direct-transfer.test.py"))
    test_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(test_module)
    direct = test_module.direct
    tempfile.tempdir = str(root)
    fixture = test_module.DirectTransferTest()
    fixture.setUp()
    owned = Path(fixture.tmp.name).resolve(strict=True)
    if not owned.is_relative_to(root) or owned == root:
        raise RuntimeError("UNSAFE_TEMP_ROOT")
    cancel, stop_monitor = threading.Event(), threading.Event()
    measurements = {"peak_rss_bytes": 0, "peak_private_bytes": 0,
                    "minimum_available_ram_bytes": psutil.virtual_memory().available,
                    "peak_process_cpu_percent": 0, "peak_system_cpu_percent": 0,
                    "sample_count": 0}
    latest = {}
    started = time.monotonic()
    io_before = proc.io_counters()._asdict()
    cpu_before = proc.cpu_times()
    output = {"size_bytes": size, "size_decimal_gb": size_gb, "transport": "LOOPBACK_TEST",
              "physical_device_transfer": False, "tls": "mutual TLS", "rate_limit_mib_s": rate_mib_s,
              "started_at_utc": datetime.now(timezone.utc).isoformat(), "state": "GENERATING"}
    output["data_plane_sha256_at_start"] = hashlib.sha256(Path(direct.__file__).read_bytes()).hexdigest()

    def monitor():
        proc.cpu_percent()
        psutil.cpu_percent()
        while not stop_monitor.wait(0.5):
            mem = proc.memory_info()
            available = psutil.virtual_memory().available
            measurements["peak_rss_bytes"] = max(measurements["peak_rss_bytes"], mem.rss)
            measurements["peak_private_bytes"] = max(measurements["peak_private_bytes"], getattr(mem, "private", mem.vms))
            measurements["minimum_available_ram_bytes"] = min(measurements["minimum_available_ram_bytes"], available)
            measurements["peak_process_cpu_percent"] = max(measurements["peak_process_cpu_percent"], proc.cpu_percent())
            measurements["peak_system_cpu_percent"] = max(measurements["peak_system_cpu_percent"], psutil.cpu_percent())
            measurements["sample_count"] += 1
            if available < 4 * 1024**3:
                measurements["stop_reason"] = "HOST_RAM_HEADROOM_LOST"
                cancel.set()

    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    last_print = [0.0]

    def telemetry(event):
        latest.update(event)
        if time.monotonic() - last_print[0] >= 15 or event["state"] in ("VERIFYING", "DELIVERED"):
            print(json.dumps({"size_gb": size_gb, **event}), flush=True)
            last_print[0] = time.monotonic()

    try:
        source = fixture.source / "synthetic.bin"
        block = os.urandom(direct.CHUNK)
        digest = hashlib.sha256()
        generated = 0
        generation_start = time.monotonic()
        with source.open("xb") as stream:
            while generated < size:
                if cancel.is_set():
                    raise RuntimeError("HOST_RAM_HEADROOM_LOST")
                chunk = block[:min(len(block), size - generated)]
                stream.write(chunk)
                digest.update(chunk)
                generated += len(chunk)
                # Bounded writer load protects the shared workstation.
                delay = generated / (rate_mib_s * 1024**2) - (time.monotonic() - generation_start)
                if delay > 0:
                    cancel.wait(delay)
            stream.flush()
            os.fsync(stream.fileno())
        output["generation_seconds"] = time.monotonic() - generation_start
        output["sha256"] = digest.hexdigest()
        output["dense_file_bytes"] = source.stat().st_size
        claims = {"id": str(uuid4()), "source_device": "synthetic-source", "target_device": "eem",
                  "root_id": "external-1", "relative_path": "synthetic.bin", "size": size,
                  "sha256": digest.hexdigest(), "expires": int(time.time()) + 890,
                  "source_cert_sha256": fixture.client_sha}
        grant = direct.issue_grant(fixture.secret, claims)
        transfer_started = time.monotonic()
        result = direct.send_file(address=fixture.url, tls_context=fixture.client_tls, grant=grant,
            source_root=fixture.source, relative_path="synthetic.bin", rate_limit_bps=rate_mib_s * 1024**2,
            telemetry=telemetry, cancel_event=cancel)
        output["transfer_seconds_including_source_and_destination_hash"] = time.monotonic() - transfer_started
        output["effective_mib_s"] = size / output["transfer_seconds_including_source_and_destination_hash"] / 1024**2
        output["state"] = result["state"]
        output["source_preserved"] = source.is_file() and direct.file_sha(source) == claims["sha256"]
        output["destination_sha256"] = direct.file_sha(fixture.dest / "synthetic.bin")
        output["integrity_verified"] = output["source_preserved"] and output["destination_sha256"] == claims["sha256"]
        output["maximum_payload_files_bytes"] = 2 * size
        output["progress"] = latest.copy()
    except Exception as exc:
        output["state"] = "FAILED"
        output["error_code"] = str(exc) if isinstance(exc, (direct.DirectError, RuntimeError)) else type(exc).__name__
    finally:
        stop_monitor.set()
        thread.join(2)
        output.update(measurements)
        output["total_seconds"] = time.monotonic() - started
        cpu_after = proc.cpu_times()
        output["process_cpu_seconds"] = cpu_after.user + cpu_after.system - cpu_before.user - cpu_before.system
        output["process_io_delta"] = {k: v - io_before.get(k, 0) for k, v in proc.io_counters()._asdict().items()}
        output["disk_io_note"] = "Process I/O counters include cached file I/O and sockets; not physical disk bytes."
        fixture.doCleanups()
        output["synthetic_files_removed"] = not owned.exists()
        output["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        Path(result_path).write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(output), flush=True)
    return output["state"] == "DELIVERED" and output.get("integrity_verified", False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size-gb", type=int, choices=(1, 10, 50), required=True)
    parser.add_argument("--work-root", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--rate-mib-s", type=int, choices=(64, 128, 192), default=128)
    args = parser.parse_args()
    raise SystemExit(0 if run(args.size_gb, args.work_root, args.result, args.rate_mib_s) else 1)
