#!/usr/bin/env python3
"""
RIAN Commander V2 — Business Website Native Messaging Host (company.rian.bizweb_v2).
Stdio-only bridge between local Chrome extension and the PC V2 agent's private IPC folder.
No inbound TCP/HTTP port. Never reads browser profiles, cookies, or credentials.
"""
from __future__ import annotations

import json
import os
import re
import struct
import sys
from pathlib import Path

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_PACKET = 8 * 1024 * 1024


def read_packet(reader):
    header = reader.read(4)
    if not header:
        return None
    (size,) = struct.unpack("<I", header)
    if not 0 < size <= MAX_PACKET:
        raise ValueError("PACKET_SIZE")
    raw = reader.read(size)
    if len(raw) != size:
        raise EOFError("TRUNCATED")
    return json.loads(raw.decode("utf-8"))


def write_packet(writer, obj):
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_PACKET:
        raw = json.dumps({"ok": False, "error": "RESPONSE_TOO_LARGE"}).encode("utf-8")
    writer.write(struct.pack("<I", len(raw)) + raw)
    writer.flush()


def handle_message(msg: dict, settings: dict) -> dict:
    op = msg.get("op")
    ipc_dir = Path(settings["ipc_dir"])
    ipc_dir.mkdir(parents=True, exist_ok=True)
    allowed_origins = set(settings.get("allowed_origins") or [])

    if op == "poll":
        for req_file in sorted(ipc_dir.glob("req-*.json")):
            job_id = req_file.stem[4:]
            if not UUID.fullmatch(job_id):
                continue
            res_file = ipc_dir / f"res-{job_id}.json"
            inflight = ipc_dir / f".inflight-{job_id}"
            if res_file.exists() or inflight.exists():
                continue
            data = json.loads(req_file.read_text(encoding="utf-8"))
            if data.get("origin") not in allowed_origins:
                res_file.write_text(json.dumps({"ok": False, "error": "ORIGIN_DENIED_BY_HOST"}), encoding="utf-8")
                continue
            inflight.write_text("1", encoding="utf-8")
            return {"ok": True, "request": data}
        return {"ok": True, "request": None}

    if op == "complete":
        job_id = str(msg.get("job_id") or "")
        if not UUID.fullmatch(job_id):
            return {"ok": False, "error": "INVALID_JOB_ID"}
        res_file = ipc_dir / f"res-{job_id}.json"
        tmp = ipc_dir / f".res-{job_id}.tmp"
        tmp.write_text(json.dumps(msg.get("response") or {"ok": False, "error": "EMPTY"}, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, res_file)
        inflight = ipc_dir / f".inflight-{job_id}"
        if inflight.exists():
            try:
                inflight.unlink()
            except OSError:
                pass
        return {"ok": True}

    return {"ok": False, "error": "UNKNOWN_OP"}


def main():
    if sys.platform == "win32":
        import msvcrt
        for stream in (sys.stdin, sys.stdout):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    settings = json.loads(Path(__file__).with_name("binding.json").read_text(encoding="utf-8"))
    if len(sys.argv) < 2 or sys.argv[1] != settings["origin"]:
        write_packet(sys.stdout.buffer, {"ok": False, "error": "ORIGIN_MISMATCH"})
        return
    while True:
        try:
            msg = read_packet(sys.stdin.buffer)
            if msg is None:
                return
            reply = handle_message(msg, settings)
            write_packet(sys.stdout.buffer, reply)
        except Exception as err:
            write_packet(sys.stdout.buffer, {"ok": False, "error": "HOST_" + type(err).__name__.upper()})
            return


if __name__ == "__main__":
    main()
