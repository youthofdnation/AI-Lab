"""Native Messaging host. No inbound socket, command interpreter, URL or header input."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys

DOMAIN = "rian-memory-lab-staging.up.railway.app"
ENDPOINT = "/v2/rooms/api/bridge/chrome"
ALLOWED = {
    "hello": set(),
    "watch": {"grant", "ready", "markers"},
    "input": {"grant", "provider", "url", "question", "answer", "qhash", "ahash", "attachments"},
    "claim": {"id", "step", "url", "text"},
    "capture": {"id", "step", "url", "question", "answer", "qhash", "ahash"},
    "verified": {"id", "step", "url", "question", "answer"},
    "fail": {"id", "step", "reason"},
}


def packet(reader):
    header = reader.read(4)
    if not header:
        return None
    size, = struct.unpack("<I", header)
    if not 0 < size <= 524288:
        raise ValueError()
    raw = reader.read(size)
    if len(raw) != size:
        raise EOFError()
    data = json.loads(raw.decode("utf-8"))
    fields = ALLOWED[data["op"]] | {"op", "profile"}
    if set(data) != fields or not re.fullmatch("[a-f0-9-]{36}", data["profile"]):
        raise ValueError()
    data["host"] = socket.gethostname()
    return data


def respond(writer, data):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > 524288:
        raise ValueError()
    writer.write(struct.pack("<I", len(raw)) + raw)
    writer.flush()


def call(data, device_file):
    # The configured credential belongs to a registered V2 device. No owner password,
    # Chrome profile data, cookies, OAuth client or legacy approval token is read.
    path = Path(device_file)
    if not path.is_absolute() or path.is_symlink() or path.stat().st_size > 300:
        raise ValueError()
    token = path.read_text(encoding="ascii").strip()
    if not re.fullmatch("[A-Za-z0-9_-]{40,256}", token):
        raise ValueError()
    conn = http.client.HTTPSConnection(DOMAIN, timeout=12)
    try:
        conn.request("POST", ENDPOINT, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            return {"error": "CHROME_REJECTED"}
        obj = json.loads(response.read(524289))
        if not isinstance(obj, dict):
            raise ValueError()
        return obj
    finally:
        conn.close()


def main():
    try:
        if sys.platform == "win32":
            import msvcrt
            for stream in (sys.stdin, sys.stdout):
                msvcrt.setmode(stream.fileno(), os.O_BINARY)
        settings = json.loads(Path(__file__).with_name("binding.json").read_text(encoding="utf-8"))
        if sys.argv[1] != settings["origin"]:
            raise ValueError()
        while True:
            data = packet(sys.stdin.buffer)
            if data is None:
                return
            respond(sys.stdout.buffer, call(data, settings["device_file"]))
    except Exception:
        result = {"error": "NATIVE_UNAVAILABLE"}
    respond(sys.stdout.buffer, result)


if __name__ == "__main__":
    main()
