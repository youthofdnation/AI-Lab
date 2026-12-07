"""macOS CI check: real Playwright Chromium inside the exact sandbox profile the SALPION shard runner uses.

Run on a Mac (CI) with playwright==1.60.0 installed in this interpreter. It downloads Chromium into a temporary
folder (outside the sandbox, as the runner's setup step does), then starts a child Python under sandbox-exec with
rian_fleet_tasks.sandbox_profile() and checks, from inside: a headless browser opens a page served on loopback;
the browser cannot reach the internet; the test process cannot read a file under the RIAN agent's folder, cannot
write outside its run folder, and cannot connect out. Exit 0 only when every check holds. No secrets, no SALPION code.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rian_fleet_tasks as F  # noqa: E402

CHILD = r'''
import http.server, json, os, socket, sys, threading
from playwright.sync_api import sync_playwright
out = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>loopback-ok</title></head><body>synthetic</body></html>"
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    page = b.new_page()
    page.goto("http://127.0.0.1:%d/" % srv.server_address[1], timeout=30000)
    out["loopback_page"] = page.title()
    try:
        page.goto("https://example.com/", timeout=15000)
        out["internet_page"] = "REACHED"
    except Exception as e:
        out["internet_page"] = "BLOCKED"
    out["browser_version"] = b.version
    b.close()
try:
    open(os.environ["SECRET_PATH"]).read(); out["secret"] = "READ"
except OSError:
    out["secret"] = "BLOCKED"
try:
    open(os.environ["ESCAPE_PATH"], "w").write("x"); out["escape_write"] = "WRITTEN"
except OSError:
    out["escape_write"] = "BLOCKED"
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close(); out["tcp_out"] = "OPEN"
except OSError:
    out["tcp_out"] = "BLOCKED"
open(os.path.join(os.environ["RUN_DIR"], "inside.txt"), "w").write("ok")
out["run_dir_write"] = "OK"
print("RESULT " + json.dumps(out), flush=True)
'''


def main():
    if sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK):
        print("skip: needs macOS with /usr/bin/sandbox-exec")
        return 0
    ws = Path(tempfile.mkdtemp(prefix="salpion-sandbox-"))
    secret_dir = Path.home() / "Library" / "Application Support" / "RIAN-Commander-V2" / "sandbox-browser-check"
    escape = Path.home() / ("rian-sandbox-browser-escape-%d.txt" % os.getpid())
    try:
        browsers, run_dir, repo = ws / "ms-playwright", ws / "runs" / "check", ws / "qa-repo"
        for d in (run_dir / "tmp", run_dir / "home", repo):
            d.mkdir(parents=True)
        secret_dir.mkdir(parents=True, exist_ok=True)
        (secret_dir / "token").write_text("must not be readable from the sandbox")
        env = dict(os.environ, PLAYWRIGHT_BROWSERS_PATH=str(browsers))
        subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"], check=True, env=env, timeout=900)
        (run_dir / "sandbox.sb").write_text(F.sandbox_profile(Path.home(), run_dir, repo), "utf-8")
        child_env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(run_dir / "home"), "TMPDIR": str(run_dir / "tmp"),
                     "PLAYWRIGHT_BROWSERS_PATH": str(browsers), "SECRET_PATH": str(secret_dir / "token"), "ESCAPE_PATH": str(escape),
                     "RUN_DIR": str(run_dir), "LANG": "en_US.UTF-8"}
        p = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(run_dir / "sandbox.sb"), sys.executable, "-c", CHILD],
                           cwd=str(repo), env=child_env, capture_output=True, text=True, timeout=300)
        print(p.stdout[-3000:])
        print(p.stderr[-3000:], file=sys.stderr)
        line = next((x for x in p.stdout.splitlines() if x.startswith("RESULT ")), None)
        if p.returncode or not line:
            print("::error title=salpion-sandbox-browser::the sandboxed browser run failed (exit %s)" % p.returncode)
            return 1
        r = json.loads(line[len("RESULT "):])
        want = {"loopback_page": "loopback-ok", "internet_page": "BLOCKED", "secret": "BLOCKED", "escape_write": "BLOCKED",
                "tcp_out": "BLOCKED", "run_dir_write": "OK"}
        bad = {k: r.get(k) for k, v in want.items() if r.get(k) != v}
        print("::notice title=salpion-sandbox-browser::%s" % json.dumps(r))
        if bad or escape.exists() or not (run_dir / "inside.txt").exists():
            print("::error title=salpion-sandbox-browser::unexpected %s" % json.dumps(bad))
            return 1
        return 0
    finally:
        shutil.rmtree(ws, ignore_errors=True)
        shutil.rmtree(secret_dir, ignore_errors=True)
        if escape.exists():
            escape.unlink()


if __name__ == "__main__":
    sys.exit(main())
