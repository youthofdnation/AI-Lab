"""RIAN Commander V2 remote execution engine: owner-approved shell commands and file operations.

Runs only inside the detached job runner of rian-v2-agent.py, and only for kinds the device owner
enabled locally (config "allowed_kinds") together with a local "exec" policy:

    "exec": {"roots": ["/Users/o/work"], "shells": ["zsh", "bash"], "max_timeout_seconds": 3600,
             "allow_stdin": true, "max_parallel": 4}

What the server approved (one command, or a time-limited session scope) is checked again here:
  - blocked commands (privilege elevation, disk format, power off, security controls, credential
    stores, accounts) are refused whatever the approval;
  - dangerous commands run only with a per-command owner approval, never through a session scope;
  - every working directory and path must resolve (symlinks followed) inside the effective roots,
    which are the local policy roots, narrowed by the session scope when there is one.

This is not a sandbox: a command runs as the signed-in user and can reach anything that user can.
The directory rules bound the starting directory and the file tools, not what a command does.
"""
import base64
import codecs
import fnmatch
import hashlib
import json
import locale
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

EXEC_KINDS = frozenset({"exec.run", "exec.processes", "file.read", "file.list", "file.info", "file.search",
                        "file.write", "file.edit", "file.mkdir", "file.move"})
CAPABILITY = {"exec.run": "run", "exec.processes": "processes", "file.read": "read", "file.list": "read",
              "file.info": "read", "file.search": "search", "file.write": "write", "file.edit": "edit",
              "file.mkdir": "write", "file.move": "write"}
POSIX_SHELLS = {"zsh": ("zsh", ["-l", "-c"]), "bash": ("bash", ["-l", "-c"]), "sh": ("sh", ["-c"])}
WINDOWS_SHELLS = ("powershell", "cmd")
MAX_COMMAND = 8000
MAX_TIMEOUT = 43200
MAX_PATH = 1024
TAIL_BYTES = 8 * 1024
MAX_OUTPUT_FILE = 64 * 1024 * 1024
OUTPUT_LINE = 4000          # characters of output per journal line
MAX_WRITE = 512 * 1024
MAX_EDIT_TEXT = 64 * 1024
MAX_READ_TEXT = 60 * 1024   # wire bytes: results travel as ASCII-escaped JSON (Korean = 6 bytes/char)
MAX_RESULT_WIRE = 70 * 1024
MAX_READ_FILE = 20 * 1024 * 1024
MAX_HASH_FILE = 64 * 1024 * 1024
MAX_LIST = 1000
SEARCH_SECONDS = 20
SEARCH_FILES = 20000
SEARCH_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}

# (level, code, pattern). The same table is in exec-policy.mjs; exec-policy-cases.json checks both.
# Patterns use only syntax that means the same in Python `re` and JavaScript RegExp (flag i).
CMD = r"(?:^|[;&|\n(){}`]|\$\()\s*"
RULES = (
    ("blocked", "PRIVILEGE_ELEVATION", CMD + r"(?:sudo|doas|pkexec|su|runas)(?:\s|$)|start-process\b[^\n]*-verb\s+runas|with\s+administrator\s+privileges"),
    ("blocked", "DISK_FORMAT_OR_PARTITION", r"\bdiskpart\b|\bformat(?:\.com)?\s+[a-z]:|\bmkfs(?:\.\w+)?\b|\b(?:fdisk|gdisk|parted)\b|\bdiskutil\s+(?:erase\w*|partition\w*|zerodisk|secureerase|reformat|apfs\s+delete\w*)|\bdd\b[^\n]*\bof=/dev/|\b(?:clear|initialize)-disk\b|\bformat-volume\b"),
    ("blocked", "POWER_STATE", CMD + r"(?:shutdown|reboot|halt|poweroff)\b|\b(?:stop|restart)-computer\b|" + CMD + r"init\s+[06]\b|\bsystemctl\s+(?:reboot|poweroff|halt|suspend|hibernate)\b"),
    ("blocked", "SECURITY_CONTROL_OFF", r"\bset-mppreference\b[^\n]*-disable|\bcsrutil\s+disable|\bspctl\s+--master-disable|\bnetsh\s+advfirewall\s+set\b[^\n]*\bstate\s+off|\bsystemsetup\s+-setremotelogin"),
    ("blocked", "CREDENTIAL_STORE", r"\bsecurity\s+(?:find|dump)-(?:generic|internet)-password|\bsecurity\s+dump-keychain|mimikatz|\breg\s+save\s+hklm\\(?:sam|security|system)\b|\bcmdkey\s+/list|\bvaultcmd\b"),
    ("blocked", "ACCOUNT_CHANGE", r"\bnet\s+(?:user|localgroup)\b|\bdscl\b|\bsysadminctl\b|\b(?:new|remove|set)-localuser\b|\badd-localgroupmember\b|" + CMD + r"(?:useradd|usermod|userdel|passwd|chpasswd)\b"),
    ("dangerous", "RECURSIVE_DELETE", r"\brm\s+(?:-[a-z]*r[a-z]*\b|-[a-z]+\s+-[a-z]*r|--recursive)|\b(?:rmdir|rd)\s+/s\b|\bdel\b[^\n]*\s/s\b|\bremove-item\b[^\n]*-recurse|\bfind\b[^\n]*\s-delete\b"),
    ("dangerous", "PERMISSION_CHANGE", r"\bch(?:mod|own)\s+(?:-[a-z]*r[a-z]*\b|--recursive)|\bchflags\b|\bicacls\b[^\n]*/(?:grant|reset|setowner|remove)|\btakeown\b|\bset-acl\b"),
    ("dangerous", "REGISTRY_WRITE", r"\breg\s+(?:add|delete|import|load|unload)\b|\b(?:set|new|remove)-itemproperty\b[^\n]*hk(?:lm|cu|cr|u)|\bremove-item\b[^\n]*hk(?:lm|cu|cr)"),
    ("dangerous", "SERVICE_OR_SCHEDULE_CHANGE", r"\bsc(?:\.exe)?\s+(?:create|delete|config|stop|start)\b|\b(?:stop|start|set|new|remove|restart)-service\b|\bschtasks\b[^\n]*/(?:create|delete|change|run|end)\b|\b(?:register|unregister|set|disable|enable)-scheduledtask\b|\blaunchctl\s+(?:load|unload|bootstrap|bootout|remove|disable|enable|kickstart|kill)\b|\bsystemctl\b[^\n]*\b(?:stop|disable|mask|enable|restart|start)\b|\bcrontab\s+(?:-[eri]\b|[^-\s])"),
    ("dangerous", "BROAD_PROCESS_KILL", r"\bkillall\b|\bpkill\b|\bkill\s+-(?:9|kill)\b|\btaskkill\b|\bstop-process\b"),
    ("dangerous", "REMOTE_CODE_EXECUTION", r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d?|iex|invoke-expression|pwsh|powershell)\b|\biex\b|\binvoke-expression\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}|\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sh|bash|zsh)\b"),
    ("dangerous", "DESTRUCTIVE_GIT", r"\bgit\s+push\b[^\n]*(?:--force|\s-f\b)|\bgit\s+reset\s+--hard\b|\bgit\s+clean\b[^\n]*\s-[a-z]*f|\bgit\s+branch\s+-d\b|\bgit\s+filter-(?:branch|repo)\b"),
    ("dangerous", "SYSTEM_PACKAGE_CHANGE", r"\bbrew\s+(?:install|uninstall|upgrade|remove|reinstall)\b|\bnpm\s+(?:i|install|uninstall|update)\b[^\n]*\s(?:-g|--global)\b|\b(?:winget|choco|scoop)\s+(?:install|uninstall|upgrade)\b|\b(?:apt|apt-get|dnf|yum|pacman|zypper)\s+(?:install|remove|purge|upgrade|-s)\b|\bsoftwareupdate\b"),
    ("dangerous", "NETWORK_CONFIG_CHANGE", r"\bnetsh\b|\bpfctl\b|\biptables\b|\bufw\b|\broute\s+(?:add|delete|change)\b|\bnetworksetup\s+-set|\bscutil\s+--set\b|\bset-netfirewall\w*\b|\bnew-netfirewallrule\b"),
    ("dangerous", "PERSISTENT_ENVIRONMENT", r"\bsetx\b|>>?\s*[^\s]*\.(?:zshrc|bashrc|bash_profile|zprofile|profile)\b|\[environment\]::setenvironmentvariable"),
    ("dangerous", "AGENT_STATE_ACCESS", r"rian-commander-v2|\bagent\.json\b|\bdevice[-_]?token\b|\.rian[-_]?token"),
)
_COMPILED = tuple((level, code, re.compile(rx, re.IGNORECASE)) for level, code, rx in RULES)


class ExecError(Exception):
    """A stable error code for the owner; never a path, command text or file content."""


class ExecCancelled(Exception):
    pass


def classify(command):
    """'normal', 'dangerous' (per-command owner approval only) or 'blocked' (never), with rule codes."""
    blocked, dangerous = [], []
    for level, code, rx in _COMPILED:
        if rx.search(command):
            (blocked if level == "blocked" else dangerous).append(code)
    if blocked:
        return {"level": "blocked", "reasons": blocked}
    if dangerous:
        return {"level": "dangerous", "reasons": dangerous}
    return {"level": "normal", "reasons": []}


# ------------------------------------------------------------------ policy and paths
def default_shells():
    return list(WINDOWS_SHELLS) if os.name == "nt" else ["zsh", "bash", "sh"]


BROAD_EXACT = {"posix": ("/", "/users", "/volumes", "/opt", "/home"), "nt": ("c:\\users",)}
SYSTEM_UNDER = {"posix": ("/system", "/library", "/applications", "/usr", "/bin", "/sbin", "/etc", "/private", "/var", "/dev", "/cores",
                          "/proc", "/sys", "/boot", "/root"),
                "nt": ("c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata")}
# One level below these is a whole home folder (keys, keychains, browser profiles) or a whole volume.
ONE_BELOW = {"posix": ("/users", "/home", "/volumes"), "nt": ("c:\\users",)}


def root_too_broad(root, family=None):
    """A disk, a system folder, the all-users folder, a whole home folder or a whole volume would make the
    directory rules meaningless. Same rule as the server and rian_maintenance (exec-policy-cases.json "roots").
    `family` is "posix" or "nt", this PC's by default."""
    family = family or ("nt" if os.name == "nt" else "posix")
    sep = "\\" if family == "nt" else "/"
    r = re.sub(r"[\\/]+" if family == "nt" else r"/+", lambda m: sep, root).rstrip(sep).lower()
    if not r or (family == "nt" and re.fullmatch(r"[a-z]:", r)):
        return True
    return (r in BROAD_EXACT[family] or any(r == s or r.startswith(s + sep) for s in SYSTEM_UNDER[family])
            or any(r.startswith(s + sep) and sep not in r[len(s) + 1:] for s in ONE_BELOW[family]))


def protected(cfg):
    """What the file tools and working directories never reach, whatever the roots: this agent's code,
    its state and configuration, and its device token. Returns (directories, files)."""
    dirs, files = {_real(str(Path(__file__).resolve().parent))}, set()
    if cfg.get("state_dir"):
        state = _real(cfg["state_dir"])
        dirs.add(state)
        base = os.path.dirname(state)
        if os.path.exists(os.path.join(base, "agent.json")):
            dirs.add(base)
    if cfg.get("token_file"):
        files.add(_real(cfg["token_file"]))
    return sorted(dirs), sorted(files)


def local_policy(cfg):
    """The device owner's local policy: required for any exec kind (fail closed)."""
    p = cfg.get("exec")
    if not isinstance(p, dict):
        raise ExecError("EXEC_NOT_CONFIGURED")
    roots = p.get("roots")
    if not isinstance(roots, list) or not 1 <= len(roots) <= 16 or not all(
            isinstance(r, str) and 0 < len(r) <= MAX_PATH and "\x00" not in r and os.path.isabs(r) for r in roots):
        raise ExecError("EXEC_POLICY_INVALID")
    if any(root_too_broad(r) or root_too_broad(_real(r)) for r in roots):
        raise ExecError("EXEC_POLICY_ROOT_TOO_BROAD")  # the resolved path too: a link must not widen a root
    shells = p.get("shells", default_shells())
    supported = set(default_shells())
    if not isinstance(shells, list) or not shells or not set(shells) <= supported:
        raise ExecError("EXEC_POLICY_INVALID")
    max_timeout = p.get("max_timeout_seconds", 3600)
    parallel = p.get("max_parallel", 4)
    if not isinstance(max_timeout, int) or isinstance(max_timeout, bool) or not 1 <= max_timeout <= MAX_TIMEOUT:
        raise ExecError("EXEC_POLICY_INVALID")
    if not isinstance(parallel, int) or isinstance(parallel, bool) or not 1 <= parallel <= 16:
        raise ExecError("EXEC_POLICY_INVALID")
    if not isinstance(p.get("allow_stdin", True), bool):
        raise ExecError("EXEC_POLICY_INVALID")
    return {"roots": list(roots), "shells": list(shells), "max_timeout_seconds": max_timeout,
            "allow_stdin": p.get("allow_stdin", True), "max_parallel": parallel}


def _real(path):
    return os.path.realpath(os.path.expanduser(path))


def _within(path, root):
    try:
        return os.path.normcase(os.path.commonpath([path, root])) == os.path.normcase(root)
    except ValueError:  # different drives on Windows
        return False


def effective_roots(policy, scope):
    local = [_real(r) for r in policy["roots"]]
    if not scope:
        return local
    narrowed = []
    for r in scope.get("roots") or []:
        if isinstance(r, str) and os.path.isabs(r):
            rr = _real(r)
            if any(_within(rr, base) for base in local):
                narrowed.append(rr)
    if not narrowed:
        raise ExecError("SCOPE_OUTSIDE_LOCAL_ROOTS")
    return narrowed


def confine(path, roots, must_exist=True, guard=((), ()), ancestors=False):
    """`guard` is protected(cfg). With ancestors=True (listing, searching, moving a folder) a folder that
    contains the protected locations is refused too, since the operation would reach into them."""
    if not isinstance(path, str) or not path or len(path) > MAX_PATH or "\x00" in path or "\n" in path:
        raise ExecError("INVALID_PATH")
    if not os.path.isabs(path):
        raise ExecError("PATH_NOT_ABSOLUTE")
    real = os.path.realpath(path)
    if not any(_within(real, root) for root in roots):
        raise ExecError("PATH_OUTSIDE_ALLOWED_ROOTS")
    dirs, files = guard
    if any(_within(real, d) or (ancestors and _within(d, real)) for d in dirs) or \
            any(os.path.normcase(real) == os.path.normcase(f) or (ancestors and _within(f, real)) for f in files):
        raise ExecError("PATH_PROTECTED")  # the agent's own code, state, configuration or device token
    if must_exist and not os.path.exists(real):
        raise ExecError("PATH_NOT_FOUND")
    return real


def check_scope(kind, scope):
    if scope and CAPABILITY[kind] not in (scope.get("capabilities") or []):
        raise ExecError("SCOPE_DENIES_" + CAPABILITY[kind].upper())


def validate(kind, params):
    """Shape checks at claim time (paths are resolved later, in the runner)."""
    if kind not in EXEC_KINDS or not isinstance(params, dict):
        raise ExecError("INVALID_PARAMS")
    keys = set(params)

    def need(allowed, required):
        if not keys <= set(allowed) or not set(required) <= keys:
            raise ExecError("INVALID_PARAMS")

    def text(v, lo, hi):
        return isinstance(v, str) and lo <= len(v) <= hi and "\x00" not in v

    if kind == "exec.run":
        need({"shell", "command", "cwd", "timeout_seconds", "stdin"}, {"shell", "command", "cwd", "timeout_seconds", "stdin"})
        t = params["timeout_seconds"]
        if not text(params["command"], 1, MAX_COMMAND) or not text(params["cwd"], 1, MAX_PATH) or params["shell"] not in set(POSIX_SHELLS) | set(WINDOWS_SHELLS) \
                or not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= MAX_TIMEOUT or not isinstance(params["stdin"], bool):
            raise ExecError("INVALID_PARAMS")
    elif kind == "exec.processes":
        need(set(), set())
    elif kind in ("file.read", "file.list", "file.info", "file.mkdir"):
        need({"file.read": {"path", "offset", "length"}, "file.list": {"path", "depth"}}.get(kind, {"path"}), {"path"})
        if not text(params["path"], 1, MAX_PATH):
            raise ExecError("INVALID_PARAMS")
    elif kind == "file.search":
        need({"root", "name", "content", "max_results"}, {"root"})
        if not text(params["root"], 1, MAX_PATH) or ("name" not in keys and "content" not in keys):
            raise ExecError("INVALID_PARAMS")
    elif kind == "file.write":
        need({"path", "content", "mode", "expected_sha256"}, {"path", "content", "mode"})
        if not text(params["path"], 1, MAX_PATH) or not isinstance(params["content"], str) \
                or len(params["content"].encode("utf-8")) > MAX_WRITE or params["mode"] not in ("create", "overwrite", "append"):
            raise ExecError("INVALID_PARAMS")
    elif kind == "file.edit":
        need({"path", "old_text", "new_text", "expected_count", "expected_sha256"}, {"path", "old_text", "new_text"})
        if not text(params["path"], 1, MAX_PATH) or not text(params["old_text"], 1, MAX_EDIT_TEXT) \
                or not isinstance(params["new_text"], str) or len(params["new_text"]) > MAX_EDIT_TEXT:
            raise ExecError("INVALID_PARAMS")
    elif kind == "file.move":
        need({"from", "to"}, {"from", "to"})
        if not text(params["from"], 1, MAX_PATH) or not text(params["to"], 1, MAX_PATH):
            raise ExecError("INVALID_PARAMS")


# ------------------------------------------------------------------ command execution
class _Decoder:
    """UTF-8 first; bytes that are not UTF-8 (e.g. cmd.exe in cp949) fall back to the system code page."""

    def __init__(self):
        self.utf8 = codecs.getincrementaldecoder("utf-8")("strict")
        self.fallback = locale.getpreferredencoding(False) or "utf-8"

    def feed(self, data, final=False):
        try:
            return self.utf8.decode(data, final)
        except UnicodeDecodeError:
            self.utf8.reset()
            return data.decode(self.fallback, "replace")


def _launch(shell, command):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RIAN_")}
    env["PYTHONIOENCODING"] = "utf-8"
    if os.name == "nt":
        if shell == "powershell":
            exe = shutil.which("powershell.exe") or "powershell.exe"
            script = "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);$OutputEncoding=[Console]::OutputEncoding;" + command
            encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], env
        if shell == "cmd":
            exe = os.environ.get("ComSpec") or "cmd.exe"
            # A string, not a list: list2cmdline would escape quotes as \" which cmd.exe does not understand.
            return '"%s" /d /s /c "%s"' % (exe, command), env
        raise ExecError("SHELL_NOT_SUPPORTED_ON_THIS_PLATFORM")
    if shell not in POSIX_SHELLS:
        raise ExecError("SHELL_NOT_SUPPORTED_ON_THIS_PLATFORM")
    name, flags = POSIX_SHELLS[shell]
    exe = shutil.which(name) or "/bin/" + name
    if not os.path.exists(exe):
        raise ExecError("SHELL_NOT_FOUND")
    env.setdefault("LANG", "en_US.UTF-8")
    return [exe, *flags, command], env


def kill_tree(proc):
    """Stop the process tree this job started, and nothing else."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, creationflags=0x08000000, check=False)
    else:
        for sig, grace in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 0)):
            try:
                os.killpg(proc.pid, sig)  # the job started its own session: pgid == pid
            except (ProcessLookupError, PermissionError):
                return
            end = time.time() + grace
            while time.time() < end and proc.poll() is None:
                time.sleep(0.05)
            if proc.poll() is not None:
                return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _tail(path, stream, limit=TAIL_BYTES):
    out = []
    size = 0
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            fh.seek(max(0, end - 64 * limit))
            lines = fh.read().decode("utf-8", "ignore").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("s") != stream:
            continue
        t = rec.get("t", "")
        out.append(t)
        size += len(t.encode("utf-8"))
        if size >= limit:
            break
    text = "".join(reversed(out))
    data = text.encode("utf-8")
    return data[-limit:].decode("utf-8", "ignore") if len(data) > limit else text


def run_command(params, cfg, scope, approval, job_dir, cancelled, progress, deadline):
    """Run one approved command; output goes to job_dir/output.jsonl as it arrives."""
    policy = local_policy(cfg)
    check_scope("exec.run", scope)
    shell, command, timeout, want_stdin = params["shell"], params["command"], params["timeout_seconds"], params["stdin"]
    risk = classify(command)
    if risk["level"] == "blocked":
        raise ExecError("COMMAND_BLOCKED")
    if risk["level"] == "dangerous" and approval != "owner":
        raise ExecError("DANGEROUS_COMMAND_NEEDS_OWNER_APPROVAL")
    if shell not in policy["shells"]:
        raise ExecError("SHELL_NOT_ALLOWED")
    if timeout > policy["max_timeout_seconds"]:
        raise ExecError("TIMEOUT_ABOVE_LOCAL_LIMIT")
    if want_stdin and (not policy["allow_stdin"] or (scope and "input" not in (scope.get("capabilities") or []))):
        raise ExecError("STDIN_NOT_ALLOWED")
    cwd = confine(params["cwd"], effective_roots(policy, scope), guard=protected(cfg))
    if not os.path.isdir(cwd):
        raise ExecError("CWD_NOT_A_DIRECTORY")
    argv, env = _launch(shell, command)
    job_dir = Path(job_dir)
    out_path, in_path = job_dir / "output.jsonl", job_dir / "input.jsonl"
    kwargs = {"cwd": cwd, "env": env, "stdin": subprocess.PIPE if want_stdin else subprocess.DEVNULL,
              "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = 0x00000200 | 0x08000000  # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    started = time.time()
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except OSError:
        raise ExecError("COMMAND_START_FAILED")
    (job_dir / "exec.json").write_text(json.dumps({"pid": proc.pid, "started": started}), "utf-8")
    lock, state = threading.Lock(), {"bytes": 0, "truncated": False, "stdout": 0, "stderr": 0}
    out = open(out_path, "a", encoding="utf-8", newline="\n")

    def record(stream, text):
        with lock:
            state[stream] += len(text.encode("utf-8"))
            if state["truncated"]:
                return
            for i in range(0, len(text), OUTPUT_LINE):
                line = json.dumps({"s": "o" if stream == "stdout" else "e", "t": text[i:i + OUTPUT_LINE]}, ensure_ascii=False) + "\n"
                state["bytes"] += len(line.encode("utf-8"))
                if state["bytes"] > MAX_OUTPUT_FILE:
                    state["truncated"] = True
                    return
                out.write(line)
            out.flush()

    def pump(pipe, stream):
        decoder = _Decoder()
        while True:
            chunk = pipe.read1(65536) if hasattr(pipe, "read1") else pipe.read(4096)
            if not chunk:
                break
            text = decoder.feed(chunk)
            if text:
                record(stream, text)
        rest = decoder.feed(b"", final=True)
        if rest:
            record(stream, rest)

    pumps = [threading.Thread(target=pump, args=(proc.stdout, "stdout"), daemon=True),
             threading.Thread(target=pump, args=(proc.stderr, "stderr"), daemon=True)]
    for t in pumps:
        t.start()

    def feed_input():
        consumed, offset = 0, 0
        while proc.poll() is None:
            try:
                with open(in_path, "rb") as fh:
                    fh.seek(offset)
                    data = fh.read()
            except OSError:
                data = b""
            if data:
                complete = data[:data.rfind(b"\n") + 1]
                offset += len(complete)
                for raw in complete.splitlines():
                    try:
                        item = json.loads(raw.decode("utf-8"))
                    except ValueError:
                        continue
                    if not isinstance(item.get("seq"), int) or item["seq"] <= consumed:
                        continue  # a resent item is delivered once
                    consumed = item["seq"]
                    try:
                        if item.get("text"):
                            proc.stdin.write(item["text"].encode("utf-8"))
                            proc.stdin.flush()
                        if item.get("eof"):
                            proc.stdin.close()
                            return
                    except (OSError, ValueError):
                        return
            time.sleep(0.1)

    if want_stdin:
        threading.Thread(target=feed_input, daemon=True).start()
    limit = min(started + timeout, deadline)
    reason = None
    last_progress = 0.0
    while proc.poll() is None:
        now = time.time()
        if cancelled():
            reason = "CANCELLED"
        elif now >= limit:
            reason = "TIMED_OUT"
        if reason:
            kill_tree(proc)
            break
        if now - last_progress >= 2:
            last_progress = now
            progress(stage="running", done=int(now - started))
        time.sleep(0.1)
    for t in pumps:
        t.join(timeout=10)
    out.close()
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if pipe:
                pipe.close()
        except OSError:
            pass
    code = proc.poll()
    result = {"ok": reason is None and code == 0, "exit_code": code, "shell": shell,
              "duration_seconds": round(time.time() - started, 1), "risk": risk["level"],
              "stdout_bytes": state["stdout"], "stderr_bytes": state["stderr"], "output_truncated": state["truncated"],
              "stdout_tail": _tail(out_path, "o"), "stderr_tail": _tail(out_path, "e")}
    if reason:
        result["stopped"] = reason
    return reason, code, result


# ------------------------------------------------------------------ processes
def processes(cfg):
    """Process list (read-only). Marks the processes that RIAN exec jobs started."""
    rows = []
    if os.name == "nt":
        script = ("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,WorkingSetSize,"
                  "@{n='Started';e={$_.CreationDate.ToString('s')}} | ConvertTo-Json -Compress")
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        p = subprocess.run(["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                           capture_output=True, timeout=30, creationflags=0x08000000, check=False)
        try:
            data = json.loads(p.stdout.decode("utf-8", "replace") or "[]")
        except ValueError:
            raise ExecError("PROCESS_LIST_FAILED")
        for x in data if isinstance(data, list) else [data]:
            rows.append({"pid": x.get("ProcessId"), "ppid": x.get("ParentProcessId"), "name": x.get("Name"),
                         "rss_kib": int((x.get("WorkingSetSize") or 0) // 1024), "started": x.get("Started")})
    else:
        p = subprocess.run(["ps", "-axo", "pid=,ppid=,pcpu=,rss=,etime=,user=,comm="], capture_output=True, timeout=30, check=False)
        if p.returncode != 0:
            raise ExecError("PROCESS_LIST_FAILED")
        for line in p.stdout.decode("utf-8", "replace").splitlines():
            parts = line.split(None, 6)
            if len(parts) == 7:
                try:
                    rows.append({"pid": int(parts[0]), "ppid": int(parts[1]), "cpu": float(parts[2]),
                                 "rss_kib": int(parts[3]), "elapsed": parts[4], "user": parts[5], "name": os.path.basename(parts[6])})
                except ValueError:
                    continue
    own = set()
    jobs = Path(cfg["state_dir"]) / "jobs"
    for meta in jobs.glob("*/exec.json") if jobs.exists() else []:
        try:
            own.add((json.loads(meta.read_text("utf-8")).get("pid"), meta.parent.name))
        except (OSError, ValueError):
            continue
    by_pid = {r["pid"]: r for r in rows}
    owner = {pid: job for pid, job in own}
    for r in rows:
        seen, cur = set(), r["pid"]
        while cur in by_pid and cur not in seen:
            if cur in owner:
                r["rian_job"] = owner[cur]
                break
            seen.add(cur)
            cur = by_pid[cur].get("ppid")
    rows.sort(key=lambda r: (-(r.get("cpu") or 0), -(r.get("rss_kib") or 0)))
    return {"ok": True, "count": len(rows), "processes": rows[:400], "truncated": len(rows) > 400}


# ------------------------------------------------------------------ files
def _wire(value):
    """Size of a value inside the ASCII-escaped JSON the agent sends."""
    return len(json.dumps(value))


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _atomic_write(path, data, mode=None):
    tmp = "%s.rian-tmp-%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o644 if mode is None else mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _decode(data):
    if data.startswith(codecs.BOM_UTF8):
        return data[3:].decode("utf-8", "replace"), "utf-8-sig"
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace"), "utf-16"
    if b"\x00" in data[:8192]:
        raise ExecError("BINARY_FILE")
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        enc = locale.getpreferredencoding(False) or "latin-1"
        return data.decode(enc, "replace"), enc


def file_op(kind, params, cfg, scope):
    policy = local_policy(cfg)
    check_scope(kind, scope)
    roots, g = effective_roots(policy, scope), protected(cfg)
    if kind == "file.read":
        path = confine(params["path"], roots, guard=g)
        if not os.path.isfile(path):
            raise ExecError("NOT_A_FILE")
        size = os.path.getsize(path)
        if size > MAX_READ_FILE:
            raise ExecError("FILE_TOO_LARGE")
        with open(path, "rb") as fh:
            data = fh.read()
        text, encoding = _decode(data)
        lines = text.splitlines(keepends=True)
        offset, length = params.get("offset", 0), params.get("length", 500)
        if not isinstance(offset, int) or not isinstance(length, int) or not 1 <= length <= 5000 or abs(offset) > 10_000_000:
            raise ExecError("INVALID_PARAMS")
        start = max(0, len(lines) + offset) if offset < 0 else offset
        chosen, used = [], 0
        for line in lines[start:start + length]:
            n = _wire(line)
            if used + n > MAX_READ_TEXT:
                break
            chosen.append(line)
            used += n
        return {"ok": True, "path": path, "size": size, "sha256": hashlib.sha256(data).hexdigest(), "encoding": encoding,
                "total_lines": len(lines), "offset": start, "lines_returned": len(chosen), "text": "".join(chosen),
                "truncated": start + len(chosen) < len(lines)}
    if kind == "file.info":
        path = confine(params["path"], roots, guard=g)
        st = os.stat(path)
        info = {"ok": True, "path": path, "type": "dir" if os.path.isdir(path) else "file", "size": st.st_size, "modified": int(st.st_mtime)}
        if info["type"] == "file" and st.st_size <= MAX_HASH_FILE:
            info["sha256"] = _sha_file(path)
        return info
    if kind == "file.list":
        path = confine(params["path"], roots, guard=g, ancestors=True)
        depth = params.get("depth", 1)
        if not isinstance(depth, int) or not 1 <= depth <= 3:
            raise ExecError("INVALID_PARAMS")
        if not os.path.isdir(path):
            raise ExecError("NOT_A_DIRECTORY")
        entries, base_depth, used = [], path.rstrip("\\/").count(os.sep), 0
        for cur, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            level = cur.rstrip("\\/").count(os.sep) - base_depth
            for name in sorted(dirs) + sorted(files):
                full = os.path.join(cur, name)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                entry = {"path": os.path.relpath(full, path), "type": "dir" if os.path.isdir(full) else "file",
                         "size": st.st_size, "modified": int(st.st_mtime)}
                used += _wire(entry)
                if len(entries) >= MAX_LIST or used > MAX_RESULT_WIRE:
                    return {"ok": True, "path": path, "entries": entries, "truncated": True}
                entries.append(entry)
            if level + 1 >= depth:
                dirs[:] = []
        return {"ok": True, "path": path, "entries": entries, "truncated": False}
    if kind == "file.search":
        return _search(confine(params["root"], roots, guard=g, ancestors=True), params)
    if kind == "file.mkdir":
        path = confine(params["path"], roots, must_exist=False, guard=g)
        os.makedirs(path, exist_ok=True)
        return {"ok": True, "path": path}
    if kind == "file.move":
        src = confine(params["from"], roots, guard=g, ancestors=True)
        dst = confine(params["to"], roots, must_exist=False, guard=g)
        if any(os.path.normcase(src) == os.path.normcase(r) for r in roots):
            raise ExecError("CANNOT_MOVE_ALLOWED_ROOT")
        if os.path.lexists(dst):
            raise ExecError("TARGET_EXISTS")
        if not os.path.isdir(os.path.dirname(dst)):
            raise ExecError("TARGET_PARENT_NOT_FOUND")
        shutil.move(src, dst)
        return {"ok": True, "from": src, "to": dst}
    if kind == "file.write":
        return _write(confine(params["path"], roots, must_exist=False, guard=g), params)
    if kind == "file.edit":
        return _edit(confine(params["path"], roots, guard=g), params)
    raise ExecError("INVALID_PARAMS")


def _write(path, params):
    data = params["content"].encode("utf-8")
    mode, expected = params["mode"], params.get("expected_sha256")
    exists = os.path.exists(path)
    if exists and not os.path.isfile(path):
        raise ExecError("NOT_A_FILE")
    if not os.path.isdir(os.path.dirname(path)):
        raise ExecError("PARENT_NOT_FOUND")
    before = _sha_file(path) if exists else None
    if mode == "create" and exists:
        raise ExecError("FILE_EXISTS")
    if mode == "overwrite" and exists and expected != before:
        # Never overwrite a file whose current content the requester has not seen.
        raise ExecError("EXPECTED_SHA256_MISMATCH")
    if mode == "append" and expected is not None and expected != before:
        raise ExecError("EXPECTED_SHA256_MISMATCH")
    file_mode = (os.stat(path).st_mode & 0o7777) if exists else None
    if mode == "append" and exists:
        if os.path.getsize(path) + len(data) > MAX_READ_FILE:
            raise ExecError("FILE_TOO_LARGE")
        with open(path, "rb") as fh:
            data = fh.read() + data
    _atomic_write(path, data, file_mode)
    return {"ok": True, "path": path, "mode": mode, "sha256_before": before, "sha256_after": _sha_file(path), "bytes": len(data)}


def _edit(path, params):
    if not os.path.isfile(path):
        raise ExecError("NOT_A_FILE")
    if os.path.getsize(path) > MAX_READ_FILE:
        raise ExecError("FILE_TOO_LARGE")
    with open(path, "rb") as fh:
        raw = fh.read()
    before = hashlib.sha256(raw).hexdigest()
    if params.get("expected_sha256") is not None and params["expected_sha256"] != before:
        raise ExecError("EXPECTED_SHA256_MISMATCH")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ExecError("FILE_NOT_UTF8")
    old, new = params["old_text"], params["new_text"]
    want = params.get("expected_count", 1)
    if not isinstance(want, int) or isinstance(want, bool) or not 1 <= want <= 1000:
        raise ExecError("INVALID_PARAMS")
    found = text.count(old)
    if found != want:
        return {"ok": False, "error": "EDIT_MATCH_COUNT_MISMATCH", "path": path, "found": found, "expected": want, "sha256": before}
    updated = text.replace(old, new)
    _atomic_write(path, updated.encode("utf-8"), os.stat(path).st_mode & 0o7777)
    first = text.index(old)
    line = text.count("\n", 0, first) + 1
    return {"ok": True, "path": path, "replaced": found, "first_line": line, "sha256_before": before,
            "sha256_after": _sha_file(path), "bytes": len(updated.encode("utf-8"))}


def _search(root, params):
    if not os.path.isdir(root):
        raise ExecError("NOT_A_DIRECTORY")
    name, content = params.get("name"), params.get("content")
    limit = params.get("max_results", 50)
    if (name is not None and (not isinstance(name, str) or not 1 <= len(name) <= 200)) or \
            (content is not None and (not isinstance(content, str) or not 1 <= len(content) <= 500)) or \
            not isinstance(limit, int) or not 1 <= limit <= 200:
        raise ExecError("INVALID_PARAMS")
    pattern = name.lower() if name else None
    needle = content.lower() if content else None
    results, scanned, started, stopped, used = [], 0, time.time(), None, 0

    def add(item):
        nonlocal used
        used += _wire(item)
        if used > MAX_RESULT_WIRE:
            return False
        results.append(item)
        return True
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if time.time() - started > SEARCH_SECONDS:
                stopped = "TIME_LIMIT"
            elif scanned >= SEARCH_FILES:
                stopped = "FILE_LIMIT"
            if stopped:
                return {"ok": True, "root": root, "results": results, "scanned": scanned, "stopped": stopped}
            scanned += 1
            low = f.lower()
            if pattern and not (fnmatch.fnmatch(low, pattern) if any(c in pattern for c in "*?[") else pattern in low):
                continue
            full = os.path.join(cur, f)
            if not needle:
                if not add({"path": full}):
                    return {"ok": True, "root": root, "results": results, "scanned": scanned, "stopped": "SIZE_LIMIT"}
            else:
                try:
                    if os.path.getsize(full) > SEARCH_FILE_BYTES:
                        continue
                    with open(full, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                try:
                    text, _ = _decode(data)
                except ExecError:
                    continue
                for no, line in enumerate(text.splitlines(), 1):
                    if needle in line.lower():
                        if not add({"path": full, "line": no, "text": line.strip()[:200]}):
                            return {"ok": True, "root": root, "results": results, "scanned": scanned, "stopped": "SIZE_LIMIT"}
                        if len(results) >= limit:
                            break
            if len(results) >= limit:
                return {"ok": True, "root": root, "results": results, "scanned": scanned, "stopped": "RESULT_LIMIT"}
    return {"ok": True, "root": root, "results": results, "scanned": scanned, "stopped": None}


def run(kind, params, cfg, scope, approval, job_dir, cancelled, progress, deadline):
    """Runner entry point. Returns (outcome, exit_code, output)."""
    validate(kind, params)
    if kind == "exec.run":
        reason, code, out = run_command(params, cfg, scope, approval, job_dir, cancelled, progress, deadline)
        if reason == "CANCELLED":
            return "CANCELLED", 130, out
        if reason == "TIMED_OUT":
            return "TIMED_OUT", 124, out
        rc = code if isinstance(code, int) and 0 <= code <= 255 else (128 + abs(code) if isinstance(code, int) and -127 <= code < 0 else 255)
        return ("SUCCEEDED" if rc == 0 else "FAILED"), rc, out
    local_policy(cfg)
    if kind == "exec.processes":
        check_scope(kind, scope)
        return "SUCCEEDED", 0, processes(cfg)
    out = file_op(kind, params, cfg, scope)
    return ("SUCCEEDED", 0, out) if out.get("ok") else ("FAILED", 2, out)
