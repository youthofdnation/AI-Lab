#!/usr/bin/env python3
import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "biz-web-native"))

import remote_exec_runner as rer
import host as biz_host


class RemoteExecRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "allowed"
        self.root.mkdir(parents=True, exist_ok=True)
        self.ipc = Path(self.tmp.name) / "ipc"
        self.ipc.mkdir(parents=True, exist_ok=True)
        self.cfg = {
            "allowed_kinds": ["exec.command", "file.write", "app.launch", "web.site"],
            "remote_exec": {
                "allowed_paths": [str(self.root)],
                "allowed_programs": [Path(sys.executable).name, "python", "python3"],
                "allowed_origins": ["https://as.mpole.co.kr"],
                "bizweb_ipc_dir": str(self.ipc),
                "bizweb_timeout_seconds": 10,
            },
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_exec_command_and_shell_blocking(self):
        out = rer.run_exec_command(
            {"argv": [Path(sys.executable).name, "-c", "print('RIAN_V2_EXEC_OK')"], "cwd": str(self.root), "timeoutSeconds": 10, "purpose": "synthetic"},
            self.cfg,
            progress=lambda **kw: None,
            should_cancel=lambda: False,
        )
        self.assertTrue(out["ok"])
        self.assertIn("RIAN_V2_EXEC_OK", out["stdout"])

        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.validate_remote_exec_local(
                "exec.command",
                {"argv": ["powershell.exe", "-c", "whoami"], "cwd": str(self.root), "timeoutSeconds": 10, "purpose": "blocked"},
                self.cfg,
            )
        self.assertEqual(str(ctx.exception), "SHELL_INTERPRETER_BLOCKED")

    def test_file_write_verify_backup_and_out_of_scope_block(self):
        target = self.root / "report-draft.json"
        r1 = rer.run_file_write(
            {"path": str(target), "content": '{"site":"gumi-1a"}', "overwrite": False, "createParents": False, "purpose": "create"},
            self.cfg,
            progress=lambda **kw: None,
        )
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["verified"])
        self.assertEqual(r1["sha256"], hashlib.sha256(b'{"site":"gumi-1a"}').hexdigest())

        # Overwrite=False fails when exists
        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.run_file_write(
                {"path": str(target), "content": '{"site":"gumi-1a-v2"}', "overwrite": False, "purpose": "dup"},
                self.cfg,
                progress=lambda **kw: None,
            )
        self.assertEqual(str(ctx.exception), "FILE_EXISTS_OVERWRITE_DENIED")

        # Overwrite=True with matching expectedSha256 creates backup & verifies
        r2 = rer.run_file_write(
            {"path": str(target), "content": '{"site":"gumi-1a-v2"}', "overwrite": True, "expectedSha256": r1["sha256"], "purpose": "update"},
            self.cfg,
            progress=lambda **kw: None,
        )
        self.assertTrue(r2["ok"])
        self.assertTrue(Path(r2["backup_path"]).exists())

        # Outside allowed_paths blocked
        outside = Path(self.tmp.name) / "outside.txt"
        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.validate_remote_exec_local("file.write", {"path": str(outside), "content": "x", "purpose": "escape"}, self.cfg)
        self.assertEqual(str(ctx.exception), "PATH_OUTSIDE_LOCAL_ALLOWLIST")

    def test_web_site_ipc_roundtrip_with_native_host_and_origin_enforcement(self):
        att = self.root / "inspection.txt"
        att.write_text("synthetic attachment", encoding="utf-8")
        job_id = "11111111-2222-4333-8444-555555555555"
        settings = {"ipc_dir": str(self.ipc), "allowed_origins": ["https://as.mpole.co.kr"]}

        def fake_chrome_extension():
            deadline = time.time() + 5
            while time.time() < deadline:
                polled = biz_host.handle_message({"op": "poll"}, settings)
                if polled.get("request"):
                    req = polled["request"]
                    assert req["origin"] == "https://as.mpole.co.kr"
                    assert len(req["attachments"]) == 1
                    biz_host.handle_message({
                        "op": "complete",
                        "job_id": req["job_id"],
                        "response": {"ok": True, "browser_verified": True, "result": {"count": 9, "site": "구미 1A공장"}},
                    }, settings)
                    return
                time.sleep(0.05)

        t = threading.Thread(target=fake_chrome_extension, daemon=True)
        t.start()
        # Read-only action with attachments blocked locally
        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.validate_remote_exec_local(
                "web.site",
                {"origin": "https://as.mpole.co.kr", "action": "list", "path": "/api/failures", "attachmentPaths": [str(att)], "purpose": "blocked"},
                self.cfg,
            )
        self.assertEqual(str(ctx.exception), "WEB_READONLY_ATTACHMENTS_FORBIDDEN")

        # Draft action attempting server API upload blocked locally
        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.validate_remote_exec_local(
                "web.site",
                {"origin": "https://as.mpole.co.kr", "action": "fill_draft", "path": "/", "payload": {"uploadViaApi": True}, "purpose": "blocked"},
                self.cfg,
            )
        self.assertEqual(str(ctx.exception), "WEB_UPLOAD_NOT_ALLOWED_IN_ACTION")

        # Submit action with approved attachment succeeds through native host IPC
        out = rer.run_web_site(
            job_id,
            {"origin": "https://as.mpole.co.kr", "action": "submit", "path": "/api/report-import/apply", "previewPlanHash": "plan_abc12345", "payload": {"document": {"reports": []}}, "attachmentPaths": [str(att)], "purpose": "submit approved"},
            self.cfg,
            progress=lambda **kw: None,
            should_cancel=lambda: False,
        )
        t.join(timeout=3)
        self.assertTrue(out["ok"])
        self.assertTrue(out["browser_verified"])
        self.assertEqual(out["result"]["count"], 9)

        # Unapproved origin blocked locally
        with self.assertRaises(rer.RemoteExecError) as ctx:
            rer.validate_remote_exec_local(
                "web.site",
                {"origin": "https://evil.example.com", "action": "list", "path": "/", "purpose": "blocked"},
                self.cfg,
            )
        self.assertEqual(str(ctx.exception), "ORIGIN_OUTSIDE_LOCAL_ALLOWLIST")


if __name__ == "__main__":
    unittest.main()
