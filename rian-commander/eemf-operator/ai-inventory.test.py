"""Meaningful local scope checks; no GPU models, network or EEM execution."""
import ast
import copy
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ai_inventory as inv
spec = importlib.util.spec_from_file_location("ai_test_v2_agent", HERE/"rian-v2-agent.py")
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        # macOS /var is a symlink. Provision this owned fixture's physical path,
        # just as enrollment must, without relaxing the collector's link guard.
        self.root = Path(self.tmp.name).resolve()
        self.profile = {"schema": inv.SCHEMA, "code_sha256": inv.code_hashes(), "roots": [{"id": "test", "path": str(self.root)}],
                        "environments": [], "workers": [], "models": []}
    def tearDown(self): self.tmp.cleanup()

    def test_pin_covers_paths_models_and_every_profile_field(self):
        pin = inv.profile_digest(self.profile)
        changed = copy.deepcopy(self.profile); changed["roots"][0]["path"] += "other"
        with self.assertRaisesRegex(inv.InventoryError, "PROFILE_CHANGED"): inv.validate_profile(changed, pin)
        changed = copy.deepcopy(self.profile); changed["code_sha256"]["ai_inventory.py"] = "0"*64
        with self.assertRaisesRegex(inv.InventoryError, "CODE_CHANGED"): inv.validate_profile(changed, inv.profile_digest(changed))
        for key in ("argv", "url", "command"):
            bad = {**self.profile, key: "anything"}
            with self.assertRaises(inv.InventoryError): inv.validate_profile(bad, inv.profile_digest(bad))

    def test_agent_requires_opt_in_and_exact_params_before_any_probe(self):
        cfg = {"allowed_kinds": [], "ai_inventory": self.profile}
        pin = inv.profile_digest(self.profile)
        with self.assertRaises(agent.mail.MailError): agent.validate_local("ai.inventory", {"profile_sha256": pin}, cfg)
        cfg["allowed_kinds"] = ["ai.inventory"]
        agent.validate_local("ai.inventory", {"profile_sha256": pin}, cfg)
        for extra in ("argv", "path", "pid", "query", "token"):
            with self.assertRaises(agent.mail.MailError): agent.validate_local("ai.inventory", {"profile_sha256": pin, extra: "x"}, cfg)

    def test_escape_unc_and_duplicate_id_profiles_are_refused(self):
        for path in ("../private", "C:/private", "/tmp/private", "sub/../file", "sub\\file", "sub//file"):
            p = copy.deepcopy(self.profile); p["workers"] = [{"id": "worker", "root_id": "test", "relative_path": path}]
            with self.assertRaises(inv.InventoryError): inv.validate_profile(p, inv.profile_digest(p))
        p = copy.deepcopy(self.profile); p["roots"].append(p["roots"][0].copy())
        with self.assertRaises(inv.InventoryError): inv.validate_profile(p, inv.profile_digest(p))
        with self.assertRaises(inv.InventoryError): inv.checked_path("\\\\server\\share")

    def test_models_expose_size_not_content_and_do_not_claim_integrity(self):
        (self.root/"model.bin").write_bytes(b"private-model-bytes")
        row = {"id": "model", "root_id": "test", "relative_path": "model.bin", "sha256": "a"*64, "size_bytes": 19}
        self.profile["models"] = [row]
        with patch.object(inv, "memory", return_value={"status": "UNKNOWN"}), patch.object(inv, "gpu", return_value={"status": "UNKNOWN"}):
            result = inv.observe(self.profile, inv.profile_digest(self.profile), now=100)
        model = result["models"][0]
        self.assertEqual(model["status"], "FILE_PRESENT")
        self.assertFalse(model["content_verified"]); self.assertFalse(model["execution_authorized"])
        self.assertNotIn(str(self.root), json.dumps(result)); self.assertNotIn("private-model-bytes", json.dumps(result))

    def test_worker_file_does_not_prove_live_pid_and_future_or_stale_is_unknown(self):
        path = self.root/"status.json"
        for at in (0, 200, float("nan")):
            path.write_text(json.dumps({"at": at, "phase": "READY", "token": "never-return", "pid": 123}), encoding="utf-8")
            self.assertEqual(inv.worker(path, 100)["status"], "STALE_OR_INVALID")
        path.write_text(json.dumps({"at": 99, "phase": "READY", "token": "never-return", "pid": 123}), encoding="utf-8")
        result = inv.worker(path, 100)
        self.assertFalse(result["live_verified"]); self.assertNotIn("never-return", json.dumps(result))

    def test_environment_parses_constants_without_executing_code(self):
        path = self.root/"Lib/site-packages/torch"; path.mkdir(parents=True)
        (path/"version.py").write_text("__version__: str = '2.7.1+cu128'\ncuda: str = '12.8'\nraise RuntimeError('must not execute')", encoding="utf-8")
        if os.name == "nt":
            result = inv.environment(self.root)
            self.assertEqual(result["cuda_build"], "12.8"); self.assertFalse(result["cuda_execution_verified"])

    def test_reparse_ancestor_is_denied_without_following_it(self):
        real = inv.Path.lstat
        def fake(p):
            if p == self.root:
                class Reparse: st_mode = 0o40755; st_file_attributes = 0x400
                return Reparse()
            return real(p)
        with patch.object(inv.Path, "lstat", fake), self.assertRaisesRegex(inv.InventoryError, "REPARSE"):
            inv.checked_path(str(self.root/"child"))

    def test_probe_failures_preserve_unknown_and_do_not_expose_error_text(self):
        with patch.object(inv, "gpu", side_effect=OSError("private-secret")), patch.object(inv, "memory", return_value={"status": "OBSERVED"}):
            result = inv.observe(self.profile, inv.profile_digest(self.profile), now=100)
        self.assertEqual(result["gpu"], {"status": "UNKNOWN", "reason": "OSError"})
        self.assertNotIn("private-secret", json.dumps(result))

    def test_collector_has_no_shell_subprocess_or_model_import(self):
        tree = ast.parse((HERE/"ai_inventory.py").read_text("utf-8"))
        imports = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        imports += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        self.assertFalse(set(imports) & {"subprocess", "torch", "rfdetr", "requests", "socket"})

    def run_inventory_job(self, *, expired=False, cancel=False, during=False):
        job_dir = self.root/"job"; job_dir.mkdir()
        job = {"kind": "ai.inventory", "params": {"profile_sha256": inv.profile_digest(self.profile)},
               "runDeadline": time.time() + (-1 if expired else 30)}
        (job_dir/"job.json").write_text(json.dumps(job), encoding="utf-8")
        if cancel: (job_dir/"cancel").touch()
        def observe(*args):
            if during: (job_dir/"cancel").touch()
            return {"schema": inv.SCHEMA, "memory": {"status": "OBSERVED"}}
        with patch.object(inv, "observe", side_effect=observe) as probe:
            agent.run_job(job_dir, {"allowed_kinds": ["ai.inventory"], "ai_inventory": self.profile})
            result = json.loads((job_dir/"result.json").read_text("utf-8"))
        return result, probe.call_count

    def test_runner_emits_completed_read_result(self):
        result, calls = self.run_inventory_job()
        self.assertEqual((result["outcome"], calls), ("SUCCEEDED", 1))
        self.assertEqual(json.loads(result["output"])["schema"], inv.SCHEMA)

    def test_expired_job_never_reads_device(self):
        result, calls = self.run_inventory_job(expired=True)
        self.assertEqual((result["outcome"], calls), ("TIMED_OUT", 0))

    def test_cancelled_job_never_reads_device(self):
        result, calls = self.run_inventory_job(cancel=True)
        self.assertEqual((result["outcome"], calls), ("CANCELLED", 0))

    def test_cancellation_during_query_does_not_publish_success(self):
        result, calls = self.run_inventory_job(during=True)
        self.assertEqual((result["outcome"], calls), ("CANCELLED", 1))

if __name__ == "__main__": unittest.main()
