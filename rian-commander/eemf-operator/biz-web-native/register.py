#!/usr/bin/env python3
"""
Register RIAN Business Website Native Messaging Host (company.rian.bizweb_v2) for Chrome on Windows.
Usage:
  python register.py --extension-id <32-char-chrome-ext-id> [--origins https://as.mpole.co.kr]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path

HOST_NAME = "company.rian.bizweb_v2"
EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extension-id", required=True)
    ap.add_argument("--origins", nargs="+", default=["https://as.mpole.co.kr"])
    ap.add_argument("--install-dir", default=str(Path(os.environ.get("LOCALAPPDATA", ".")) / "RIAN" / "BizWebV2"))
    args = ap.parse_args()

    if not EXT_ID_RE.fullmatch(args.extension_id):
        raise SystemExit("INVALID_EXTENSION_ID")

    install_dir = Path(args.install_dir).resolve()
    ipc_dir = install_dir / "ipc"
    install_dir.mkdir(parents=True, exist_ok=True)
    ipc_dir.mkdir(parents=True, exist_ok=True)

    src_host = Path(__file__).resolve().with_name("host.py")
    dst_host = install_dir / "host.py"
    shutil.copy2(src_host, dst_host)

    run_cmd = install_dir / "run.cmd"
    run_cmd.write_text(f'@echo off\r\n"{sys.executable}" "{dst_host}" %*\r\n', encoding="utf-8")

    ext_origin = f"chrome-extension://{args.extension_id}/"
    binding = {
        "origin": ext_origin,
        "ipc_dir": str(ipc_dir),
        "allowed_origins": list(dict.fromkeys(args.origins)),
    }
    (install_dir / "binding.json").write_text(json.dumps(binding, ensure_ascii=False, indent=2), encoding="utf-8")

    manifest = {
        "name": HOST_NAME,
        "description": "RIAN Commander V2 Business Website Control Bridge",
        "path": str(run_cmd),
        "type": "stdio",
        "allowed_origins": [ext_origin],
    }
    manifest_path = install_dir / f"{HOST_NAME}.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    if sys.platform == "win32":
        import winreg
        key_path = rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path))

    print(json.dumps({"ok": True, "manifest": str(manifest_path), "ipc_dir": str(ipc_dir), "allowed_origins": binding["allowed_origins"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
