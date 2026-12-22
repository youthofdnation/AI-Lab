"""Upgrade a verified unpacked install and bind the same extension ID."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ORIGINAL = {
    "handoff.js": "3c302705fe3e3c8f5529ce54cbd29941de6b2b45b9c91d8434c02b784766882d",
    "live-api.mjs": "165eb5a441d269ec13e3212ce5fa5f80d631d81b21726b46759fc8c5f5916c4a",
    "live.css": "89df9e3a4de1ba745924e74493df968df20390be376fa3d4029b348c1bf11874",
    "live.html": "0aa0e300098c024bce2641f1a778d04aaa45ce40e42bb1539658f288773d2c76",
    "live.js": "3cc8b457aa27fe9c16f22416b90f0469a81aff94af4f7d45fe5f5da4984df687",
    "manifest.json": "c5841baaa4e7063880907fbccaf1d57275b9c789bfbd0476238dae1074f1d363",
    "popup.css": "468aff89314ea39ca97268e29be5bce406fbc68c530133a50cb8fc64e9fe3d53",
    "popup.html": "be9fd1393263dad606c23f10da289a64d58033146cc5ff71400ebc84e14fd381",
    "popup.js": "93b1c5feea5f421343a15ee2cd4eb67788b5477e2a3a5e026121a2eca1b8f687"
}


V040 = {**ORIGINAL,
    "controller.js": "35381574dfc26136030bf1a4583afba234ae042ae7f6bd86cf44ed0fac035f96",
    "cycle.js": "97727de87ce59a09bf93ed4f084380fda17115417f5521471b17fb1d43a001e1",
    "manifest.json": "f6cc5549b06020bf341df2d56ef2aa394101171e7247b05dce25395f17c7922a",
    "popup.js": "15f3bee7c043ce0af25e240cce22e5bcedffabd72f004e465a2a0e1c1c1aa290",
    "popup.html": "8604f7465786de724b5f002b3900a6318850dd13a9380abadeaffd7fa617520b",
    "live.js": "e8d2af9395735ee6a564d30ead88568d8bb59368d0a1bf8cec4977d706dbc919",
    "live.html": "ed218fd976dd06e2685401ede5355a58de5161efb9451c578ea78a7560ea6496",
}


def signatures(folder):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Expected local extension folder")
    checks = {}
    for path in folder.iterdir():
        if not path.is_file() or path.is_symlink():
            raise ValueError("Unexpected entry in extension directory")
        checks[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return checks


def chrome_id(folder):
    path = str(folder)
    if not path[1:3] == ":\\":
        raise ValueError("Local drive required")
    digest = hashlib.sha256((path[0].upper() + path[1:]).encode("utf-16-le")).hexdigest()
    return "".join(chr(97 + int(c, 16)) for c in digest[:32])


def upgrade(folder, source, register):
    before = signatures(folder)
    after = signatures(source)
    if not (set(after) == set(V040) | {"direct.js"} and
            json.loads((source / "manifest.json").read_text(encoding="utf-8"))["version"] == "0.4.1"):
        raise ValueError("Invalid 0.4.1 package")
    if before == after:
        register()
        return None
    if before not in (ORIGINAL, V040) or folder.parent.is_symlink():
        raise ValueError("Expected verified 0.3.4 or 0.4.0. No changes made.")
    version = "040" if before == V040 else "034"
    backup = folder.with_name("backup-extension-" + version + "-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    with tempfile.TemporaryDirectory(dir=folder.parent, prefix="staging-041-") as tmp:
        stage = Path(tmp) / "extension"
        shutil.copytree(source, stage)
        if signatures(stage) != after or signatures(folder) != before:
            raise ValueError("Verification failed before upgrade")
        folder.rename(backup)
        try:
            stage.rename(folder)
            if signatures(folder) != after:
                raise ValueError("Verification failed after upgrade")
            register()
        except BaseException:
            if folder.exists():
                folder.rename(stage)
            backup.rename(folder)
            raise
    return backup


if __name__ == "__main__":
    if sys.platform != "win32":
        raise SystemExit("Windows only")
    parser = argparse.ArgumentParser()
    parser.add_argument("--folder", type=Path, default=Path(r"C:\DEV\AI\RIAN-Web-Live-0.3.1\extension"))
    args = parser.parse_args()
    if not os.getenv("RIAN_V2_CHROME_AGENT_FILE"):
        raise SystemExit("Local V2 Chrome device file not configured. No changes made.")
    extension_id = chrome_id(args.folder)
    def bind():
        subprocess.run([sys.executable, "-I", "-B", str(HERE / "register.py"),
                        "--extension-id", extension_id], check=True)
    backup = upgrade(args.folder, HERE.parent / "web-chat-extension", bind)
    print("Verified 0.4.1. ID", extension_id, "Backup", backup or "unchanged")
    print("Reload this extension in Chrome. Enable the PC on the V2 permissions page.")
