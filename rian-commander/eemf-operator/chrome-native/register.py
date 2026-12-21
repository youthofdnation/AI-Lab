"""Install/remove this Windows user's V2-only host. No browser policy changes."""
import argparse
from pathlib import Path
import json
import os
import re
import shutil
import sys

NAME = "company.rian.chrome_v2"
KEY = "Software\\Google\\Chrome\\NativeMessagingHosts\\" + NAME


def main():
    if sys.platform != "win32":
        raise SystemExit("Windows only")
    import winreg
    parser = argparse.ArgumentParser()
    parser.add_argument("--extension-id", help="ID of the approved unpacked Chrome extension")
    parser.add_argument("--device-file", default=os.getenv("RIAN_V2_CHROME_AGENT_FILE"))
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()
    home = Path(os.environ["LOCALAPPDATA"]) / "RIAN" / "ChromeV2"
    manifest = home / (NAME + ".json")
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            if winreg.QueryValueEx(key, "")[0] != str(manifest):
                raise SystemExit("A different host is already registered.")
    except FileNotFoundError:
        if args.remove:
            return
    if args.remove:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, KEY)
        for path in (manifest, home / "binding.json", home / "run.cmd", home / "host.py"):
            path.unlink(missing_ok=True)
        return
    if not re.fullmatch("[a-p]{32}", args.extension_id or ""):
        parser.error("Specify the exact Chrome extension ID")
    device = Path(args.device_file or "")
    if (not device.is_absolute() or not device.is_file() or device.is_symlink() or
        str(device).startswith("\\\\") or not 40 <= device.stat().st_size <= 300):
        parser.error("Provide the path to the local V2 device credential file, never its contents")
    if any(c in str(home) + sys.executable for c in '%"!\r\n'):
        raise SystemExit("Use a standard local installation path")
    if home.is_symlink():
        raise SystemExit("Refusing redirected installation path")
    home.mkdir(parents=True, exist_ok=True)
    origin = "chrome-extension://" + args.extension_id + "/"
    # Chrome supplies the caller origin and a numeric parent-window argument.
    runner = home / "run.cmd"
    runner.write_text('@echo off\n"' + sys.executable + '" -I -B "%~dp0host.py" "%~1"\n',
                      encoding="mbcs")
    shutil.copyfile(Path(__file__).with_name("host.py"), home / "host.py")
    (home / "binding.json").write_text(json.dumps({"device_file": str(device), "origin": origin}), encoding="utf-8")
    manifest.write_text(json.dumps({"name": NAME, "path": str(runner), "type": "stdio",
                                    "description": "RIAN Commander V2 per-device relay",
                                    "allowed_origins": [origin]}), encoding="utf-8")
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))
    print("Registered V2 Chrome relay for the current Windows user. No authorization granted.")


if __name__ == "__main__":
    main()
