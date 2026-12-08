"""Validate local credential permissions before reading or creating device keys."""
import os
from pathlib import Path
import stat
import subprocess


def private_acl(path):
    path = Path(path)
    if not path.is_absolute() or any(p.is_symlink() or getattr(p,"is_junction",lambda:False)() for p in (path,*path.parents)):
        raise ValueError("INVALID_CREDENTIAL_PATH")
    info = path.stat()
    if os.name != "nt":
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("PRIVATE_FILE_PERMISSIONS_REQUIRED")
        return path
    # Inspect effective allow entries using SIDs independently of UI language.
    check = r"""
$ErrorActionPreference='Stop'
$acl=Get-Acl -LiteralPath $env:RIAN_CREDENTIAL_ACL_PATH
$sid=[System.Security.Principal.SecurityIdentifier]
$owner=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted=@($owner,'S-1-5-18','S-1-5-32-544')
if ($acl.GetOwner($sid).Value -notin $trusted) {exit 1}
foreach ($entry in $acl.GetAccessRules($true,$true,$sid)) {
  if ($entry.AccessControlType -eq 'Allow' -and $entry.IdentityReference.Value -notin $trusted) {exit 1}
}
"""
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",check],
                            env={**os.environ,"RIAN_CREDENTIAL_ACL_PATH":str(path)},capture_output=True,timeout=15)
    if result.returncode:
        raise ValueError("PRIVATE_FILE_PERMISSIONS_REQUIRED")
    return path


def private_path(value):
    p = private_acl(value)
    if not p.is_file():
        raise ValueError("INVALID_CREDENTIAL_PATH")
    return p
