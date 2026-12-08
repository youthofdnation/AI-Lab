"""Fixed, read-only Windows and macOS storage inventory. No caller-supplied commands."""
import json
import os
import platform
import plistlib
import re
import subprocess
from pathlib import Path

WINDOWS_QUERY = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$enc=@{}
try {Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {$enc[$_.MountPoint]=[string]$_.VolumeStatus}} catch {}
$disks=@(Get-Disk|ForEach-Object {
  [pscustomobject]@{number=$_.Number;name=$_.FriendlyName;id=$_.UniqueId;bus=[string]$_.BusType;bytes=$_.Size;system=($_.IsSystem -or $_.IsBoot);health=[string]$_.HealthStatus}
})
$volumes=@(Get-Partition|ForEach-Object {
  $p=$_; $v=$p|Get-Volume -ErrorAction SilentlyContinue
  $mounts=@($p.AccessPaths|Where-Object {$_ -and $_ -notlike '\\?\*' -and $_ -notmatch '^\\\\\?\\'})
  $encstate=$enc[([string]$p.DriveLetter+':')]
  $used=$null
  if($null -ne $v.Size -and $v.Size -gt 0){$used=$v.Size-$v.SizeRemaining}
  [pscustomobject]@{disk=$p.DiskNumber;partition=$p.PartitionNumber;partition_type=[string]$p.Type;partition_bytes=$p.Size;mounts=$mounts;id=$v.Path;fs=$v.FileSystem;bytes=$v.Size;used=$used;free=$v.SizeRemaining;encryption=if($encstate){$encstate}else{'UNKNOWN'}}
})
[pscustomobject]@{disks=$disks;volumes=$volumes}|ConvertTo-Json -Compress -Depth 5
"""

def windows():
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    raw = subprocess.check_output([str(exe), "-NoProfile", "-NonInteractive", "-Command", WINDOWS_QUERY], timeout=60)
    result = json.loads(raw.decode("utf-8-sig"))
    disks = {d["number"]: d for d in result["disks"]}
    for d in disks.values():
        d["external"] = True if d["bus"] == "USB" and not d["system"] else (False if d["system"] else None)
    for v in result["volumes"]:
        v["external"] = disks.get(v["disk"], {}).get("external")
    return result

def mac_plist(*args):
    return plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil", *args], timeout=15))

def macos(query=mac_plist):
    listing = query("list", "-plist")["AllDisksAndPartitions"]
    containers = query("apfs", "list", "-plist").get("Containers", [])
    apfs_volumes = {c["ContainerReference"]:c.get("Volumes", []) for c in containers}
    # Some diskutil releases enumerate synthesized volumes only in apfs list.
    listed = {d["DeviceIdentifier"] for d in listing}
    listing = list(listing) + [{"DeviceIdentifier":c} for c in apfs_volumes if c not in listed]
    parents = {p["DeviceIdentifier"]:disk["DeviceIdentifier"] for disk in listing for p in disk.get("Partitions", [])}
    by_container = {c["ContainerReference"]:[parents.get(s["DeviceIdentifier"]) for s in c.get("PhysicalStores", [])] for c in containers}
    result = {"disks":[], "volumes":[]}
    physical = {}
    for disk in listing:
        name = disk["DeviceIdentifier"]
        info = query("info","-plist",name)
        if name in by_container or info.get("VirtualOrPhysical") == "Virtual":
            continue
        ext = None if type(info.get("Internal")) is not bool else not info["Internal"]
        physical[name] = ext
        result["disks"].append(dict(number=name, name=info.get("MediaName"), id=info.get("DiskUUID"), external=ext,
                                    bus=info.get("BusProtocol"), bytes=info.get("TotalSize"), health=info.get("SMARTStatus","UNKNOWN")))
    seen = set()
    for disk in listing:
        name = disk["DeviceIdentifier"]
        stores = by_container.get(name,[name])
        flags = [physical.get(x) for x in stores]
        ext = True if flags and all(x is True for x in flags) else False if False in flags else None
        items = disk.get("Partitions",[]) + disk.get("APFSVolumes",[]) + apfs_volumes.get(name,[])
        if not items and name in physical:
            items = [disk]
        for p in items:
            identifier = p["DeviceIdentifier"]
            if identifier in seen:
                continue
            seen.add(identifier)
            v = query("info","-plist",identifier)
            mount = v.get("MountPoint") or p.get("MountPoint")
            total, free, used = v.get("VolumeTotalSpace"), v.get("VolumeFreeSpace"), None
            if mount and (total is None or free is None) and hasattr(os,"statvfs"):
                try:
                    fs = os.statvfs(mount)
                    total = fs.f_blocks * fs.f_frsize
                    free = fs.f_bavail * fs.f_frsize
                    used = (fs.f_blocks-fs.f_bfree) * fs.f_frsize
                except OSError:
                    pass
            if used is None and total is not None and free is not None:
                used = total-free
            enc = v.get("FileVault",v.get("Encrypted"))
            result["volumes"].append(dict(disk=stores,partition=identifier,partition_type=v.get("Content"),
                partition_bytes=v.get("TotalSize"),mounts=[mount] if mount else [],id=v.get("VolumeUUID") or v.get("APFSVolumeUUID") or p.get("APFSVolumeUUID"),
                fs=v.get("FilesystemType"),bytes=total,used=used,free=free,external=ext,
                encryption=("ON" if enc else "OFF") if type(enc) is bool else "UNKNOWN"))
    return result

def inventory():
    if platform.system()=="Windows":
        return windows()
    if platform.system()=="Darwin":
        return macos()
    raise RuntimeError("STORAGE_PLATFORM_UNSUPPORTED")

def external_mount(anchor, volume_id, snapshot, *, role='CENTRAL'):
    """Never accept missing/ambiguous IDs, internal/unknown media, or another mount."""
    if not volume_id or not os.path.isabs(anchor):
        return False
    matches = [v for v in snapshot["volumes"] if v["id"] and v["id"].casefold()==volume_id.casefold()]
    return (len(matches)==1 and (matches[0]["external"] is True or role=="COMPUTE") and
            any(os.path.normcase(os.path.normpath(m))==os.path.normcase(os.path.normpath(anchor)) for m in matches[0]["mounts"]))

def volume_verifier(anchor, volume_id, *, role='CENTRAL'):
    # Confirm external physical backing at startup. Confirm the mounted volume
    # identity on every operation without spawning PowerShell per chunk.
    if role not in ('CENTRAL','COMPUTE') or not external_mount(anchor, volume_id, inventory(), role=role):
        raise ValueError("EXTERNAL_MOUNT_NOT_VERIFIED")
    initial_dev = os.stat(anchor).st_dev
    def verify(current):
        if os.stat(current).st_dev != initial_dev or Path(current) != Path(anchor) or not os.path.ismount(current):
            return False
        if os.name == "nt":
            import ctypes
            buf = ctypes.create_unicode_buffer(512)
            ok = ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(str(current).rstrip("\\")+"\\",buf,len(buf))
            return bool(ok) and buf.value.casefold()==volume_id.casefold()
        info = mac_plist("info","-plist",str(current))
        if (info.get("VolumeUUID") or info.get("APFSVolumeUUID")) != volume_id or info.get("MountPoint") != str(current):
            return False
        if type(info.get("Internal")) is bool:
            return role=="COMPUTE" or not info["Internal"]
        return external_mount(anchor,volume_id,inventory(),role=role)
    return verify

if __name__ == "__main__":
    print(json.dumps(inventory(),ensure_ascii=True))
