import unittest
import platform
from pathlib import Path
from storage_inventory import macos, external_mount

class StorageTest(unittest.TestCase):
    @unittest.skipUnless(platform.system() in ("Windows","Darwin"), "native storage API")
    def test_native_inventory_contains_a_mounted_volume(self):
        from storage_inventory import inventory
        result = inventory()
        self.assertTrue(result["disks"])
        self.assertTrue(any(v["mounts"] and v["id"] and v["bytes"] and v["free"] is not None for v in result["volumes"]))

    def test_external_apfs_resolves_physical_store(self):
        def query(*args):
            if args[0]=="list":
                return {"AllDisksAndPartitions":[{"DeviceIdentifier":"disk2","Partitions":[{"DeviceIdentifier":"disk2s1"}]},
                        {"DeviceIdentifier":"disk3","APFSVolumes":[{"DeviceIdentifier":"disk3s1"}]}]}
            if args[0]=="apfs":
                return {"Containers":[{"ContainerReference":"disk3","PhysicalStores":[{"DeviceIdentifier":"disk2s1"}]}]}
            return {"disk2":{"VirtualOrPhysical":"Physical","Internal":False,"BusProtocol":"USB"},
                    "disk2s1":{},"disk3":{"VirtualOrPhysical":"Virtual"},
                    "disk3s1":{"VolumeUUID":"A","MountPoint":"/Volumes/Backup","FilesystemType":"apfs",
                    "VolumeTotalSpace":1000,"VolumeFreeSpace":600}}[args[-1]]
        s=macos(query)
        v=s["volumes"][-1]
        self.assertTrue(v["external"])
        self.assertEqual((v["used"],v["encryption"]),(400,"UNKNOWN"))
        anchor=str(Path.cwd())
        v["mounts"]=[anchor]
        self.assertTrue(external_mount(anchor,"A",s))
        self.assertFalse(external_mount(anchor,"B",s))
        v["external"]=None
        self.assertFalse(external_mount(anchor,"A",s))

if __name__=="__main__":
    unittest.main()
