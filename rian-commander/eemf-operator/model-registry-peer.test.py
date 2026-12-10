"""Disposable loopback fixture for the registry contract test. Only synthetic files and keys."""
import os
import socket
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch

import registry_agent

spec = importlib.util.spec_from_file_location("direct_test", Path(__file__).with_name("direct-transfer.test.py"))
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)
d = suite.direct
d.LOCAL_VERIFY_WINDOW=8  # force multi-request local verification with tiny synthetic data


def reply(obj):
    print(json.dumps(obj), flush=True)


def run():
    fixture = suite.DirectTransferTest()
    fixture.setUp()
    # OS-provided temporary roots may be a macOS symlink or a Windows short name.
    fixture.source=fixture.source.resolve(strict=True)
    fixture.dest=fixture.dest.resolve(strict=True)
    try:
        native = None
        if os.environ.get("RIAN_REGISTRY_NATIVE_TEST")=="1":
            from storage_inventory import inventory
            mount=fixture.source.anchor
            volume=next(v for v in inventory()["volumes"] if any(Path(m)==Path(mount) for m in v["mounts"]))
            native={"device":socket.gethostname(),"volume_id":volume["id"],"root":"native","role":"COMPUTE"}
        reply({"cert":fixture.client_sha,"native":native})
        config=json.loads(input())
        fixture.server.public_key = suite.serialization.load_pem_public_key(config["publicKey"].encode())
        endpoints={n:d.ControlClient(config["url"],config[n],allow_test_loopback=True) for n in ("compute","central")}
        shared=b"synthetic repeated shard"
        for version in ("v1","v2"):
            folder=fixture.source/version
            folder.mkdir()
            (folder/"same.bin").write_bytes(shared)
            (folder/"delta.bin").write_bytes(("synthetic "+version).encode())
        roots={"compute":fixture.source,"central":fixture.dest}
        for line in sys.stdin:
            task=json.loads(line)
            if task["op"]=="stop":
                break
            if task["op"]=="native":
                report=registry_agent.observe({**native,"mount":fixture.source.anchor,"root_path":str(fixture.source),
                    "project":"demo","models":[{"model_id":"model","version":"v1","layout":"SOURCE","directory":"v1",
                                              "files":["same.bin","delta.bin"]}]},verify_files=True)
                d.ControlClient(config["url"],config["native"],allow_test_loopback=True).request("POST","/v2/direct-requests/registry/observe",report)
                reply({"file_count":len(report["models"][0]["files"]) if report["models"] else 0})
                continue
            src,version=task["source"],task["version"]
            dst="central" if src=="compute" else "compute"
            directory=version if src=="compute" else "demo/model/"+version+"/"+version
            source_root=roots[src]
            files={directory+"/"+name:d.file_sha(source_root/directory/name) for name in ("same.bin","delta.bin")}
            local={src:{"demo":{version:{"models":{"model":{"directory":directory,"files":files}}}}}}
            server=fixture.server
            server.target_device=dst
            server.root_id=dst
            server.root=fixture.dest if dst=="central" else fixture.source
            server.volume_id=dst+"-vol"
            server.storage_role="CENTRAL" if dst=="central" else "COMPUTE"
            server.mount_verified=lambda _:True   # synthetic volume identity
            server.grant_active=endpoints[dst].active
            server.on_delivered=endpoints[dst].delivered
            source=endpoints[src]
            def call(method,path,data=None):
                return source.request(method,path,data)
            if task["op"]=="observe":
                with patch.object(registry_agent,"gpu_sample",return_value=("Synthetic GPU",0)):
                    report=registry_agent.observe({"root_path":str(source_root),"mount":str(source_root.parent),
                    "role":"COMPUTE" if src=="compute" else "CENTRAL","project":"demo","volume_id":src+"-vol",
                    "root":src,"models":[{"model_id":"model","version":version,"directory":directory,
                    "layout":"SOURCE" if src=="compute" else "DELIVERED","files":["same.bin","delta.bin"]}]},
                    verify_files=True,verifier=lambda *_args,**_kwargs:lambda _mount:True)
                source.request("POST","/v2/direct-requests/registry/observe",report)
                reply({"verified":len(report["models"][0]["files"]) if report["models"] else 0})
                continue
            writes=[]
            original=d.http.client.HTTPSConnection.request
            def monitor(conn,method,path,body=None,headers=None,**kwargs):
                if method=="PUT" and path.startswith("/direct/v1/"):
                    writes.append(len(body))
                return original(conn,method,path,body,headers or {},**kwargs)
            # Python 3.12 resolves the class by name in super(HTTPSConnection, self).
            original_init = d.http.client.HTTPSConnection.__init__
            def test_connection(conn, host, port=None, **kwargs):
                if host == "100.64.0.1":
                    host, port = "127.0.0.1", fixture.server.server_port
                original_init(conn, host, port, **kwargs)
            with patch.object(d.http.client.HTTPSConnection,"request",monitor), patch.object(
                    d.http.client.HTTPSConnection,"__init__",test_connection), patch.object(
                    d,"tailnet_preflight",return_value="DIRECT"):
                for _ in range(8):
                    received=d.run_source_once(type("Local",(),{"request":staticmethod(call)})(),{src:str(source_root)},fixture.client_tls,
                        public_key=server.public_key,source_device=src,peers={"https://100.64.0.1:18443":fixture.server_sha},releases=local,source_verified=lambda root,role,volume:root==src and volume==src+"-vol" and role==("COMPUTE" if src=="compute" else "CENTRAL"))
                    if received.get("state")=="IDLE":
                        break
            dest=server.root/"demo"/"model"/version/version
            reply({"body_bytes":sum(writes),"chunks":len(writes),
                   "verified":{p.name:d.file_sha(p) for p in dest.glob("*.bin")} if dest.is_dir() else {}})
    finally:
        fixture.doCleanups()


if __name__=="__main__":
    run()
