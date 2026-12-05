"""Run locally provisioned direct roles alongside the Commander V2 supervisor."""
import importlib.util
import logging

import os
from pathlib import Path
import socket
import ssl
import threading

from storage_inventory import volume_verifier

spec = importlib.util.spec_from_file_location("rian_direct",Path(__file__).with_name("direct-transfer.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

def private_path(value):
    p = Path(value)
    if not p.is_absolute() or not p.is_file() or p.is_symlink():
        raise ValueError("INVALID_CREDENTIAL_PATH")
    if os.name != "nt" and p.stat().st_mode & 0o077:
        raise ValueError("PRIVATE_FILE_PERMISSIONS_REQUIRED")
    return p

def context(profile, purpose):
    ctx = ssl.create_default_context(purpose, cafile=profile["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(profile["certificate"], private_path(profile["key"]))
    ctx.verify_mode = ssl.CERT_REQUIRED
    if profile.get("crl"):
        ctx.load_verify_locations(cafile=profile["crl"])
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx

def start(config, bearer):
    profile = config["direct_transfer"]
    allowed_hosts = {socket.gethostname().casefold(), socket.getfqdn().casefold()}
    if config["device_id"].casefold() not in allowed_hosts:
        raise ValueError("DIRECT_DEVICE_MISMATCH")
    origin = profile.get("control_origin", config["relay_url"])
    if origin != config["relay_url"] or "token_file" in profile:
        bearer = private_path(profile["token_file"]).read_text("utf-8").strip()
    ctrl = d.ControlClient(origin,bearer)
    stop = threading.Event()
    receiver = None
    src = profile.get("source")
    if src:
        tls = context(src,ssl.Purpose.SERVER_AUTH)
        limit = src.get("bytes_per_second",0)
        if type(limit) is not int or limit < 0 or not src["roots"] or not src["peers"]:
            raise ValueError("INVALID_SOURCE_PROFILE")
        for root in src["roots"].values():
            p = Path(root)
            if not p.is_absolute() or not p.is_dir() or p == Path(p.anchor) or p.is_symlink():
                raise ValueError("APPROVED_PROJECT_ROOT_REQUIRED")
        def worker():
            delay = 2
            while not stop.is_set():
                try:
                    d.run_source_once(ctrl,src["roots"],tls,tailscale_binary=src["tailscale_binary"],
                                      peers=src["peers"],bytes_per_second=limit,releases=src.get("releases"))
                    delay = 2
                except (OSError,ValueError,d.DirectError,ConnectionError,d.http.client.HTTPException):
                    logging.warning("DIRECT_SOURCE_TASK_PAUSED")
                    delay = min(60, 2*delay)
                stop.wait(delay)
    dst = profile.get("receiver")
    if dst:
        tls_server = context(dst,ssl.Purpose.CLIENT_AUTH)
        mount = Path(dst["mount"])
        verify = volume_verifier(mount,dst["volume_id"])
        if not verify(mount):
            raise ValueError("EXTERNAL_MOUNT_NOT_VERIFIED")
        receiver = d.DirectReceiver((dst["address"],dst["port"]),tls_context=tls_server,
            secret=bytes.fromhex(private_path(dst["verification_key_file"]).read_text().strip()),
            target_device=config["device_id"],root_id=dst["root_id"],destination_root=dst["root"],
            mount_anchor=mount,mount_verified=verify,grant_active=ctrl.active,on_delivered=ctrl.delivered)
        threading.Thread(target=receiver.serve_forever,daemon=True).start()
    if src:
        threading.Thread(target=worker,daemon=True).start()
    def close():
        stop.set()
        if receiver:
            receiver.shutdown()
            receiver.server_close()
    return close
