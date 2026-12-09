"""Run locally provisioned direct roles alongside the Commander V2 supervisor."""
import importlib.util
import logging
from datetime import datetime, timezone

import os
from pathlib import Path
import socket
import ssl
import threading

from storage_inventory import volume_verifier
from direct_credentials import private_path
from cryptography.hazmat.primitives.serialization import load_pem_public_key

spec = importlib.util.spec_from_file_location("rian_direct",Path(__file__).with_name("direct-transfer.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)

def context(profile, purpose):
    ctx = ssl.create_default_context(purpose, cafile=profile["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(profile["certificate"], private_path(profile["key"]))
    ctx.verify_mode = ssl.CERT_REQUIRED
    if profile.get("crl"):
        ctx.load_verify_locations(cafile=profile["crl"])
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx

def revocation_check(profile):
    if not profile.get("crl"):
        return None
    from cryptography import x509
    ca = x509.load_pem_x509_certificate(Path(profile["ca"]).read_bytes())
    path = Path(profile["crl"])
    snapshot = None
    highest_number = -1
    def check(peer):
        nonlocal snapshot, highest_number
        try:
            st = path.stat()
            stamp = (st.st_dev,st.st_ino,st.st_mtime_ns,st.st_size)
            if snapshot is None or snapshot[0] != stamp:
                crl = x509.load_pem_x509_crl(path.read_bytes())
                number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                if number < highest_number or crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
                    return False
                snapshot = (stamp,crl)
                highest_number = number
            crl = snapshot[1]
            now = datetime.now(timezone.utc)
            cert = x509.load_der_x509_certificate(peer)
            return (cert.issuer == ca.subject and cert.not_valid_before_utc <= now < cert.not_valid_after_utc
                    and crl.last_update_utc <= now < crl.next_update_utc
                    and crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None)
        except (OSError,ValueError,TypeError,x509.ExtensionNotFound):
            return False
    return check


def control_client(config, bearer):
    profile = config["direct_transfer"]
    allowed_hosts = {socket.gethostname().casefold(), socket.getfqdn().casefold()}
    if config["device_id"].casefold() not in allowed_hosts:
        raise ValueError("DIRECT_DEVICE_MISMATCH")
    origin = profile.get("control_origin", config["relay_url"])
    if origin != config["relay_url"] or "token_file" in profile:
        bearer = private_path(profile["token_file"]).read_text("utf-8").strip()
    return d.ControlClient(origin,bearer)


def start(config, bearer):
    profile = config["direct_transfer"]
    ctrl = control_client(config, bearer)
    public_key = load_pem_public_key(private_path(profile["grant_public_key_file"]).read_bytes())
    if not isinstance(public_key, d.Ed25519PublicKey):
        raise ValueError("ED25519_PUBLIC_KEY_REQUIRED")
    stop = threading.Event()
    receiver = None
    src = profile.get("source")
    if src:
        tls = context(src,ssl.Purpose.SERVER_AUTH)
        check_peer = revocation_check(src)
        limit = src.get("bytes_per_second",0)
        if type(limit) is not int or limit < 0 or not src["roots"] or not src["peers"]:
            raise ValueError("INVALID_SOURCE_PROFILE")
        for root in src["roots"].values():
            p = Path(root)
            if not p.is_absolute() or not p.is_dir() or p == Path(p.anchor) or p.is_symlink():
                raise ValueError("APPROVED_PROJECT_ROOT_REQUIRED")
        attestations = {}
        def source_verified(root_id,role,volume_id):
            spec = src.get("volume_roots",{}).get(root_id)
            if spec is None:
                return role is None and volume_id is None
            if role is None and volume_id is None:
                role, volume_id = spec.get("role"), spec.get("volume_id")
            if role not in ("CENTRAL","COMPUTE") or spec.get("role")!=role or spec.get("volume_id")!=volume_id:
                return False
            try:
                mount = Path(spec["mount"])
                root = Path(src["roots"][root_id]).resolve(strict=True)
                if root==mount or not root.is_relative_to(mount) or root.stat().st_dev!=mount.stat().st_dev:
                    return False
                if root_id not in attestations:
                    attestations[root_id]=volume_verifier(mount,volume_id,role=role)
                return attestations[root_id](mount)
            except (ValueError,OSError,KeyError,RuntimeError):
                return False
        def worker():
            delay = 2
            while not stop.is_set():
                try:
                    d.run_source_once(ctrl,src["roots"],tls,public_key=public_key,source_device=config["device_id"],tailscale_binary=src["tailscale_binary"],
                                      peers=src["peers"],bytes_per_second=limit,releases=src.get("releases"),peer_active=check_peer,cancel_event=stop,
                                      source_verified=source_verified)
                    delay = 2
                except (OSError,ValueError,d.DirectError,ConnectionError,d.http.client.HTTPException):
                    logging.warning("DIRECT_SOURCE_TASK_PAUSED")
                    delay = min(60, 2*delay)
                stop.wait(delay)
    dst = profile.get("receiver")
    if dst:
        tls_server = context(dst,ssl.Purpose.CLIENT_AUTH)
        mount = Path(dst["mount"])
        role = dst.get("storage_role","CENTRAL")
        verify = volume_verifier(mount,dst["volume_id"],role=role)
        if not verify(mount):
            raise ValueError("EXTERNAL_MOUNT_NOT_VERIFIED")
        receiver = d.DirectReceiver((dst["address"],dst["port"]),tls_context=tls_server,
            public_key=public_key,
            target_device=config["device_id"],root_id=dst["root_id"],destination_root=dst["root"],
            mount_anchor=mount,mount_verified=verify,storage_role=role,volume_id=dst["volume_id"],grant_active=ctrl.active,on_delivered=ctrl.delivered,peer_active=revocation_check(dst))
        threading.Thread(target=receiver.serve_forever,daemon=True).start()
    if src:
        threading.Thread(target=worker,daemon=True).start()
    def close():
        stop.set()
        if receiver:
            receiver.shutdown()
            receiver.server_close()
    return close
