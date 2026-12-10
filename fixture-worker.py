"""Run the existing Commander agent with only a generated test mailbox and no real account adapter."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

def main():
    origin = os.environ["LAB_MAIL_ORIGIN"]
    if not re.fullmatch(r"https://rian-google-mail-lab-[a-z0-9-]+\.up\.railway\.app", origin):
        raise SystemExit("LAB_ORIGIN_REQUIRED")
    if os.environ.get("LAB_MAIL_ORIGIN_SHA256") != hashlib.sha256(origin.encode()).hexdigest():
        raise SystemExit("ORIGIN_PIN_MISMATCH")
    if len(os.environ.get("RIAN_V2_DEVICE_TOKEN", "")) < 43:
        raise SystemExit("FIXTURE_DEVICE_REQUIRED")
    account = "synthetic.user@example.test"
    root = Path(tempfile.mkdtemp(prefix="synthetic-worker-"))
    def msg(hours, subject, body, sender, folder="INBOX"):
        sent = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
        return dict(message_id=f"<{hours}@example.test>", subject=subject, body=body,
                    folder=folder, date=sent.isoformat(), to=account if folder=="INBOX" else "demo@example.test",
                    **{"from": sender})
    data = [
        msg(5, "Budget", "Meeting at noon.", "demo@example.test"),
        msg(4, "Re: Budget", "Confirmed.", account, "Sent"),
        msg(3, "Delivery", "Please check stock.", "warehouse@example.test"),
        msg(2, "Milestone", "Review is Wednesday.", "planning@example.test")
    ]
    box = root / "fixture.json"
    box.write_text(json.dumps(dict(account=account, messages=data)), encoding="utf8")
    allowed = ["mail.status","mail.sync","mail.search","mail.recent","mail.review_pending","mail.read"]
    cfg = dict(relay_url=origin, device_id="TEST-MAIL-01", state_dir=str(root/"state"),
               allowed_kinds=allowed, poll_seconds=4, mail=dict(source=dict(type="fixture", path=str(box)),
               account_type="outlook", account_fingerprint=hashlib.sha256(("rian-mail-account-v2|"+account).encode()).hexdigest(),
               data_dir=str(root/"index")))
    config = root/"worker.json"
    config.write_text(json.dumps(cfg), encoding="utf8")
    runner = Path(__file__).resolve().with_name("rian-v2-agent.py")
    mode = "status" if sys.argv[1:] == ["--check"] else "run" if not sys.argv[1:] else None
    if not mode:
        raise SystemExit("INVALID_WORKER_ARGUMENT")
    os.execv(sys.executable, [sys.executable, "-B", str(runner), mode, "--config", str(config)])

if __name__ == "__main__":
    main()
