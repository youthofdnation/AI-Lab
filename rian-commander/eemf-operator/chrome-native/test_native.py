import io
import json
import struct
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import uuid
import host
import update


class TestV2(unittest.TestCase):
    def test_two_frames(self):
        buf = io.BytesIO()
        for _ in range(2):
            host.respond(buf, {"op":"hello", "profile":str(uuid.uuid4())})
        buf.seek(0)
        for _ in range(2):
            self.assertEqual(host.packet(buf)["op"],"hello")
        self.assertIsNone(host.packet(buf))

    def test_no_commands_or_host_overrides(self):
        for extra in ({"host":"other"},{"command":"run"},{"op":"navigate"},{"url":"https://example.invalid"}):
            buf = io.BytesIO()
            host.respond(buf, {"op":"hello","profile":str(uuid.uuid4()),**extra})
            buf.seek(0)
            with self.assertRaises((KeyError,ValueError)):
                host.packet(buf)
        with self.assertRaises(ValueError):
            host.packet(io.BytesIO(struct.pack("<I",99999999)))

    def test_https_endpoint_denies_redirect(self):
        with tempfile.TemporaryDirectory() as tmp, patch("host.http.client.HTTPSConnection") as conn:
            path = Path(tmp) / "fake"
            path.write_text("x"*50)
            conn.return_value.getresponse.return_value.status = 302
            self.assertEqual(host.call({"op":"hello"},path),{"error":"CHROME_REJECTED"})
            conn.assert_called_once_with(host.DOMAIN,timeout=12)
            self.assertEqual(conn.return_value.request.call_args.args[:2],("POST",host.ENDPOINT))

    def test_backup_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "extension"
            folder.mkdir()
            (folder/"manifest.json").write_text('{"version":"0.3.4"}')
            real = update.HERE.parent / "web-chat-extension"
            for path in real.iterdir():
                if path.name in update.ORIGINAL and path.name != "manifest.json":
                    (folder/path.name).write_text("previous")
            sig = update.signatures(folder)
            with self.assertRaises(ValueError):
                update.upgrade(folder,real,lambda:None)
            with patch.object(update, "ORIGINAL", sig):
                with self.assertRaises(RuntimeError):
                    update.upgrade(folder,real,lambda:(_ for _ in ()).throw(RuntimeError()))
                self.assertEqual(update.signatures(folder),sig)
                backup = update.upgrade(folder,real,lambda:None)
                self.assertEqual(update.signatures(backup),sig)
                self.assertEqual(update.signatures(folder),update.signatures(real))
                self.assertIsNone(update.upgrade(folder,real,lambda:None))


if __name__ == "__main__":
    unittest.main()
