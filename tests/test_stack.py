import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from alerter.alerts import Alerts, DAY, follow, post
from scripts.stack import override, select

LAN = b'{"src_host":"192.0.2.1","src_port":50121,"dst_port":80,"logtype":3001,"logdata":{}}'
SSH = b'{"eventid":"cowrie.login.failed","src_ip":"192.0.2.2","session":"abc","username":"root","password":"junk"}'


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.state = {}
        self.alerts = Alerts(self.state, self.out.append, 0)

    def event(self, kind, now=0, **kw):
        self.alerts.line("SSH", json.dumps(dict(eventid="cowrie." + kind,
                         src_ip="192.0.2.2", session="abc", **kw)), now)

    def test_summary(self):
        self.event("client.version", version="SSH-2.0-test")
        self.alerts.line("SSH", SSH, 0)
        for user in ["a", "b", "c", "a"]:
            self.event("login.failed", username=user, password="junk")
        self.event("command.input", input="whoami")
        self.event("session.file_download", filename="file", shasum="a"*64)
        self.assertFalse(self.out)
        self.event("session.closed")
        for expected in ["SSH-2.0-test", "attempts=5", "root (1)", "a (2)",
                         "junk (5)", "whoami", "file SHA-256=" + "a"*64]:
            self.assertIn(expected, self.out[0])
        self.assertNotIn("c (1)", self.out[0])

    def test_restart_and_rolling_window(self):
        self.event("session.closed")
        self.alerts = Alerts(json.loads(json.dumps(self.state)), self.out.append, 1)
        self.event("session.closed", DAY - 1)
        self.assertEqual(len(self.out), 1)
        self.event("session.closed", DAY)
        self.assertEqual(len(self.out), 2)

    def test_idle_and_hourly(self):
        self.alerts.line("SSH", SSH, 0)
        self.alerts.tick(300)
        self.assertEqual(len(self.out), 1)
        self.alerts.tick(3600)
        self.alerts.tick(3601)
        self.assertEqual(len(self.out), 2)
        self.assertIn("sessions=1 attempts=1", self.out[-1])
        self.alerts.tick(7200)
        self.assertIn("attempts=0", self.out[-1])

    def test_lan_and_bad_data(self):
        for raw in [b"bad", b"[]", b"{}", LAN.replace(b"3001", b"1000"), LAN, LAN]:
            self.alerts.line("LAN", raw, 0)
        self.assertEqual(self.out, ["LAN 192.0.2.1 port=80 logtype=3001"] * 2)

    def test_rate_limit(self):
        waits = []
        attempts = []
        def send(request, timeout):
            attempts.append(json.loads(request.data))
            if len(attempts) < 3:
                raise HTTPError("", 429, "", {}, io.BytesIO(b'{"retry_after":1.5}'))
            return io.BytesIO()
        self.assertTrue(post("https://example.invalid", "@everyone", send, waits.append))
        self.assertEqual(waits, [1.5, 2])
        self.assertEqual(attempts[0]["allowed_mentions"], {"parse": []})
        self.assertNotIn("@", attempts[0]["content"])

    def test_redaction(self):
        secret = "https://" + "discord.com" + "/api/" + "webhooks/" + "42/private"
        self.event("command.input", input=secret)
        self.event("session.closed")
        def fail(*args, **kwargs):
            raise URLError(secret)
        stream = io.StringIO()
        with redirect_stdout(stream):
            self.assertFalse(post(secret, "message", fail, lambda _: None))
        self.assertNotIn("private", self.out[0] + stream.getvalue())
        self.assertIn("[redacted]", self.out[0])

    def test_tail_restart_partial_rotation_truncation(self):
        cursor = {}
        with tempfile.TemporaryDirectory(dir=".") as d:
            path = Path(d) / "fixture"
            path.write_bytes(b"first\npart")
            follow(path, cursor, self.out.append)
            with path.open("ab") as handle:
                handle.write(b"ial\n")
            follow(path, dict(cursor), self.out.append)
            path.rename(path.with_suffix(".old"))
            path.write_bytes(b"new file\n")
            follow(path, cursor, self.out.append)
            path.write_bytes(b"new\n")
            follow(path, cursor, self.out.append)
        self.assertEqual(self.out, [b"first\n", b"partial\n", b"new file\n", b"new\n"])


class BindingTests(unittest.TestCase):
    @patch("scripts.stack.socket.socket")
    @patch("scripts.stack.owner", return_value="busy-service")
    @patch("scripts.stack.sys.platform", "win32")
    def test_conflict_and_disabled(self, owner, sock):
        sock.return_value.__enter__.return_value.bind.side_effect = [OSError(), *([None]*8)]
        with redirect_stdout(io.StringIO()) as log:
            selected = select({"HTTP_PORT": "0", "FTP_PORT": "2121"})
        self.assertIn("busy-service", log.getvalue())
        self.assertEqual(selected["ftp"], "0.0.0.0:2121:21")
        self.assertFalse({"smb", "http", "ssh"} & selected.keys())
        self.assertEqual(override(selected)["services"]["cowrie"]["profiles"], ["skipped"])

    @patch("scripts.stack.sys.platform", "linux")
    @patch("scripts.stack.socket.socket")
    def test_linux(self, sock):
        bindings = select({"LAN_BIND_IP": "127.0.0.1"})
        self.assertEqual(bindings["smb"], "127.0.0.1:445:445")
        self.assertEqual(bindings["ssh"], "0.0.0.0:2222:2222")
        self.assertEqual(len(bindings), 9)
