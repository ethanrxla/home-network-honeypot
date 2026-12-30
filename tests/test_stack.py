import io
import json
import os
import signal
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from alerter.alerts import Outbox, event, follow, main, monitor, post, routes
from scripts.stack import override, select

LAN = b'{"src_host":"192.0.2.1","src_port":50121,"dst_port":80,"logtype":3001,"logdata":{}}'
SSH = b'{"eventid":"cowrie.login.failed","src_ip":"192.0.2.2","session":"abc","username":"root","password":"junk"}'


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "queue"
        self.box = Outbox(self.path)
        self.addCleanup(self.box.db.close)
        self.urls = routes({"DISCORD_WEBHOOK_URL": "base", "DISCORD_WEBHOOK_STATUS": "status"})

    def test_every_event_without_dedupe(self):
        names = ["session.connect", "client.version", "login.failed", "login.failed",
                 "login.success", "command.input", "command.input", "session.file_download",
                 "session.file_upload", "session.closed"]
        for name in names * 2:
            raw = dict(json.loads(SSH), eventid="cowrie." + name, input="whoami",
                       url="example.invalid", filename="sample", shasum="a"*64)
            kind, text = event("SSH", json.dumps(raw))
            self.assertIn("cowrie." + name, text)
            if "file_" in name:
                self.assertEqual(kind, "MALWARE")
                self.assertIn("SHA-256=" + "a"*64, text)
                self.assertIn("example.invalid", text)
            else:
                self.assertEqual(kind, "SSH")
            self.box.enqueue(kind, text)
        while self.box.drain(self.urls, lambda url, msg: self.out.append(msg)):
            pass
        self.assertEqual(len(self.out), 20)
        self.assertEqual(self.out[:10], self.out[10:])

    def test_lan_and_bad_data(self):
        for raw in [b"bad", b"[]", b"{}", LAN.replace(b"3001", b"1000")]:
            self.assertIsNone(event("LAN", raw))
        for _ in range(2):
            self.assertEqual(event("LAN", LAN), ("LAN", "LAN 192.0.2.1 port=80 logtype=3001 {}"))

    def test_routes(self):
        env = {"DISCORD_WEBHOOK_" + k: k.lower() for k in self.urls}
        self.assertEqual(list(routes(env).values()), ["ssh", "lan", "malware", "status"])
        self.assertEqual(list(self.urls.values()), ["base", "base", "base", "status"])

    def test_restart_rate_limit_order_and_independent_status(self):
        with self.box.db:
            self.box.enqueue("SSH", "first")
            self.box.enqueue("LAN", "second")
            self.box.save({"SSH": {"offset": 123}})
        self.box.drain(self.urls, lambda *_: 12.5, lambda: 0)
        self.box.db.close()
        box = Outbox(self.path)
        self.addCleanup(box.db.close)
        self.assertEqual(box.load(self.path)["SSH"]["offset"], 123)
        box.enqueue("STATUS", "healthy")
        def deliver(url, msg):
            self.out.append((url, msg))
        self.assertTrue(box.drain(self.urls, deliver, lambda: 1))
        self.assertFalse(box.drain(self.urls, deliver, lambda: 12))
        for i in range(6):
            self.assertTrue(box.drain(self.urls, lambda *_: 0, lambda: 12.5 + i * 100))
        while box.drain(self.urls, deliver, lambda: 1000):
            pass
        self.assertEqual(self.out, [("status", "healthy"), ("base", "first"), ("base", "second")])

    def test_live_loop_start_stop_and_restart(self):
        log = self.path.with_name("sensor")
        log.write_bytes(SSH + b"\n" + SSH + b"\n")
        hooks = {key: "https://" + "discord.com" + "/api/" + "webhooks/" + "1/" + key
                 for key in ("SSH", "STATUS")}
        env = {"DRY_RUN": "0", "SENSORS": "SSH", "DISCORD_WEBHOOK_URL": hooks["SSH"],
               "DISCORD_WEBHOOK_STATUS": hooks["STATUS"]}
        def send(url, message):
            self.out.append((url, message))
        handlers = {}
        def register(sig, handler):
            handlers[sig] = handler
        def idle(_):
            handlers[signal.SIGTERM]()
        with patch.dict(os.environ, env, clear=True), patch("alerter.alerts.LOGS", {"SSH": log}), \
                patch("signal.signal", register), patch("time.sleep", idle):
            main(self.path.parent, send)
            main(self.path.parent, send)
        self.assertEqual([u for u, _ in self.out], [hooks[k] for k in
                         ("STATUS", "SSH", "SSH", "STATUS", "STATUS", "STATUS")])
        self.assertIn("started", self.out[0][1])
        self.assertIn("stopping", self.out[-1][1])

    def test_rollback_keeps_checkpoint_and_queue_together(self):
        with self.assertRaises(RuntimeError), self.box.db:
            self.box.enqueue("LAN", "hit")
            self.box.save({"LAN": {"offset": 10}})
            raise RuntimeError()
        self.assertEqual(self.box.load(self.path.with_suffix(".missing")), {})
        self.assertFalse(self.box.drain(self.urls))

    def test_heartbeat_backlog_quiet_restart_and_recovery(self):
        state = {}
        probe = self.path.with_name(".health")
        def tick(now, count=0):
            monitor(state, {"SSH": self.path}, now, count,
                    lambda k, text: self.out.append((k, text)))
        probe.write_text("123 1")
        tick(0)
        tick(599)
        self.assertFalse(self.out)
        tick(600, 31)
        tick(601, 32)
        self.assertEqual(len(self.out), 2)
        self.assertIn("pending=31", self.out[0][1])
        self.assertIn("no logs", self.out[1][1])
        state["SSH"]["last"] = 602
        probe.write_text("124 0")
        tick(602)
        probe.write_text("124 1")
        tick(603)
        tick(21600)
        tick(21601)
        self.assertTrue(all(k == "STATUS" for k, _ in self.out))
        for word in ("resumed", "restarted", "unhealthy", "healthy again", "heartbeat"):
            self.assertEqual(sum(word in text for _, text in self.out), 1)

    def test_http_backoff_and_redaction(self):
        secret = "https://" + "discord.com" + "/api/" + "webhooks/" + "42/private"
        _, text = event("SSH", json.dumps(dict(json.loads(SSH), input=secret)))
        self.assertIn("[redacted]", text)
        def send(request, timeout):
            self.assertEqual(json.loads(request.data)["allowed_mentions"], {"parse": []})
            raise HTTPError("", 429, "", {"Retry-After": "2"}, io.BytesIO(b'{"retry_after":3.5}'))
        def fail(*args, **kwargs):
            raise URLError(secret)
        with redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(post(secret, text, send), 3.5)
            self.assertEqual(post(secret, text, fail), 0)
        self.assertNotIn("private", text + stream.getvalue())

    def test_tail_restart_partial_rotation_truncation(self):
        cursor = {}
        with tempfile.TemporaryDirectory(dir=".") as d:
            path = Path(d) / "fixture"
            path.write_bytes(b"first\npart")
            follow(path, cursor, self.out.append)
            with path.open("ab") as handle:
                handle.write(b"ial\n")
            cursor = dict(cursor)
            follow(path, cursor, self.out.append)
            with path.open("ab") as handle:
                handle.write(b"last\n")
            path.rename(path.with_suffix(".old"))
            path.write_bytes(b"new file\n")
            follow(path, cursor, self.out.append)
            path.write_bytes(b"new\n")
            follow(path, cursor, self.out.append)
        self.assertEqual(self.out, [b"first\n", b"partial\n", b"last\n", b"new file\n", b"new\n"])


class BindingTests(unittest.TestCase):
    @patch("scripts.stack.socket.socket")
    @patch("scripts.stack.owner", return_value="busy-service")
    @patch("scripts.stack.sys.platform", "win32")
    def test_conflict_and_disabled(self, owner, sock):
        sock.return_value.__enter__.return_value.bind.side_effect = [OSError(), *([None]*8)]
        with redirect_stdout(io.StringIO()) as log:
            selected = select({"SSH_PUBLIC_PORT": "22", "HTTP_PORT": "0", "FTP_PORT": "2121"})
        self.assertIn("busy-service", log.getvalue())
        self.assertEqual(selected["ftp"], "0.0.0.0:2121:21")
        self.assertFalse({"smb", "http", "ssh", "rdp"} & selected.keys())
        self.assertEqual(override(selected)["services"]["cowrie"]["profiles"], ["skipped"])

    @patch("scripts.stack.sys.platform", "linux")
    @patch("scripts.stack.socket.socket")
    def test_linux(self, sock):
        bindings = select({"LAN_BIND_IP": "127.0.0.1"})
        self.assertEqual(bindings["smb"], "127.0.0.1:445:445")
        self.assertEqual(bindings["ssh"], "0.0.0.0:2222:2222")
        self.assertEqual(len(bindings), 9)


    @patch("scripts.stack.socket.socket")
    def test_specific_ssh_binding(self, sock):
        selected = select({"SSH_BIND_IP": "192.0.2.2", "SSH_PUBLIC_PORT": "22"})
        self.assertEqual(selected["ssh"], "192.0.2.2:22:2222")
