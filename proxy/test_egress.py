"""Tests for egress.py. They run during the image build (see Dockerfile), and locally with
`python3 -m unittest -v test_egress` in this folder wherever mitmproxy is importable, e.g.

    podman run --rm -v ./proxy:/t:ro,z -w /t --entrypoint python3 \
      docker.io/mitmproxy/mitmproxy:12.3.1 -m unittest -v test_egress
"""
import asyncio
import json
import logging
import os
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from mitmproxy.test import taddons, tflow

import egress


def policy(text, **env):
    with mock.patch.dict(os.environ, env):
        return egress.parse(text)


OAUTH2 = """
[inject."panel.test"]
Authorization = { oauth2 = { token_url = "https://panel.test/oauth2/token", client_id = "${ID}", client_secret = "${SECRET}" } }
"""


class ParseTest(unittest.TestCase):
    def setUp(self):
        egress.OAuth2Token._shared.clear()

    def test_empty(self):
        p = policy("")
        self.assertEqual((p.allow, p.block, p.inject), ([], [], {}))

    def test_hosts_are_normalised(self):
        p = policy('[allow]\nhosts = ["Example.COM."]\n[block]\nhosts = ["bad.test"]')
        self.assertEqual(p.allow, ["example.com"])
        self.assertEqual(p.block, ["bad.test"])

    def test_rejects_mistakes(self):
        for text in [
            "[nope]\n",
            '[allow]\nhost = ["a.test"]',
            '[allow]\nhosts = ["https://a.test"]',
            '[allow]\nhosts = "a.test"',
            '[inject."a.test"]\n',
            '[inject."a.test"]\nX = 1',
            '[inject."a.test"]\nX = { bearer = "x" }',
        ]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                policy(text)

    def test_string_and_basic(self):
        p = policy('[inject."a.test"]\nX-Key = "k-${K}"\nAuthorization = { basic = "u:${K}" }', K="s3cret")
        self.assertEqual(p.inject["a.test"], {"X-Key": "k-s3cret", "Authorization": "Basic dTpzM2NyZXQ="})

    def test_empty_variable_skips_host(self):
        p = policy('[inject."a.test"]\nX-Key = "${K}"\n[inject."b.test"]\nX-Key = "fixed"', K="")
        self.assertEqual(list(p.inject), ["b.test"])

    def test_oauth2(self):
        p = policy(OAUTH2, ID="cid", SECRET="sec")
        tok = p.inject["panel.test"]["Authorization"]
        self.assertIsInstance(tok, egress.OAuth2Token)
        self.assertEqual((tok.token_url, tok.client_id, tok.client_secret, tok.scope),
                         ("https://panel.test/oauth2/token", "cid", "sec", ""))

    def test_oauth2_as_a_table(self):
        p = policy(
            '[inject."panel.test".Authorization.oauth2]\n'
            'token_url = "https://panel.test/oauth2/token"\nclient_id = "cid"\nclient_secret = "sec"\nscope = "a b"'
        )
        self.assertEqual(p.inject["panel.test"]["Authorization"].scope, "a b")

    def test_oauth2_reload_keeps_token(self):
        a = policy(OAUTH2, ID="cid", SECRET="sec").inject["panel.test"]["Authorization"]
        b = policy(OAUTH2, ID="cid", SECRET="sec").inject["panel.test"]["Authorization"]
        c = policy(OAUTH2, ID="cid", SECRET="other").inject["panel.test"]["Authorization"]
        self.assertIs(a, b)
        self.assertIsNot(a, c)

    def test_oauth2_empty_variable_skips_host(self):
        self.assertEqual(policy(OAUTH2, ID="cid", SECRET="").inject, {})

    def test_ask(self):
        a = policy("").ask
        self.assertEqual((a.enabled, a.timeout, a.temporary), (False, 120, 60))
        a = policy("[ask]\nenabled = true\ntimeout = 30\ntemporary = 15").ask
        self.assertEqual((a.enabled, a.timeout, a.temporary), (True, 30, 15))
        for text in ["[ask]\nenabled = 1", "[ask]\ntimeout = 0", "[ask]\ntemporary = true",
                     "[ask]\ntimeout = 1.5", "[ask]\nwait = 3", "ask = 1"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                policy(text)

    def test_oauth2_rejects_mistakes(self):
        for conf in [
            'token_url = "https://p.test/t", client_id = "c"',
            'token_url = "https://p.test/t", client_id = "c", client_secret = "s", scopes = "x"',
            'token_url = "http://p.test/t", client_id = "c", client_secret = "s"',
            'token_url = "https://p.test/t", client_id = "c", client_secret = 1',
        ]:
            with self.subTest(conf=conf), self.assertRaises(ValueError):
                policy(f'[inject."p.test"]\nAuthorization = {{ oauth2 = {{ {conf} }} }}')


class Stub:
    """A local token endpoint (plain HTTP; OAuth2Token takes any URL, parse() insists on https)."""

    def __init__(self, reply):
        self.reply = reply  # (status, body) for each request, or a callable
        self.forms = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                stub.forms.append(dict(urllib.parse.parse_qsl(self.rfile.read(n).decode())))
                status, body = stub.reply() if callable(stub.reply) else stub.reply
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}/oauth2/token"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OAuth2TokenTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # Talk to the stub directly even where a proxy is configured (podman passes the host's
        # proxy variables into builds); urllib reads these on every request.
        p = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1,localhost", "NO_PROXY": "127.0.0.1,localhost"})
        p.start()
        self.addCleanup(p.stop)

    def stub(self, reply):
        s = Stub(reply)
        self.addCleanup(s.close)
        return s

    async def test_fetches_once_and_caches(self):
        s = self.stub((200, {"access_token": "t1", "expires_in": 3600}))
        tok = egress.OAuth2Token(s.url, "cid", "sec", "server.view")
        self.assertEqual(await tok.header(), "Bearer t1")
        self.assertEqual(await tok.header(), "Bearer t1")
        self.assertEqual(s.forms, [{"grant_type": "client_credentials", "client_id": "cid",
                                    "client_secret": "sec", "scope": "server.view"}])

    async def test_no_scope_field_without_scope(self):
        s = self.stub((200, {"access_token": "t1", "expires_in": 60}))
        await egress.OAuth2Token(s.url, "cid", "sec", "").header()
        self.assertNotIn("scope", s.forms[0])

    async def test_renews_before_expiry(self):
        n = iter(range(1, 100))
        s = self.stub(lambda: (200, {"access_token": f"t{next(n)}", "expires_in": 3600}))
        tok = egress.OAuth2Token(s.url, "cid", "sec", "")
        await tok.header()
        self.assertAlmostEqual(tok.renew_at - tok.fetched, 3540, delta=1)  # a minute early
        tok.renew_at = time.monotonic() - 1
        self.assertEqual(await tok.header(), "Bearer t2")

    async def test_lifetime_defaults(self):
        for expires_in, want in [(None, 300), ("120", 120), (0, 300), (True, 300), ("soon", 300)]:
            body = {"access_token": "t"} | ({} if expires_in is None else {"expires_in": expires_in})
            s = self.stub((200, body))
            with self.subTest(expires_in=expires_in):
                self.assertEqual(egress.OAuth2Token(s.url, "c", "s", "")._fetch(), ("t", want))

    async def test_errors(self):
        for reply, words in [
            ((401, {"error": "invalid_client"}), "answered 401"),
            ((200, {"error": "nope"}), "no access_token"),
            ((200, b"not json"), "oauth2/token"),
        ]:
            s = self.stub(reply)
            with self.subTest(reply=reply), self.assertRaisesRegex(RuntimeError, words):
                await egress.OAuth2Token(s.url, "c", "s", "").header()

    async def test_concurrent_requests_share_one_fetch(self):
        def slow():
            time.sleep(0.2)
            return 200, {"access_token": "t1", "expires_in": 3600}
        s = self.stub(slow)
        tok = egress.OAuth2Token(s.url, "c", "s", "")
        got = await asyncio.gather(*(tok.header() for _ in range(8)))
        self.assertEqual(set(got), {"Bearer t1"})
        self.assertEqual(len(s.forms), 1)

    async def test_refused(self):
        tok = egress.OAuth2Token("http://unused", "c", "s", "")
        tok.token, tok.fetched = "t1", time.monotonic()
        tok.refused("Bearer other", 401)
        self.assertEqual(tok.token, "t1")  # a different (older) token was refused
        tok.refused("Bearer t1", 403)
        self.assertEqual(tok.token, "t1")  # a 403 on a fresh token may be a scope problem
        tok.fetched -= 61
        tok.refused("Bearer t1", 403)
        self.assertIsNone(tok.token)
        tok.token, tok.fetched = "t2", time.monotonic()
        tok.refused("Bearer t2", 401)
        self.assertIsNone(tok.token)


class AddonTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        egress.OAuth2Token._shared.clear()

    def load(self, text, **env):
        """Runs the addon with `text` as its policy file, returning (addon, context)."""
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "egress.toml")
        with open(path, "w") as f:
            f.write(text)
        patches = [
            mock.patch.object(egress, "PATH", path),
            mock.patch.object(egress, "STATE", os.path.join(d.name, "decisions.json")),
            mock.patch.object(egress, "ASK_SOCKET", os.path.join(d.name, "ask.sock")),
            mock.patch.dict(os.environ, env),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        addon = egress.Egress()
        tctx = taddons.context(addon)
        tctx.__enter__()
        self.addCleanup(tctx.__exit__, None, None, None)
        # The test context leaves its Master's log handler on the root logger, bound to this
        # test's event loop; later tests' log calls would then fail on the closed loop.
        self.addCleanup(tctx.master._legacy_log_events.uninstall)
        addon.read_policy()
        self.dir = d.name
        return addon, tctx

    def flow(self, host, path="/", scheme="https"):
        f = tflow.tflow()
        f.request.scheme, f.request.host, f.request.port, f.request.path = scheme, host, 443, path
        f.request.headers.pop("Host", None)
        return f

    async def test_allow_and_block(self):
        addon, _ = self.load('[allow]\nhosts = ["ok.test"]\n[block]\nhosts = ["bad.ok.test"]')
        for host, refused in [("ok.test", False), ("api.ok.test", False), ("bad.ok.test", True), ("other.test", True)]:
            f = self.flow(host)
            await addon.http_connect(f)
            with self.subTest(host=host):
                self.assertEqual(f.response is not None and f.response.status_code == 403, refused)

    async def test_invalid_at_start_blocks_everything(self):
        addon, _ = self.load("[allow\n")
        f = self.flow("any.test")
        await addon.request(f)
        self.assertEqual(f.response.status_code, 403)

    async def test_decrypts_only_inject_hosts(self):
        _, tctx = self.load('[inject."a.test"]\nX = "1"')
        self.assertEqual(tctx.options.allow_hosts, [r"^a\.test(:\d+)?$"])
        _, tctx = self.load("")
        self.assertEqual(tctx.options.ignore_hosts, [".*"])

    async def test_injects_over_https_only(self):
        addon, _ = self.load('[inject."a.test"]\nX-Key = "${K}"', K="s3cret")
        f = self.flow("a.test")
        await addon.request(f)
        self.assertEqual(f.request.headers["X-Key"], "s3cret")
        f = self.flow("a.test", scheme="http")
        await addon.request(f)
        self.assertNotIn("X-Key", f.request.headers)
        f = self.flow("a.test")
        f.request.http_version = "HTTP/2.0"
        await addon.request(f)
        self.assertEqual(list(f.request.headers.fields)[-1][0], b"x-key")

    async def test_oauth2_flow(self):
        addon, _ = self.load(OAUTH2, ID="cid", SECRET="sec")
        tok = addon.policy.inject["panel.test"]["Authorization"]
        with mock.patch.object(tok, "_fetch", return_value=("t1", 3600.0)) as fetch:
            f = self.flow("panel.test", "/api/servers")
            await addon.request(f)
            self.assertEqual(f.request.headers["Authorization"], "Bearer t1")
            # The token request itself goes out as the client sent it.
            f = self.flow("panel.test", "/oauth2/token")
            await addon.request(f)
            self.assertNotIn("Authorization", f.request.headers)
            self.assertEqual(fetch.call_count, 1)
            # A 401 drops the token; the next request fetches another.
            f = self.flow("panel.test", "/api/servers")
            await addon.request(f)
            f.response = tflow.tresp(status_code=401)
            addon.response(f)
            fetch.return_value = ("t2", 3600.0)
            f = self.flow("panel.test", "/api/servers")
            await addon.request(f)
            self.assertEqual(f.request.headers["Authorization"], "Bearer t2")

    async def test_oauth2_failure_is_a_502(self):
        addon, _ = self.load(OAUTH2, ID="cid", SECRET="sec")
        tok = addon.policy.inject["panel.test"]["Authorization"]
        with mock.patch.object(tok, "_fetch", side_effect=RuntimeError("answered 401: invalid_client")):
            f = self.flow("panel.test", "/api/servers")
            await addon.request(f)
        self.assertEqual(f.response.status_code, 502)
        self.assertIn(b"invalid_client", f.response.content)
        self.assertNotIn("Authorization", f.request.headers)

    async def test_access_log_connect(self):
        addon, _ = self.load('[allow]\nhosts = ["ok.test"]')
        f = self.flow("ok.test")
        f.request.method = "CONNECT"
        await addon.http_connect(f)
        f.response = tflow.tresp(status_code=200)
        with self.assertLogs(level="INFO") as logs:
            addon.http_connected(f)
        self.assertEqual(logs.records[0].levelname, "INFO")
        self.assertRegex(logs.output[0], r"client=\S+ method=CONNECT url=ok.test:443 status=200$")
        f = self.flow("other.test")
        f.request.method = "CONNECT"
        await addon.http_connect(f)
        with self.assertLogs(level="INFO") as logs:
            addon.http_connect_error(f)
        self.assertEqual(logs.records[0].levelname, "WARNING")
        self.assertIn('url=other.test:443 status=403 reason="not in the allow list"', logs.output[0])

    async def test_access_log_request_masks_query(self):
        addon, _ = self.load('[inject."a.test"]\nX-Key = "k"')
        f = self.flow("a.test", "/api?token=s3cret&page=2")
        await addon.request(f)
        f.response = tflow.tresp(status_code=200, content=b"hello")
        with self.assertLogs(level="INFO") as logs:
            addon.response(f)
        line = logs.output[0]
        self.assertIn('method=GET url="https://a.test/api?token=***&page=***" status=200 bytes=5', line)
        self.assertNotIn("s3cret", line)
        f = self.flow("a.test")
        f.response = None
        f.error = tflow.terr("connection reset")
        with self.assertLogs(level="INFO") as logs:
            addon.error(f)
        self.assertIn('status=- error="connection reset"', logs.output[0])

    async def test_quiet_connections(self):
        addon, _ = self.load("")
        server = logging.getLogger(egress.CONNECTION_LOGGER)
        with self.assertLogs(server, level="INFO") as logs:
            for msg in ["client connect", "client disconnect", "server connect a.test:443",
                        "server disconnect a.test:443", "error establishing server connection: x",
                        "mitmproxy has crashed!"]:
                server.info(msg)
        self.assertEqual([r.getMessage() for r in logs.records], ["mitmproxy has crashed!"])
        addon.done()
        self.assertNotIn(addon.quiet, server.filters)


ASK = '[ask]\nenabled = true\ntimeout = 5\n[allow]\nhosts = ["ok.test"]\n[block]\nhosts = ["bad.test"]\n'


class AskTest(AddonTest):
    """Ask mode: requests to hosts the policy doesn't cover wait for an answer."""

    async def connect(self, addon, host, flow=None):
        """Starts a CONNECT to `host` and returns (flow, task) once it is waiting or done."""
        f = flow or self.flow(host)
        f.request.method = "CONNECT"
        task = asyncio.ensure_future(addon.http_connect(f))
        await asyncio.sleep(0)
        return f, task

    def refused(self, f):
        return f.response is not None and f.response.status_code == 403

    async def test_static_policy_wins(self):
        addon, _ = self.load(ASK)
        addon.decisions.set("bad.test", "allow", None)
        addon.decisions.set("ok.test", "deny", None)
        f, task = await self.connect(addon, "bad.test")
        await task
        self.assertEqual(f.metadata["egress_block"], "blocked")
        f, task = await self.connect(addon, "api.ok.test")
        await task
        self.assertIsNone(f.response)
        self.assertEqual(addon.pending, {})

    async def test_ask_off_is_unchanged(self):
        addon, _ = self.load("[ask]\ntimeout = 5")
        f, task = await self.connect(addon, "any.test")
        await task
        self.assertIsNone(f.response)

    async def test_answers(self):
        addon, _ = self.load(ASK)
        for action, scope, refused, saved in [
            ("allow", "once", False, None), ("deny", "once", True, None),
            ("allow", "temporary", False, "allow"), ("deny", "always", True, "deny"),
        ]:
            host = f"{action}-{scope}.test"
            with self.subTest(action=action, scope=scope):
                f, task = await self.connect(addon, host)
                self.assertFalse(task.done())
                self.assertEqual([p["host"] for p in addon.state()["pending"]], [host])
                addon.command({"op": "decide", "host": host, "action": action, "scope": scope})
                await task
                self.assertEqual(self.refused(f), refused)
                self.assertEqual(addon.decisions.get(host), saved)
                self.assertEqual(addon.pending, {})
        until = addon.decisions.items["allow-temporary.test"]["until"]
        self.assertAlmostEqual(until, time.time() + 3600, delta=5)
        self.assertIsNone(addon.decisions.items["deny-always.test"]["until"])
        # Saved answers apply at once; "once" asks again on a new connection.
        f, task = await self.connect(addon, "deny-always.test")
        await task
        self.assertEqual(f.metadata["egress_block"], "denied")
        f, task = await self.connect(addon, "allow-once.test")
        self.assertFalse(task.done())
        task.cancel()

    async def test_once_covers_the_connection(self):
        addon, _ = self.load(ASK)
        f, task = await self.connect(addon, "new.test")
        addon.answer("new.test", "allow", "once")
        await task
        # A request inside the same (decrypted) tunnel doesn't ask again.
        g = self.flow("new.test")
        g.client_conn = f.client_conn
        await addon.request(g)
        self.assertIsNone(g.response)
        addon.client_disconnected(f.client_conn)
        self.assertEqual(addon.once, {})

    async def test_saved_answers_are_not_kept_per_connection(self):
        addon, _ = self.load(ASK)
        f, task = await self.connect(addon, "new.test")
        addon.answer("new.test", "allow", "temporary")
        await task
        self.assertEqual(addon.once, {})
        # Forgetting it asks again, even on the same connection.
        addon.command({"op": "forget", "host": "new.test"})
        g = self.flow("new.test")
        g.client_conn = f.client_conn
        task = asyncio.ensure_future(addon.request(g))
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertIn("new.test", addon.pending)
        task.cancel()

    async def test_deny_once_covers_the_connection(self):
        addon, _ = self.load(ASK)
        f = self.flow("new.test", scheme="http")
        task = asyncio.ensure_future(addon.request(f))
        await asyncio.sleep(0)
        addon.answer("new.test", "deny", "once")
        await task
        g = self.flow("new.test", scheme="http")
        g.client_conn = f.client_conn
        await addon.request(g)
        self.assertEqual(g.metadata["egress_block"], "denied")
        self.assertEqual(addon.pending, {})

    async def test_one_client_of_two_gives_up(self):
        addon, _ = self.load(ASK)
        other = self.flow("new.test")
        other.client_conn.peername = ("10.0.0.2", 1234)
        (f1, t1), (f2, t2) = await self.connect(addon, "new.test"), await self.connect(addon, "new.test", other)
        pending = addon.state()["pending"][0]
        self.assertEqual((pending["count"], len(pending["clients"])), (2, 2))
        with mock.patch.object(addon, "broadcast") as broadcast:
            addon.client_disconnected(f2.client_conn)
        broadcast.assert_called()
        pending = addon.state()["pending"][0]
        self.assertEqual(pending["count"], 1)
        self.assertNotIn("10.0.0.2", pending["clients"])
        addon.answer("new.test", "allow", "once")
        await asyncio.gather(t1, t2)

    async def test_requests_share_one_question(self):
        addon, _ = self.load(ASK)
        (f1, t1), (f2, t2) = [await self.connect(addon, "new.test") for _ in range(2)]
        self.assertEqual(len(addon.pending), 1)
        self.assertEqual(addon.state()["pending"][0]["count"], 2)
        addon.answer("new.test", "deny", "once")
        await asyncio.gather(t1, t2)
        self.assertTrue(self.refused(f1) and self.refused(f2))

    async def test_timeout(self):
        addon, _ = self.load(ASK.replace("timeout = 5", "timeout = 1"))
        f, task = await self.connect(addon, "new.test")
        await asyncio.wait_for(task, 3)
        self.assertEqual(f.metadata["egress_block"], "not approved")
        self.assertEqual(addon.pending, {})

    async def test_gave_up(self):
        addon, _ = self.load(ASK)
        f, task = await self.connect(addon, "new.test")
        addon.client_disconnected(f.client_conn)
        await task
        self.assertEqual(addon.pending, {})

    async def test_reload_settles_waiting_hosts(self):
        addon, _ = self.load(ASK)
        f, task = await self.connect(addon, "new.test")
        with open(egress.PATH, "w") as fh:
            fh.write(ASK.replace('"bad.test"', '"bad.test", "new.test"'))
        addon.read_policy()
        await task
        self.assertEqual(f.metadata["egress_block"], "blocked")

    async def test_expiry_and_persistence(self):
        addon, _ = self.load(ASK)
        addon.decisions.set("a.test", "allow", None)
        addon.decisions.set("b.test", "deny", time.time() - 1)
        addon.decisions.set("c.test", "deny", time.time() + 60)
        self.assertIsNone(addon.decisions.get("b.test"))
        again = egress.Decisions(os.path.join(self.dir, "decisions.json"))
        self.assertEqual({h: d["action"] for h, d in again.items.items()}, {"a.test": "allow", "c.test": "deny"})
        addon.command({"op": "forget", "host": "a.test"})
        self.assertIsNone(egress.Decisions(again.path).get("a.test"))

    async def test_bad_commands(self):
        addon, _ = self.load(ASK)
        for cmd in [[], {"op": "decide", "host": "a b", "action": "allow", "scope": "once"},
                    {"op": "decide", "host": "a.test", "action": "maybe", "scope": "once"},
                    {"op": "decide", "host": "a.test", "action": "allow", "scope": "forever"},
                    {"op": "nope", "host": "a.test"}]:
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                addon.command(cmd)

    async def test_socket(self):
        addon, _ = self.load(ASK)
        await addon.serve_ask()
        self.addCleanup(addon.server.close)
        reader, writer = await asyncio.open_unix_connection(egress.ASK_SOCKET)
        self.addCleanup(writer.close)
        first = json.loads(await reader.readline())
        self.assertEqual((first["type"], first["enabled"], first["temporary"], first["pending"]),
                         ("state", True, 60, []))
        f, task = await self.connect(addon, "new.test")
        state = json.loads(await reader.readline())
        self.assertEqual([(p["host"], p["count"]) for p in state["pending"]], [("new.test", 1)])
        writer.write(b"not json\n")
        writer.write(json.dumps({"op": "decide", "host": "new.test", "action": "allow", "scope": "always"}).encode() + b"\n")
        await asyncio.wait_for(task, 3)
        self.assertIsNone(f.response)
        while state["pending"]:
            state = json.loads(await reader.readline())
        self.assertEqual([(d["host"], d["action"]) for d in state["decisions"]], [("new.test", "allow")])


class MaskUrlTest(unittest.TestCase):
    def test_mask_url(self):
        for url, want in [
            ("https://a.test/p", "https://a.test/p"),
            ("https://a.test/p?k=v&k2=v2", "https://a.test/p?k=***&k2=***"),
            ("https://a.test/p?k=&x=a=b", "https://a.test/p?k=***&x=***"),
            ("https://a.test/p?s3cret", "https://a.test/p?***"),
            ("https://a.test/p?k=v#frag", "https://a.test/p?k=***"),
            ("https://a.test/p?", "https://a.test/p?"),
        ]:
            with self.subTest(url=url):
                self.assertEqual(egress.mask_url(url), want)

    def test_logfmt(self):
        self.assertEqual(egress._logfmt("plain"), "plain")
        self.assertEqual(egress._logfmt('a "b"'), '"a \\"b\\""')
        self.assertEqual(egress._logfmt(""), '""')


if __name__ == "__main__":
    unittest.main()
