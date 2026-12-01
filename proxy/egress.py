"""Applies the egress policy in /etc/egress/egress.toml and reloads it when it changes.

The policy itself (allow, block, inject, ask) is data in that file; this is only the code that
enforces it. See egress/egress.example.toml. mitmdump loads this file as a script (see
entrypoint.sh); test_egress.py tests it, and runs during the image build.

In ask mode, a request to a host the policy neither allows nor blocks waits while the gate
asks in the browser. The gate talks to the proxy over a UNIX socket that only the two of
them mount (newline-delimited JSON): the proxy sends a `state` message on connect and after
every change, and the gate sends `decide` and `forget` commands. Decisions other than "once"
are saved in STATE.
"""
import asyncio
import base64
import json
import logging
import os
import re
import ssl
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

from mitmproxy import ctx, http

PATH = os.environ.get("EGRESS_CONFIG", "/etc/egress/egress.toml")
POLL_SECONDS = 2
STATE = os.environ.get("EGRESS_STATE", "/var/lib/egress/decisions.json")
ASK_SOCKET = os.environ.get("EGRESS_ASK_SOCKET", "/run/egress-ask/ask.sock")
ASK_HOST = re.compile(r"^[a-z0-9_.:\[\]-]{1,253}$")
MAX_SOCKET_BACKLOG = 1 << 20  # bytes queued for a gate that stopped reading; it's dropped
VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
try:
    import certifi  # a mitmproxy dependency
    TLS = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    TLS = ssl.create_default_context()


class OAuth2Token:
    """An OAuth2 client-credentials token that the proxy fetches itself and renews before it
    expires, so the client secret and the token stay out of the claude container."""

    _shared = {}  # by settings, so reloading an unchanged policy keeps a still-valid token

    @classmethod
    def get(cls, token_url, client_id, client_secret, scope):
        key = (token_url, client_id, client_secret, scope)
        if key not in cls._shared:
            cls._shared[key] = cls(*key)
        return cls._shared[key]

    def __init__(self, token_url, client_id, client_secret, scope):
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.scope = scope
        self.token = None
        self.fetched = 0.0
        self.renew_at = 0.0
        self.lock = asyncio.Lock()  # one fetch at a time; other requests wait for it

    def is_token_request(self, url):
        return url.split("?")[0].rstrip("/") == self.token_url.split("?")[0].rstrip("/")

    async def header(self):
        async with self.lock:
            if not self.token or time.monotonic() >= self.renew_at:
                token, lifetime = await asyncio.to_thread(self._fetch)
                self.token, self.fetched = token, time.monotonic()
                # Renew a little early (up to a minute) so a request never carries a token
                # that expires on the way.
                self.renew_at = self.fetched + max(lifetime - min(60, lifetime / 10), 1)
                logging.info(f"egress policy: got an OAuth2 token from {self.token_url}, valid {lifetime:.0f}s")
            return "Bearer " + self.token

    def _fetch(self):
        form = {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.client_secret}
        if self.scope:
            form["scope"] = self.scope
        req = urllib.request.Request(
            self.token_url,
            data=urllib.parse.urlencode(form).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15, context=TLS) as r:
                body = json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                detail = e.read(300).decode(errors="replace").strip()
            raise RuntimeError(f"{self.token_url} answered {e.code}: {detail}") from None
        except (OSError, ValueError) as e:
            raise RuntimeError(f"{self.token_url}: {e}") from None
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            error = body.get("error") if isinstance(body, dict) else None
            raise RuntimeError(f"{self.token_url} returned no access_token (error: {error})")
        lifetime = body.get("expires_in")
        if isinstance(lifetime, str) and lifetime.isdigit():
            lifetime = int(lifetime)
        if not isinstance(lifetime, (int, float)) or isinstance(lifetime, bool) or lifetime <= 0:
            lifetime = 300  # no usable lifetime given: renew every five minutes
        return token, float(lifetime)

    def refused(self, sent, status):
        """Drops the token after the server refused a request that carried it (header `sent`),
        so the next request fetches a new one. A 403 can also mean a missing scope, so it only
        drops a token at least a minute old, rather than fetching one per request."""
        if self.token and sent == "Bearer " + self.token and (status == 401 or time.monotonic() - self.fetched >= 60):
            logging.info(f"egress policy: server answered {status}; renewing the token from {self.token_url}")
            self.token = None


class Ask:
    """[ask]: whether to ask about hosts the policy doesn't cover, how long a request waits for
    an answer (seconds), and how long a temporary decision lasts (minutes)."""

    def __init__(self, enabled=False, timeout=120, temporary=60):
        self.enabled = enabled
        self.timeout = timeout
        self.temporary = temporary


class Policy:
    def __init__(self, allow=(), block=(), inject=None, deny_all=False, ask=None):
        self.allow = list(allow)
        self.block = list(block)
        self.inject = inject or {}
        self.deny_all = deny_all
        self.ask = ask or Ask()


def _hosts(data, section):
    table = data.get(section, {})
    if not isinstance(table, dict) or set(table) - {"hosts"}:
        raise ValueError(f"[{section}] takes only `hosts = [...]`")
    hosts = table.get("hosts", [])
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h.strip() for h in hosts):
        raise ValueError(f"[{section}] hosts must be a list of host names")
    for h in hosts:
        if "/" in h or ":" in h:
            raise ValueError(f"[{section}] {h!r}: give a host name, without scheme, port or path")
    return [h.strip().lower().rstrip(".") for h in hosts]


def _render(value, missing):
    """Fills ${VAR} from the environment, noting variables that are unset or empty."""
    def sub(m):
        v = os.environ.get(m.group(1), "")
        if not v:
            missing.add(m.group(1))
        return v
    return VAR.sub(sub, value)


def _oauth2(where, conf, missing):
    """{ token_url, client_id, client_secret, scope? }: a Bearer token from the client-credentials grant."""
    required = {"token_url", "client_id", "client_secret"}
    if (
        not isinstance(conf, dict)
        or not required <= set(conf)
        or set(conf) - required - {"scope"}
        or not all(isinstance(v, str) for v in conf.values())
    ):
        raise ValueError(f"{where}: oauth2 takes token_url, client_id, client_secret and optionally scope, all strings")
    if not conf["token_url"].startswith("https://"):
        raise ValueError(f"{where}: oauth2 token_url must start with https://")
    own_missing = set()
    s = {k: _render(v, own_missing) for k, v in conf.items()}
    missing |= own_missing
    if own_missing:
        return None  # the host is skipped
    return OAuth2Token.get(s["token_url"], s["client_id"], s["client_secret"], s.get("scope", ""))


def _inject(data):
    table = data.get("inject", {})
    if not isinstance(table, dict):
        raise ValueError("[inject] must be tables of headers, e.g. [inject.\"api.example.com\"]")
    out = {}
    for host, headers in table.items():
        if not isinstance(headers, dict) or not headers:
            raise ValueError(f"[inject.{host!r}] must set at least one header")
        missing, rendered = set(), {}
        for name, value in headers.items():
            if isinstance(value, dict) and set(value) == {"basic"} and isinstance(value["basic"], str):
                creds = _render(value["basic"], missing)
                rendered[name] = "Basic " + base64.b64encode(creds.encode()).decode()
            elif isinstance(value, dict) and set(value) == {"oauth2"}:
                rendered[name] = _oauth2(f"[inject.{host!r}] {name}", value["oauth2"], missing)
            elif isinstance(value, str):
                rendered[name] = _render(value, missing)
            else:
                raise ValueError(
                    f"[inject.{host!r}] {name}: use a string, {{ basic = \"user:password\" }} "
                    f"or {{ oauth2 = {{ token_url = ..., client_id = ..., client_secret = ... }} }}"
                )
        if missing:
            logging.info(f"egress policy: not injecting for {host}: {', '.join(sorted(missing))} empty")
            continue
        out[host.lower().rstrip(".")] = rendered
    return out


def _ask(data):
    table = data.get("ask", {})
    if not isinstance(table, dict) or set(table) - {"enabled", "timeout", "temporary"}:
        raise ValueError("[ask] takes only enabled, timeout and temporary")
    enabled = table.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("[ask] enabled must be true or false")
    ask = Ask(enabled=enabled)
    for key in ("timeout", "temporary"):
        value = table.get(key, getattr(ask, key))
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"[ask] {key} must be a whole number above 0")
        setattr(ask, key, value)
    return ask


def parse(text):
    data = tomllib.loads(text)
    unknown = set(data) - {"allow", "block", "inject", "ask"}
    if unknown:
        raise ValueError(f"unknown section(s): {', '.join(sorted(unknown))}")
    return Policy(_hosts(data, "allow"), _hosts(data, "block"), _inject(data), ask=_ask(data))


class Decisions:
    """Answers given in the browser for "1h" (temporary) and "always", by exact host name, kept
    in a JSON file so they survive restarts. "Once" answers are never saved."""

    def __init__(self, path):
        self.path = path
        self.items = {}  # host -> {"action": "allow"|"deny", "until": epoch or None, "at": epoch}
        self.warned = False
        try:
            with open(path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            logging.warning(f"egress ask: can't read {path}, starting with no saved decisions: {e}")
            return
        if not isinstance(data, dict):
            return
        for host, d in data.items():
            if (
                isinstance(d, dict)
                and d.get("action") in ("allow", "deny")
                and (d.get("until") is None or isinstance(d.get("until"), (int, float)))
            ):
                self.items[host] = {"action": d["action"], "until": d.get("until"), "at": d.get("at")}
        self.prune()

    def prune(self):
        now = time.time()
        expired = [h for h, d in self.items.items() if d["until"] is not None and d["until"] <= now]
        for h in expired:
            del self.items[h]
        if expired:
            self.save()

    def get(self, host):
        d = self.items.get(host)
        if d and d["until"] is not None and d["until"] <= time.time():
            self.prune()
            return None
        return d["action"] if d else None

    def set(self, host, action, until):
        self.items[host] = {"action": action, "until": until, "at": time.time()}
        self.save()

    def forget(self, host):
        if self.items.pop(host, None) is None:
            return False
        self.save()
        return True

    def list(self):
        return [{"host": h} | d for h, d in sorted(self.items.items())]

    def save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(self.items, f, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
            self.warned = False
        except OSError as e:
            if not self.warned:  # once until it works again, not on every decision
                logging.error(f"egress ask: can't save decisions to {self.path}; they last until a restart: {e}")
                self.warned = True


class Pending:
    """A host waiting for an answer, and the requests (by client connection) waiting on it."""

    def __init__(self, host, timeout):
        self.host = host
        self.future = asyncio.get_running_loop().create_future()
        self.since = time.time()
        self.deadline = self.since + timeout
        self.waiting = {}  # client connection id -> [client address, requests waiting]
        self.timer = None

    def add(self, conn, client):
        self.waiting.setdefault(conn, [client, 0])[1] += 1

    @property
    def count(self):
        return sum(n for _, n in self.waiting.values())

    @property
    def clients(self):
        return {c for c, _ in self.waiting.values()}


def _matches(host, names):
    host = host.lower().rstrip(".")
    return any(host == n or host.endswith("." + n) for n in names)


def mask_url(url):
    """Masks every query value (names stay readable) and drops any fragment, so tokens passed
    in a URL stay out of the log. A part without `=` is masked whole: it may be a secret."""
    url = url.split("#", 1)[0]
    base, sep, query = url.partition("?")
    if not sep:
        return url
    parts = [p.split("=", 1)[0] + "=***" if "=" in p else ("***" if p else "") for p in query.split("&")]
    return f"{base}?{'&'.join(parts)}"


def _logfmt(value):
    s = str(value)
    if s and not any(c in s for c in ' "=\\') and s.isprintable():
        return s
    # unicode_escape also escapes backslashes and non-printables; then only quotes are left.
    return '"' + s.encode("unicode_escape").decode("ascii").replace('"', '\\"') + '"'


def _client(flow):
    peer = flow.client_conn.peername
    host = str(peer[0]) if peer else "-"
    return host.removeprefix("::ffff:")


def access(flow, status, **extra):
    """One name=value line per CONNECT tunnel or request; refusals are warnings."""
    if flow.request.method == "CONNECT":
        url = f"{flow.request.host}:{flow.request.port}"
    else:
        url = mask_url(flow.request.pretty_url)
    fields = {"client": _client(flow), "method": flow.request.method, "url": url, "status": status}
    fields.update((k, v) for k, v in extra.items() if v is not None)
    level = logging.WARNING if "reason" in fields else logging.INFO
    logging.log(level, " ".join(f"{k}={_logfmt(v)}" for k, v in fields.items()))


class QuietConnections(logging.Filter):
    """Drops mitmproxy's per-connection chatter, including failed server connections, which the
    access line reports as `error=`; keeps everything else (e.g. crashes)."""

    def filter(self, record):
        msg = record.getMessage()
        return not (
            msg in ("client connect", "client disconnect")
            or msg.startswith(("server connect ", "server disconnect ", "error establishing server connection: "))
        )


CONNECTION_LOGGER = "mitmproxy.proxy.server"


class Egress:
    def __init__(self):
        self.policy = None
        self.signature = None
        self.task = None
        self.quiet = QuietConnections()
        self.decisions = Decisions(STATE)
        self.pending = {}  # host -> Pending
        self.once = {}  # client connection id -> {host: verdict} answered "once" for that connection
        self.writers = set()  # the gate's connections to the ask socket
        self.server = None
        self.ask_task = None

    def load(self, loader):
        logging.getLogger(CONNECTION_LOGGER).addFilter(self.quiet)

    def done(self):
        logging.getLogger(CONNECTION_LOGGER).removeFilter(self.quiet)
        if self.server:
            self.server.close()

    def running(self):
        self.read_policy()
        loop = asyncio.get_running_loop()
        self.task = loop.create_task(self.watch())
        self.ask_task = loop.create_task(self.serve_ask())

    async def watch(self):
        while True:
            await asyncio.sleep(POLL_SECONDS)
            if self._signature() != self.signature:
                self.read_policy()

    def _signature(self):
        try:
            st = os.stat(PATH)
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            return None

    def read_policy(self):
        self.signature = self._signature()
        try:
            with open(PATH, "rb") as f:
                policy = parse(f.read().decode())
        except FileNotFoundError:
            policy = Policy()
            logging.warning(f"egress policy: no {PATH}; allowing everything, injecting nothing")
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError) as e:
            if self.policy is None:
                # A warning, not an error: mitmproxy exits on errors logged during startup,
                # and staying up (blocking) lets a fix be picked up without a restart.
                logging.warning(f"egress policy: {PATH} is invalid, blocking everything until it's fixed: {e}")
                policy = Policy(deny_all=True)
            else:
                logging.error(f"egress policy: {PATH} is invalid, keeping the previous policy: {e}")
                return
        self.policy = policy
        # Decrypt only the hosts that get headers; everything else passes through untouched.
        if policy.inject:
            ctx.options.update(ignore_hosts=[], allow_hosts=[rf"^{re.escape(h)}(:\d+)?$" for h in policy.inject])
        else:
            ctx.options.update(allow_hosts=[], ignore_hosts=[".*"])
        if not policy.deny_all:
            others = "nothing" if policy.ask.enabled else "all hosts"
            asking = (f"; asking about other hosts (wait {policy.ask.timeout}s, temporary {policy.ask.temporary}m)"
                      if policy.ask.enabled else "")
            logging.info(
                f"egress policy: allowing {policy.allow or others}; blocking {policy.block or 'nothing'}; "
                f"injecting for {sorted(policy.inject) or 'nothing'}{asking}"
            )
        # Hosts waiting for an answer that the new policy settles (or ask mode turned off).
        for host in list(self.pending):
            if (verdict := self.static(host)) is not None:
                self._resolve(host, verdict)
        self.broadcast()

    def static(self, host):
        """What the policy file says about `host`: (True, None) to allow, (False, reason) to
        refuse, or None when ask mode decides."""
        p = self.policy
        if p is None or p.deny_all:
            return False, "egress policy is invalid"
        if _matches(host, p.block):
            return False, "blocked"
        if _matches(host, p.allow):
            return True, None
        if p.ask.enabled:
            return None
        if p.allow:
            return False, "not in the allow list"
        return True, None

    async def decide(self, flow, host):
        host = host.lower().rstrip(".")
        verdict = self.static(host)
        if verdict is not None:
            return verdict
        if once := self.once.get(flow.client_conn.id, {}).get(host):
            return once
        action = self.decisions.get(host)
        if action:
            return (True, None) if action == "allow" else (False, "denied")
        entry = self.pending.get(host)
        if entry is None:
            entry = self.pending[host] = Pending(host, self.policy.ask.timeout)
            entry.timer = asyncio.get_running_loop().call_later(
                self.policy.ask.timeout, self._timed_out, host, entry)
            logging.info(f"egress ask: {host} is waiting for an answer")
        entry.add(flow.client_conn.id, _client(flow))
        self.broadcast()
        return await entry.future

    def _timed_out(self, host, entry):
        if self.pending.get(host) is entry:
            logging.info(f"egress ask: no answer for {host} in {self.policy.ask.timeout}s; refusing")
            self._resolve(host, (False, "not approved"))

    def _resolve(self, host, verdict, once=False):
        entry = self.pending.pop(host, None)
        if entry is None:
            return
        entry.timer.cancel()
        if once:
            # A "once" answer covers the connections that were waiting, e.g. the requests
            # inside a decrypted tunnel after its CONNECT, or a reused plain-HTTP connection.
            # Timed and permanent answers aren't copied here: they're looked up each time,
            # so they stop applying when they expire or are forgotten.
            for conn in entry.waiting:
                self.once.setdefault(conn, {})[host] = verdict
        if not entry.future.done():
            entry.future.set_result(verdict)
        self.broadcast()

    def answer(self, host, action, scope):
        """The user's answer from the browser."""
        if scope == "once":
            logging.info(f"egress ask: {action} {host} once")
        else:
            until = None if scope == "always" else time.time() + self.policy.ask.temporary * 60
            self.decisions.set(host, action, until)
            logging.info(f"egress ask: {action} {host} "
                         + ("always" if until is None else f"for {self.policy.ask.temporary}m"))
        self._resolve(host, (True, None) if action == "allow" else (False, "denied"), once=scope == "once")
        self.broadcast()

    def client_disconnected(self, client):
        self.once.pop(client.id, None)
        # A host nobody is waiting for any more stops asking.
        changed = False
        for host, entry in list(self.pending.items()):
            if entry.waiting.pop(client.id, None) is None:
                continue
            changed = True
            if not entry.waiting:
                logging.info(f"egress ask: every request for {host} gave up waiting")
                self._resolve(host, (False, "not approved"))
        if changed:
            self.broadcast()

    def state(self):
        p = self.policy or Policy()
        self.decisions.prune()
        return {
            "type": "state",
            "enabled": not p.deny_all and p.ask.enabled,
            "timeout": p.ask.timeout,
            "temporary": p.ask.temporary,
            "now": time.time(),
            "pending": [
                {"host": e.host, "clients": sorted(e.clients), "count": e.count, "since": e.since,
                 "deadline": e.deadline}
                for e in sorted(self.pending.values(), key=lambda e: e.since)
            ],
            "decisions": self.decisions.list(),
        }

    def broadcast(self):
        if not self.writers:
            return
        line = (json.dumps(self.state()) + "\n").encode()
        for w in list(self.writers):
            if w.is_closing() or w.transport.get_write_buffer_size() > MAX_SOCKET_BACKLOG:
                self.writers.discard(w)
                w.close()
            else:
                w.write(line)

    async def serve_ask(self):
        if not os.path.isdir(os.path.dirname(ASK_SOCKET)):
            logging.info(f"egress ask: no {os.path.dirname(ASK_SOCKET)}, so the gate can't ask; "
                         "in ask mode, new hosts are refused after the timeout")
            return
        try:
            try:
                os.unlink(ASK_SOCKET)
            except FileNotFoundError:
                pass
            self.server = await asyncio.start_unix_server(self._ask_client, path=ASK_SOCKET)
            # Only the gate and the proxy mount this socket's volume.
            os.chmod(ASK_SOCKET, 0o666)
        except OSError as e:
            logging.warning(f"egress ask: can't listen on {ASK_SOCKET}: {e}")

    async def _ask_client(self, reader, writer):
        self.writers.add(writer)
        writer.write((json.dumps(self.state()) + "\n").encode())
        try:
            while line := await reader.readline():
                try:
                    self.command(json.loads(line))
                except (ValueError, TypeError) as e:
                    logging.warning(f"egress ask: ignoring a bad command from the gate: {e}")
        except (ConnectionError, ValueError, asyncio.LimitOverrunError):
            pass
        finally:
            self.writers.discard(writer)
            writer.close()

    def command(self, cmd):
        if not isinstance(cmd, dict):
            raise ValueError("not an object")
        host = cmd.get("host")
        if not isinstance(host, str) or not ASK_HOST.match(host):
            raise ValueError(f"bad host {host!r}")
        if cmd.get("op") == "decide":
            if cmd.get("action") not in ("allow", "deny") or cmd.get("scope") not in ("once", "temporary", "always"):
                raise ValueError("decide needs action allow|deny and scope once|temporary|always")
            if self.policy is None:
                raise ValueError("no policy loaded yet")
            self.answer(host, cmd["action"], cmd["scope"])
        elif cmd.get("op") == "forget":
            if self.decisions.forget(host):
                logging.info(f"egress ask: forgot the decision for {host}")
            self.broadcast()
        else:
            raise ValueError(f"unknown op {cmd.get('op')!r}")

    async def http_connect(self, flow: http.HTTPFlow):
        await self._check(flow, flow.request.host)

    async def request(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host
        if await self._check(flow, host):
            return
        # Only over HTTPS: a plain-HTTP request would carry the secret in the clear.
        if flow.request.scheme != "https":
            return
        for name, value in self.policy.inject.get(host.lower(), {}).items():
            if isinstance(value, OAuth2Token):
                if value.is_token_request(flow.request.pretty_url):
                    continue  # the token request itself (e.g. claude getting its own token)
                try:
                    value = await value.header()
                except RuntimeError as e:
                    logging.error(f"egress policy: no OAuth2 token for {host}: {e}")
                    flow.response = http.Response.make(
                        502, f"could not get an OAuth2 token for {host} (egress policy): {e}\n".encode()
                    )
                    return
            # HTTP/2 needs lowercase names; mitmproxy would otherwise lowercase them itself and
            # log a warning on every request.
            flow.request.headers[name.lower() if flow.request.http_version == "HTTP/2.0" else name] = value

    def http_connected(self, flow: http.HTTPFlow):
        access(flow, flow.response.status_code)

    def http_connect_error(self, flow: http.HTTPFlow):
        reason = flow.metadata.get("egress_block")
        error = None if reason else flow.response.get_text(strict=False).split(" If you plan")[0].strip()
        access(flow, flow.response.status_code, reason=reason, error=error or None)

    def response(self, flow: http.HTTPFlow):
        r = flow.response
        ms = None
        if r.timestamp_end and flow.request.timestamp_start:
            ms = round((r.timestamp_end - flow.request.timestamp_start) * 1000)
        access(flow, r.status_code, reason=flow.metadata.get("egress_block"),
               bytes=len(r.raw_content) if r.raw_content is not None else None, ms=ms)
        if self.policy is None or r.status_code not in (401, 403):
            return
        for name, value in self.policy.inject.get(flow.request.pretty_host.lower(), {}).items():
            if isinstance(value, OAuth2Token):
                value.refused(flow.request.headers.get(name, ""), r.status_code)

    def error(self, flow: http.HTTPFlow):
        if flow.response is None:
            access(flow, "-", error=flow.error.msg if flow.error else None)

    async def _check(self, flow, host):
        allowed, reason = await self.decide(flow, host)
        if not allowed:
            flow.metadata["egress_block"] = reason
            flow.response = http.Response.make(403, f"{reason} (egress policy)\n".encode())
            return True
        return False


addons = [Egress()]
