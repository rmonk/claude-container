# Claude Code container

A browser terminal (ttyd, behind a passkey login) that opens a bash shell as your chosen user inside
a container with Claude Code installed. All of the container's outbound HTTP(S) goes through a
mitmproxy sidecar that you can later use to block hosts or inject credentials.

```
network "claude"
  tsbridge ──▶ gate:8080 (passkey login)
                 │ /tty/ttyd.sock (shared volume, no port)
                 ▼
  claude (ttyd → tmux → bash, user $CLAUDE_USER)
     │ HTTPS_PROXY
     ▼
  proxy:8080 (mitmproxy) ──▶ internet
```

## Deploy

The stack runs with `podman compose` on container_server. GitHub Actions
(`.github/workflows/build.yml`) builds the three images on every push to `main` and pushes them to GHCR as
`ghcr.io/rmonk/claude-code`, `ghcr.io/rmonk/claude-gate` and `ghcr.io/rmonk/claude-proxy` (tagged
`latest` and `sha-<commit>`); Compose pulls them from there.

1. Copy this directory to container_server and pull the images, as the user that will run
   `podman compose`. If the GHCR packages are private, log in first with a token that has
   `read:packages`:

   ```sh
   podman login ghcr.io   # only if the packages are private
   podman compose pull
   ```

2. Create the env files from the `.example` files (see [Env files](#how-it-behaves)):

   ```sh
   cp .env.example .env
   for f in claude gate signer; do cp $f.env.example $f.env; done
   cp egress/egress.example.toml egress/egress.toml
   ```

   Set `GATE_ORIGIN` in `.env` to the URL you'll open the terminal at, e.g.
   `https://claude.<your-tailnet>.ts.net`, and `CLAUDE_USER` to the login name you want (default
   `claude`; see [The user](#the-user)). The egress policy in `egress/egress.toml` starts out
   injecting `GITHUB_TOKEN` for GitHub (see [The proxy](#the-proxy)). Optionally set `GIT_USER_NAME`/`GIT_USER_EMAIL` in `claude.env`. For the first deploy, put a setup code in `gate.env`: `GATE_SETUP_CODE=<output of openssl rand -hex 16>`.
   Then start the stack with `podman compose up -d`.
3. tsbridge publishes the gate on your tailnet at `GATE_ORIGIN`. Open
   `/auth/register` there, enter the setup code and create a passkey (see [Passkeys](#passkeys)).
   Then run `claude` and log in with your subscription via `/login`.

"Redeploy" below means running `podman compose up -d` again in this directory; Compose recreates
whatever changed. To update the images (new OS packages, tool versions, gate changes), push the
change to `main`, wait for the build, then run `podman compose pull` and redeploy.

The release tools in the claude image (ttyd, node, go, gh, leaktk, trzsz, safe-chain, actionlint,
zizmor, hadolint, yq) are pinned by
the `ARG *_VERSION` defaults in `claude/Dockerfile`. leaktk and trzsz are built from their release
tags with that Go and current `golang.org/x/*` and compress modules (their release binaries lag on
Go security fixes); the others are the projects' release downloads. A weekly scheduled build
rebuilds everything without the layer cache. `claude/versions` manages the pins:

```sh
claude/versions check                 # pinned vs latest release for each tool
claude/versions bump gh leaktk        # rewrite those pins to the latest (no names: all), then commit
podman build --pull $(claude/versions build-args gh) -t ghcr.io/rmonk/claude-code:latest claude/
                                      # one-off build with gh at latest, without editing the pins
```

To get the same from CI, run the build workflow by hand (Actions → build → Run workflow) and set
`latest` to `all` or to some tool names; pushes to `main` always build the pins.

To test an image before pushing, build it locally under the same name, which `podman compose up -d`
then uses until the next pull (Compose itself can't build here: it goes through BuildKit, which
Podman's Docker API doesn't support):

```sh
podman build --pull -t ghcr.io/rmonk/claude-code:latest claude/
podman build --pull -t ghcr.io/rmonk/claude-gate:latest gate/
podman build --pull -t ghcr.io/rmonk/claude-proxy:latest proxy/
```

## How it behaves

- **Access**: sign in with a passkey; see [Passkeys](#passkeys).
- **Env files**: `.env` is the Compose project environment, used for `${…}` substitution in
  `compose.yaml` and loaded into the **proxy** (e.g. `GITHUB_TOKEN`). `claude.env` is loaded only into
  the **claude** container, `signer.env` only into the signer and `gate.env` only into the gate.
  The egress policy is `egress/egress.toml` (see [The proxy](#the-proxy)). Start each from its
  `.example` file. Edit the env files, then redeploy; the proxy picks up changes to `egress.toml` by
  itself. All of these are gitignored, so `compose.yaml` stays the same everywhere.
- **Look**: ttyd's font, size and Catppuccin-style theme are set in the `entrypoint` in `compose.yaml`.
  The tmux settings, including the status bar and true color, are in the `tmux_conf`
  config. Changing either needs only a redeploy, not a rebuild. `LANG=C.UTF-8` is required: without it
  tmux replaces Claude Code's Unicode characters with `_`.
- **Copy/paste**: drag to select, and ttyd copies to your clipboard (✂ flashes). Paste with
  Ctrl+Shift+V (plain Ctrl+V sends a literal ^V; in Claude Code it pastes images). tmux mouse mode is off,
  so to scroll back use `Ctrl-b [`, then PgUp or the arrows, and `q` to exit. Claude Code's own mouse
  support is off too (`CLAUDE_CODE_DISABLE_MOUSE=1`), since tmux would otherwise pass its mouse
  tracking through and drags would stop selecting. Shift+drag forces a selection in any app that grabs the mouse.
- **Persistence**: `/home/$CLAUDE_USER` is the `claude-home` volume. It holds Claude Code itself (`~/.local`), opencode (`~/.opencode`), its
  login and settings, your shell history, and `~/work`. Closing the tab leaves the tmux session running;
  reopening the page reattaches.
- **Updates**: Claude Code and opencode are native installs owned by the user, so they auto-update (or run
  `claude update` / `opencode upgrade`). Updates live in the volume. Rebuilding the image only refreshes the OS packages, because the home is
  filled from the image's template only on first use.
- **Adding tools**: the user has no sudo, and anything outside its home is lost when the container is
  recreated. For system packages, add them to `claude/Dockerfile`, push to `main`, then pull and redeploy. Per-user tools
  persist in the home volume: `pipx`/`uv tool install`, binaries in `~/.local/bin`, and `npm install -g`
  (`NPM_CONFIG_PREFIX` points it at `~/.local`).
- **opencode**: the [opencode](https://github.com/anomalyco/opencode) agent harness, run as `opencode`. A
  home volume made before it was added to the image doesn't have it (the template is copied only on first
  use); install it there once with `curl -fsSL https://opencode.ai/install | bash -s -- --no-modify-path`.
  It goes out through the proxy like everything else: in ask mode, expect prompts for `opencode.ai`
  (update check), `models.opencode.ai` (model list), `registry.npmjs.org` (update download) and your
  model provider's API host. Give it its API key the
  way `gh` gets `GITHUB_TOKEN`: a placeholder key in opencode's config and an `[inject."<api host>"]`
  entry in `egress/egress.toml`, so the real key stays in `.env`. A Claude subscription (`/login`) works
  only in `claude`, not in opencode. Its TUI takes the mouse, so Shift+drag to select text while it's open.
- **Tooling**: git, Node.js 24 LTS (from nodejs.org, with `NODE_USE_ENV_PROXY=1` so `fetch`/`https` in Node
  scripts use the proxy), Python/pip/venv/pipx, ripgrep, jq, vim, plus:
  - **GitHub CLI** (`gh`): its `GH_TOKEN` is a placeholder that the proxy swaps for the real
    `GITHUB_TOKEN`, so `gh` works without the token ever entering the container.
  - **[Aikido safe-chain](https://github.com/AikidoSec/safe-chain)** (1.5.25): installed in CI mode, so its
    PATH shims wrap npm, npx, yarn, pnpm, bun, pip, uv, poetry, pipx and others in every shell, including
    the non-interactive shells Claude Code runs commands in. It blocks known malware and, by default,
    package versions younger than 48 hours. Check it with `npm safe-chain-verify` or `pip safe-chain-verify`.
  - **[LeakTK](https://github.com/leaktk/leaktk)** (0.3.13): a secret scanner, e.g.
    `leaktk scan --kind GitRepo ~/work/<repo>`.
  - **[trzsz](https://github.com/trzsz/trzsz-go)** (1.2.0): browser file transfer, see below.
  - **Linters**: shellcheck and shfmt (shell), [actionlint](https://github.com/rhysd/actionlint) and
    [zizmor](https://github.com/zizmorcore/zizmor) (GitHub Actions workflows: correctness and security),
    [hadolint](https://github.com/hadolint/hadolint) (Dockerfiles), and mikefarah's
    [yq](https://github.com/mikefarah/yq) for YAML. To actually run workflows, use `act` on a host that
    can run containers; it can't run jobs here, since `podman run` doesn't work (below).
  - **skopeo**: inspect and copy registry images without pulling them, e.g.
    `skopeo inspect docker://ghcr.io/rmonk/claude-code:latest`.
  - **Podman/Buildah** (Debian's), for building images only: `podman build` and `buildah` work, but
    `podman run` doesn't, because a fresh `/proc` can't be mounted in this container. The user has
    no capabilities, so builds map only its own uid: every file in an image is owned by root. `RUN`
    steps use chroot isolation on the container's network, so they go out through the proxy. Use
    fully qualified image names (`docker.io/library/debian`), and allow the registries in the
    egress policy if you restrict it. Images are stored in `~/.local/share/containers`.

## Getting files in and out

There are three ways in and out of `~/work`. The first two are behind the passkey login; the third
uses tokens made on the passkey-protected `/auth/manage` page:

- **`/files/`** (also linked from `/auth/manage`) is a read-only browser over `~/work`. Click a file to
  view it, use ↓ (or add `?download`) to save it, or use **Download as zip** (`?zip`) to get a whole
  directory. Zips leave out `.git/`, `node_modules/` and symlinks. The gate mounts the home volume
  read-only and serves only `~/work` from it (`GATE_FILES`), opened as an `os.Root`: `..` and symlinks
  that point outside `~/work` fail, so `~/.claude` (Claude's login) can't be reached. (A volume
  `subpath` would keep the rest of the home out of the gate entirely, but podman ignores it.) Files
  you open are CSP-sandboxed: HTML among them can't run scripts or reach the terminal's websocket. A side effect is that images and stylesheets an HTML page loads
  from `/files/` don't load. Download the directory to view such pages properly.
- **trzsz** works inside the terminal, in desktop Chromium browsers (Chrome, Edge; Brave with
  `brave://flags/#file-system-access-api`). Firefox and Safari lack the File System Access API it saves
  with, so use `/files/` there. Run `tsz <file>…` to download through the browser (`tsz -d <dir>`
  for a directory), and `trz` to upload into the current directory. It works inside tmux. Run it in
  your own shell, such as a second tmux window (`Ctrl-b c`), not through Claude Code's `!` or its Bash
  tool, which have no terminal for the transfer.
- **`/dav/`** is a read-write WebDAV view of `~/work`, for mounting it on your own machine with
  [rclone](https://rclone.org/webdav/). See below.

### Mounting ~/work with rclone

rclone can't use passkeys, so `/dav/` takes tokens instead (and never the session cookie). Under
**WebDAV tokens** on `/auth/manage`, choose **Create a token**, name it after the machine it's for,
and copy the setup it shows; the token is shown only once. On your machine:

```sh
rclone config create claude webdav url=https://claude.<your-tailnet>.ts.net/dav/ vendor=other bearer_token=<token>
rclone mount claude: ~/claude-work --vfs-cache-mode writes
```

- **Tokens** are stored only as hashes, in `owner.json` in `gate-data`. Each reads and writes all of
  `~/work` until it's revoked on `/auth/manage`, which takes effect at once. They're independent of
  passkeys and browser sessions: **Sign out all other browsers** doesn't revoke them. Clients that only
  do HTTP Basic auth (Finder, Windows, davfs2) can use any user name with the token as the password.
- **Confinement** is the same `os.Root` as `/files/`: `..` and symlinks leading outside `~/work` fail,
  for writes as well as reads. For `/dav/`, the gate mounts the home volume read-write, so that
  `os.Root` is all that keeps it to `~/work`. Files are written as uid 1000, the container user.
- **`--vfs-cache-mode writes`** lets editors and other programs that seek or rewrite files work on the
  mount. Modification times can't be set over plain WebDAV, so rclone shows upload times for files
  it writes. Locks are kept in memory and forgotten when the gate restarts.
- Claude may be editing the same files. Avoid changing a repo (especially `.git/`) from both sides at
  once.
- Files opened at `/dav/` in a browser are CSP-sandboxed like those at `/files/`.

## Passkeys

The `gate` container (built from `gate/`) is the only way into the terminal. It does passkey
(WebAuthn) sign-in and then proxies the page and its websocket to ttyd. ttyd doesn't listen on any port.
It listens on a UNIX socket in the `tty-sock` in-memory volume, which only the claude and gate containers
mount. It trusts the `X-Auth-User` header that the gate sets, so nothing else on the `claude` network
can reach ttyd or forge that header. Gate and claude share the signer's SELinux category for the same
reason the signer does.

- **First passkey**: with `GATE_SETUP_CODE` set in `gate.env` (at least 16 characters), open
  `/auth/register`, enter the code, give the passkey a name and create it. Your browser or phone stores
  it. Registering signs you in. Then clear `GATE_SETUP_CODE` and redeploy; the gate's log reminds you
  while it is set.
- **Managing passkeys**: open `/auth/manage` while signed in. It lists each passkey's name, when it was
  added and when it was last used, and marks the one this browser signed in with. From there you can:
  - **Add a passkey** for another device, which needs no setup code while you're signed in. A synced
    passkey (iCloud Keychain, Google Password Manager, 1Password) already covers all your devices.
  - **Rename** a passkey.
  - **Remove** a passkey. Every browser that signed in with it is signed out at once, open terminals
    included, so removing a lost device's passkey locks that device out. The last passkey can't be
    removed; add another first.
  - **Sign out all other browsers**, which keeps this one signed in. Their open terminals close at
    once. This browser's open terminal reconnects by itself, since it was opened with the old session.
- **Sessions** last `GATE_SESSION_DAYS` (default 30). When one ends (it expires, or its passkey is
  removed, or other browsers are signed out), an open terminal disconnects and its tab goes to the
  sign-in page (tmux keeps running). `/auth/logout` signs this browser out.
- **Lost every passkey**: set `GATE_SETUP_CODE` again, redeploy, register a new one, then remove the old
  ones at `/auth/manage`.
- **Hostname**: passkeys are tied to the hostname of `GATE_ORIGIN` (set in `.env`). If that changes,
  register again.
- Passkeys, their names and the session key are in the `gate-data` volume (`owner.json`, `session.key`).
  The gate has no internet access. Its log records registrations, removals and failed sign-ins.

## The user

The image has no user baked in. The claude container starts as root only to run `init-user`
(`claude/init-user`):

1. It creates `CLAUDE_USER` (from `.env`, default `claude`) with uid 1000 and home `/home/$CLAUDE_USER`.
   The `claude-home` volume is mounted there.
2. On first use, when the volume is empty, it copies in the home template built into the image at
   `/opt/home-skel`: Claude Code, safe-chain, the shell dotfiles and `~/work`. Later starts leave the
   home alone.
3. It sets the git identity from `GIT_USER_NAME`/`GIT_USER_EMAIL` in `claude.env` on every start
   when they're set, so editing them and redeploying updates `~/.gitconfig`. When they're empty,
   `git config --global` is yours to manage.
4. It drops to the user for good (`setpriv`, with no capabilities and no-new-privs) before anything
   else runs. ttyd, the shell and Claude never run as root.

The uid is always 1000, whatever the name, because the signer's agent, the socket volumes and the gate
depend on it. The name can't be `root`, an existing system account like `daemon`, or anything other
than lowercase letters, digits, `_` and `-`.

Pick `CLAUDE_USER` before the first deploy. A new name mounts the volume at a new path, and some
files written there record the old one (e.g. Claude Code's launcher in `~/.local/bin` after an
update). To change the name, start from a fresh `claude-home` volume. An existing volume from before
this setting works as is with `CLAUDE_USER=rmonk`.

## Commit signing

The `signer` container holds Claude's SSH signing key in `ssh-agent` and shares only the agent socket
(the `signer-sock` in-memory volume). Claude can sign commits and tags but can't read or copy the key.
The signer has no network. On startup the claude container asks the agent for its public key and, if
there is one, turns on `commit.gpgsign`/`tag.gpgsign` with `gpg.format=ssh`.

To set it up:

1. Generate a key for Claude only: `ssh-keygen -t ed25519 -N '' -C claude-signing -f claude-signing`.
2. Put `SIGNING_KEY_B64=<output of base64 -w0 claude-signing>` in `signer.env`, then delete
   the local private key file.
3. Add `claude-signing.pub` on GitHub as a **signing key** (not an authentication key).
4. Give Claude its own identity with `GIT_USER_NAME` (e.g. `Claude (container_server)`) and
   `GIT_USER_EMAIL` (an address on your account) in `claude.env`, so "Verified" commits are clearly
   Claude's.
5. Redeploy. The signer is recreated and the claude container restarts with it.

Signer and claude share an SELinux category (`s0:c742,c743`), and the socket volume is labelled to
match, because container_server runs SELinux and otherwise the containers couldn't share the socket. Leave
`SIGNING_KEY_B64` empty to turn signing off.

## The proxy

The proxy enforces the egress policy in `egress/egress.toml` (start from
`egress/egress.example.toml`). The `egress/` folder is mounted read-only into the proxy, which checks the
file every two seconds and reloads it on any change, with no redeploy. Its log (`podman compose logs
proxy`) shows the policy it loaded and one `name=value` line per connection (and per request to a
decrypted host), with query values masked. Refusals are warnings with a `reason=`:

```
client=10.89.0.5 method=CONNECT url=api.anthropic.com:443 status=200
client=10.89.0.5 method=GET url="https://api.github.com/repos?page=***" status=200 bytes=5120 ms=84
client=10.89.0.5 method=CONNECT url=example.com:443 status=403 reason=blocked
```

The policy file looks like this:

```toml
[allow]
hosts = []                      # only these hosts (and subdomains); empty: all not blocked

[block]
hosts = ["example.com"]         # refused, subdomains included; wins over [allow]

[ask]
enabled = false                 # true: ask in the browser about hosts in neither list
timeout = 120                   # seconds a request waits for an answer
temporary = 60                  # minutes an "Allow 1h" / "Deny 1h" answer lasts

[inject."api.github.com"]       # headers on every HTTPS request to exactly this host
Authorization = "Bearer ${GITHUB_TOKEN}"

[inject."github.com"]
Authorization = { basic = "x-access-token:${GITHUB_TOKEN}" }   # HTTP Basic auth

[inject."pufferpanel.example.com"]  # OAuth2 client credentials: the proxy gets the token
Authorization = { oauth2 = { token_url = "https://pufferpanel.example.com/oauth2/token", client_id = "${PUFFERPANEL_CLIENT_ID}", client_secret = "${PUFFERPANEL_CLIENT_SECRET}" } }
```

- **Decryption**: only `[inject]` hosts are decrypted, so headers can be added. All other traffic
  passes through untouched. Headers are added only over HTTPS, never to plain-HTTP requests.
- **Secrets**: `${VAR}` is read from the project `.env`, which only the **proxy** loads, so secrets stay out
  of `egress.toml` and the agent never sees them. While any variable a host uses is empty, that host is
  skipped (logged), so requests never carry a bare `Bearer `.
- **OAuth2**: `{ oauth2 = { token_url, client_id, client_secret, scope } }` (`scope` optional) is for APIs
  that take a short-lived Bearer token from the client-credentials grant, such as PufferPanel. On the
  first request to the host, the proxy itself POSTs `grant_type=client_credentials` to `token_url`,
  caches the token and renews it shortly before `expires_in` runs out (every five minutes if the
  server gives no lifetime). A 401 from the host drops the token so the next request gets a new one
  (a 403 does too, once the token is a minute old). Requests to `token_url` itself get no token. If
  the token can't be fetched, the request fails with a 502 explaining why. The client secret and the
  token stay in the proxy; inside the container you just call the API without credentials. Give the
  OAuth2 client only the scopes Claude should have.
- **Allow lists**: once `[allow]` lists anything, every other host is refused, including those Claude Code
  needs. Include `anthropic.com`, `claude.ai` and `claude.com`, plus whatever registries and services you
  use. Watch the proxy log for refusals.
- **Ask mode**: with `[ask] enabled = true`, a request to a host that's in neither `[allow]` nor
  `[block]` waits instead of going through. A card appears at the top right of the terminal page
  with the host and six buttons: **Allow** or **Deny**, each **once**, for `temporary` minutes
  (**1h** by default) or **always**. The listed hosts never ask: `[block]` always refuses and `[allow]`
  always allows, whatever was answered, and an empty `[allow]` no longer means "allow everything".
  - **Once** (allow or deny) covers the requests waiting now, and later ones on the same connection
    (such as requests inside a decrypted tunnel, or a reused plain-HTTP connection). The next
    connection asks again. Timed and permanent answers are looked up on every request, so expiring or
    forgetting one applies to open connections too. A plain HTTPS tunnel is checked only when it
    opens, though, so one that's already open stays open.
  - **Shared**: requests to the same host share one card. The card goes from every open tab once one
    of them answers.
  - **Timeout**: unanswered requests are refused after `timeout` seconds (`reason="not approved"`), as
    they are when nobody has the page open. A card also goes when every request waiting on it has
    given up. Some clients give up long before the timeout (Claude Code drops some connections after
    about 5 seconds), so their cards can vanish quickly; they usually retry, which brings the card back.
  - **Background tabs**: the tab title shows `(n)`. After the first answer, the browser may ask to show
    notifications, which then announce new cards while the tab is hidden.
  - **Saved answers**: timed and permanent answers are kept by exact host name (not subdomains) in
    `decisions.json` in the `egress-state` volume, so they survive restarts. `/auth/manage` lists them
    under **Egress approvals**, with **Forget** to be asked again. Deleting the volume forgets them all.
    "Once" answers are never saved. Refusals show `reason=denied`.
  - **Server-side tools**: Claude Code's web search runs on Anthropic's servers, not in the container.
    Claude Code sends the request to `api.anthropic.com` and gets the results back in the reply, so the
    proxy never sees the sites searched, and allowing `api.anthropic.com` allows searching. The proxy
    only sees which host each connection goes to (it doesn't decrypt that traffic), so it can't tell
    a search from the rest of the conversation. To limit searching, deny the tool in Claude Code's own
    settings (`"permissions": { "deny": ["WebSearch"] }` in `~/.claude/settings.json`). Web fetch is
    different: Claude Code fetches the page from the container, so the site's host gets its own card.
  - **How the page reaches the proxy**: the proxy listens on a UNIX socket in the in-memory `ask-sock`
    volume, which only the proxy and the gate mount. The claude container can't reach it, so Claude
    can't approve its own requests. The gate passes the proxy's questions to signed-in browsers
    (`/auth/ask/events`) and their answers back (`/auth/ask/decide`), checking the passkey session and
    origin like its other actions. The proxy shares the gate's SELinux category for this.
- **Mistakes**: if an edit is invalid (bad TOML, an unknown section, a misspelt key), the proxy logs why
  and keeps the previous policy. If the file is invalid when the proxy starts, it blocks everything until
  the file is fixed. Without the file, it allows everything and injects nothing.
- **The code** that enforces the policy is `proxy/egress.py`, a mitmproxy addon baked into the
  `claude-proxy` image (`proxy/Dockerfile`, which also pins the mitmproxy version). Its tests
  (`proxy/test_egress.py`) run during the image build, so CI never publishes an image whose tests fail.
  To run them without building (use the version pinned in `proxy/Dockerfile`):
  `podman run --rm -v ./proxy:/t:ro,z -w /t --entrypoint python3 docker.io/mitmproxy/mitmproxy:12.3.1 -m unittest -v test_egress`. Changing the code means pushing
  to `main`, then pulling the new image and redeploying.

The claude container trusts mitmproxy's CA for decrypted hosts. It mounts only the CA certificate (the
`mitmproxy-ca-cert` volume, which the proxy fills on startup); the private key stays in the proxy's
`mitmproxy-ca` volume. Claude Code and Node use
`NODE_EXTRA_CA_CERTS`. curl, git, Python, Go and uv use `/tmp/ca-bundle.pem` (system CAs plus mitmproxy's),
which the entrypoint builds at startup, through `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and
`REQUESTS_CA_BUNDLE`.

Egress is enforced. The `claude` network is `internal: true`, so the claude container has no route out;
only `proxy` also sits on `claude_egress`, which does. Anything that honors `HTTPS_PROXY` works (curl,
git over HTTPS, Node, Python/pip, npm/safe-chain, gh, Go tools, Claude Code). Anything that doesn't, such
as plain `ssh`, `git://` or raw sockets, fails, and external hostnames don't resolve inside the container.
tsbridge joins `claude` to reach the gate on port 8080.

Changing the `claude` network's settings means Compose must recreate it, which fails while another
project's container (tsbridge) is attached, leaving the project half-stopped. Detach tsbridge first,
bring the project down and up, then reattach tsbridge.
