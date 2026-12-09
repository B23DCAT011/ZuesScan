# Changelog

All notable changes, per release. The format follows [Keep a Changelog](https://keepachangelog.com),
versions follow [Semantic Versioning](https://semver.org). The release workflow publishes the
section of a version as its release notes, so every tag needs one.

## [Unreleased]

### Added
- A hard lab with an answer key, "Acme Corp" (`lab/acme`): four isolated networks behind two
  routers; flaws on odd ports and behind a virtual host only DNS discovery reveals, a lying
  Apache banner, a Debian backport, decoys that log every packet, a database two routers
  away. `lab/acme/score.sh` scans it and scores the runs against `lab/acme/expected.json`
  (19 checks: hidden flaws, false-positive traps, scope safety, multi-tier network). A
  weekly workflow (and by hand) runs it; README badge.
- `lab/router/router.sh` takes several internal networks (`LAB_INTERNAL`) and static routes
  (`LAB_ROUTES`), for a router behind a router. The first lab's defaults are unchanged.

### Fixed
- Redis never started again after a restart (Docker Desktop's, the host's, or
  `restart: unless-stopped` after a crash), and the whole service waited on it. Its start
  script rewrote `/tmp/auth.conf`, which the last start had handed to the `redis` user, and
  the kernel's `protected_regular` stops even root from opening another user's file in
  `/tmp`. The script now writes a new file each time. CI's lab job restarts Redis and
  requires it healthy again: every CI run starts fresh, which is how this was missed.
- nuclei skipped about 260 of the pinned templates, Grafana's CVE-2021-43798 among them,
  with a warning only. Those templates read helper files (wordlists, payloads), and nuclei
  allows that only from its own templates directory, which was `$HOME/nuclei-templates`, not
  the pinned ones. The plugin now sets `NUCLEI_TEMPLATES_DIR` to the pinned templates. It
  does not use `-lfa`, which would let any template read any local file.
- Evidence redaction: a secret cut out of its context by a template's extractor was kept
  bare. For example, git-config pulls `user:password` out of a remote's URL: the password
  was masked in the response but not in `extracted-results` or the finding's evidence.
  Each secret found anywhere in a match is now masked in what was extracted too.
- nuclei findings from templates that exercise the flaw are `confirmed`, not only CVE
  templates. These are the templates tagged `vuln` and not tagged `detect`, `discovery`,
  `tech` or `panel`: a database that ran a query without a password, a default login that
  worked, a `.git/config` served to anyone. Product and panel detections stay `firm`.
- The authenticated Debian check can find a CVE still open on a host. The version guess from
  the banner for that CVE is now replaced by the package finding, so the flaw is not reported
  twice (firm on the host, tentative on port 22), and the run says so.
- A CVE that a check names directly now gets the vulnerability database's facts (KEV date,
  EPSS, NVD's CVSS), even when no version led to it. Before, nuclei confirmed Grafana's
  CVE-2021-43798 where nmap saw no version, and the finding kept only the template's copies:
  no KEV date, so P2 instead of P1. CVE sources gain `risk(cve)`.

## [0.3.0] - 2026-12-09

ZuesScan for the people who run it: one-click launchers for Windows, Linux and macOS (with a
tray icon on Windows), and a service hardened for teams - sessions held by the server,
expiring and rotated tokens, per-target permissions, a `scanner` role, two-person scope
approval, plugins pinned and run in their own sandboxed processes, scan limits, and alerts
that are signed, routed and never lost. Scanning goes further (nuclei with your own
interactsh server, virtual hosts and SNI in the web check, deeper dnsx, "tried, not
matched" evidence), AI agents get skills, and the known small gaps are closed: priority
thresholds a team sets, IANA time zones in a scope's terms, reverse-DNS names, one service
row per port, SARIF checked against the official schema.

Database schema 14 -> 25: upgraded on first open, a copy kept next to it.

### Added
- A host's reverse-DNS (PTR) names, as nmap resolved them (schema v25, `asset.ptr`), in the
  CLI's scan output, the reports and the API (G1). A hint for the reader only: the address's
  owner writes them, so they never name the host, meet the scope or go out as a virtual
  host; only DNS-shaped names are kept, at most 10 per host.
- SARIF reports are checked in the tests against OASIS's own SARIF 2.1.0 JSON schema
  (errata 01, a pinned copy in `tests/data`), not only by shape (G18); `jsonschema` joins
  the `dev` extra.
- `@window` and `@expires` in a scope take an IANA time zone (`@window Mon-Fri 09:00-17:00
  Europe/Berlin`) besides UTC and fixed offsets, so a window on a client's office hours
  follows daylight saving instead of being an hour off for half the year (G21). A zone this
  machine does not know is refused, with the `pip install tzdata` hint for Windows.
- Priority thresholds a team sets (G11): where P2 and P3 start, by EPSS and CVSS, from the
  `ZUES_PRIORITY_EPSS_HIGH`, `_CVSS_HIGH`, `_EPSS_MEDIUM`, `_CVSS_MEDIUM` variables (EPSS as
  0-1 or a percentage) or the service's `[priority]` table, which wins; the defaults stay
  10 % / 9.0 and 1 % / 7.0, and KEV stays P1. Priority is worked out when shown, so every
  finding is re-ranked, old runs included. Thresholds out of range, or P3's above P2's, are
  refused before any command runs; `zues doctor` names the ones in force.
- A tray icon for Windows (stage 7): `launcher\windows\ZuesScan-Tray.ps1`, started by the
  ZuesScan icon after the dashboard opens (one per Compose project) and in the Start menu as
  ZuesScan Tray. A coloured dot on the logo says the state - grey (Docker or ZuesScan not
  running), orange (starting, or the dashboard does not answer), green (running), blue (a scan
  runs; the tooltip names its targets and how many wait) - checked every 10 s in a background
  runspace. Balloons when a scan starts or ends and when ZuesScan is ready. Menu: Open
  dashboard, Start, Stop, Show logs, Start with Windows (a Startup-folder shortcut), Exit.
  `-Probe` prints the state once as JSON. Checked on Docker with a real scan.
- `zues jobs [--active] [--json] [--limit N]`: the queue's scan jobs from the command line
  (`--json` as the API's `/jobs`); `--active` lists what runs, then what waits.
- One-click launchers for Linux and macOS (stage 7): `sh launcher/unix/install.sh` puts
  ZuesScan and Stop ZuesScan in the app menu (freedesktop `.desktop` files, with a Stop
  action and a trusted Desktop icon) or in `~/Applications` (`.app` bundles that open
  Terminal on the launcher, with a `.icns` icon drawn from the same logo by
  `launcher/build_icon.py`). The POSIX sh launcher does what the Windows one does: starts
  Docker Desktop if it is installed and not running (and says what to run for Docker Engine,
  or for a user outside the docker group), `docker compose up -d --build`, waits for
  `/healthz` (curl, wget, or Python in the web container), makes the first admin - named
  after the login - and shows its token once (osascript with a Copy button, zenity or
  kdialog, else the terminal), then opens the dashboard. `--uninstall` removes the icons;
  a folder path the `Exec` line or AppleScript cannot quote safely is refused. Tested
  against a fake docker fed the CLI's real output, run for real on Docker (busybox), its
  zenity windows screenshotted on Xvfb, and installed on a real Mac in CI.
- A one-click launcher for Windows (stage 7): `launcher\windows\install-shortcuts.cmd`
  puts a ZuesScan icon on the Desktop and in the Start menu (with Stop ZuesScan), no admin
  rights. The icon starts Docker Desktop if it is not running (or offers its download page
  when it is not installed), runs `docker compose up -d --build` (a released image with
  `ZUES_IMAGE`), waits for `/healthz`, makes the first admin token on a fresh volume -
  named after the Windows user, accents dropped - and shows it once in a window with a
  Copy button, then opens the dashboard. Stop ZuesScan = `docker compose stop`: data is
  kept. A new logo (`launcher/logo.svg`), drawn into `zues.ico` by a headless Chrome or
  Edge (`launcher/build_icon.py`, no image library). Tests feed the launcher the CLI's
  real `zues user` output.
- Skills for AI agents (G26): four workflows on top of the MCP tools - `zues-scan` (ask
  for a scan by target name and follow the job), `zues-triage` (what to fix first, from
  priority, evidence and history), `zues-verify-fix` (claim a fix, verify it with a scan:
  fixed or fake fix) and `zues-changes` (what changed between runs, audit chain). One
  source, `zues_scan/skills/<name>/SKILL.md`, two ways out: `zues skills --install [DIR]`
  copies them as Agent Skills (default `~/.claude/skills`; a skill that differs is kept
  unless `--force`), and `zues mcp` serves each one as an MCP prompt of the same name with
  an optional `request` argument. Tests check that every tool a skill names exists and
  that every tool is used by a skill.
- dnsx looks one level deeper (G27): after the first pass, the wordlist is tried again under
  up to 10 of the names found directly under the domain (`api.dev.example.com` from
  `dev.example.com`), with two random names under each to recognise a wildcard there.
  One level only, within the same time limit; the run says under which names and how many
  more were found.
- Findings by evidence (G24): `GET /api/v1/findings?evidence=confirmed|tried|untried` -
  observed by a check, tried with its template and not matched, or inferred from a version
  and never tried; the Findings page has the filter and says each row's evidence, the MCP
  tool `list_findings` takes `evidence` and returns `tried`. Settings -> Tokens: History
  for a dashboard token (made, limited, rotated, revoked; never its value).
- Alert routes (G23): `[[notify.routes]]` (or `ZUES_NOTIFY_ROUTES`, JSON) send some
  alerts to more webhooks besides the main one - by priority (`min_priority`: the on-call
  channel gets P1 only), by target (`targets`: a customer's channel gets its targets) and
  by kind. A run's alert is narrowed for each destination; fake fixes and reappeared
  findings always go. Each destination is a row of its own in the outbox (schema 23:
  `destination`), delivered, retried and given up on its own; one held back by a dedupe
  key does not hold back the others. Settings -> Alerts lists the routes (hosts only) and
  where each alert went; the test alert goes everywhere.
- The lab has a Log4Shell app and its own interactsh server (G24): nuclei confirms
  CVE-2021-44228 through a DNS callback, after httpx found the web service nmap calls
  "nagios-nsca". The CI lab job checks it on every run. The lab's scope leaves out the
  interactsh server's address.
- Deleted scopes in Settings, and the history of targets and tokens (G30): Settings lists
  dashboard scopes that were deleted (when, by whom, last version); History / restore puts
  the last version in the editor of a new scope of that name - saving makes it again,
  checked, audited and approved like any new scope. A target's editor shows its History:
  each change, by whom, and which settings changed. `deleted_scopes` in
  `GET /api/v1/admin/config`; `GET /api/v1/admin/targets/{name}/history` and
  `/admin/tokens/{name}/history` (never a token's value or hash), deleted entries too.
- A `scanner` role, between viewer and operator (G26): it reads and requests scans of its
  targets - what an AI agent or a script needs - but records no decision about a finding
  and changes no setting. `targets` and `scans_per_hour` apply to it as to an operator.
  In service.toml, `zues token` / `zues user add --role scanner`, and Settings -> Tokens;
  the dashboard shows it Scan now and no decision form. `POST /api/v1/scans` now needs
  scanner (operators and admins still can).
- Out-of-band templates with your own interactsh server (G24): `ZUES_INTERACTSH_SERVER`
  (the server's URL, by its domain) and `ZUES_INTERACTSH_TOKEN`. nuclei then runs without
  `-ni`, Log4Shell, blind SSRF and the like included, in the main pass and when trying
  version-based CVEs; a miss there reads "no out-of-band callback reached <domain> within
  15s (or the target cannot reach that server)". ProjectDiscovery's public servers and IP
  addresses are refused; the token goes in a per-run configuration file, never on the
  command line or in the evidence; the server is probed before the scan and, if it does not
  answer, the scan goes on with `-ni` and says why. A callback is part of the evidence
  (HTTP ones masked like any exchange). `zues doctor` checks the server; compose passes the
  variables to the worker.
- Changing the webhook secret without dropping alerts: `[notify] previous_secret`
  (`ZUES_WEBHOOK_SECRET_PREVIOUS`) keeps the old one valid while receivers move over -
  each alert then carries both signatures, `X-ZuesScan-Signature: sha256=<new>,
  sha256=<old>`, and a receiver accepts one made with its secret (`notify.verify` and the
  README's receiver do). Without it the header is unchanged. Settings -> Alerts says when
  two secrets sign.
- A scope's history in the dashboard (G30): the scope editor lists every version (who, when,
  SHA-256) and the proposals and decisions about it, from the audit trail; Compare shows the
  difference with the current text, Load into editor puts an old version back in the editor -
  restoring is saving it again, so it is checked, audited and approved like any change.
  `GET /api/v1/admin/scopes/{name}/history` and `/versions/{sha256}` (deleted scopes too).
- Tried, not matched (G24): a CVE inferred from a version only is tried with nuclei's own
  template for it, on that service (`-id ... -ms`). A match confirms the finding; a run
  without a match is recorded on it (`tried`, schema 22: on the run and, latest known, in
  the inventory) and shown in the CLI, HTML map, dashboard, API, MCP and SARIF - a fact to
  triage with, not proof: confidence and priority stay. Templates needing out-of-band
  callbacks (interactsh) are never run or claimed for this: under `-ni` nuclei reports
  them as not matched although they cannot match.
- dnsx on Windows asks the DNS servers Windows itself uses (GetNetworkParams), as the
  scope guard does, instead of dnsx's public resolvers: names only internal DNS knows are
  found there too. When the system names no DNS server, the run says dnsx asked public
  resolvers. `zues doctor` shows the DNS servers dnsx will ask.
- Virtual hosts in the web check (G29): every web service is also asked under each name
  of its host (the target's name, names discovery found pointing at it), with that name
  as the Host header while still connecting to the address the scope guard approved
  (httpx input `name,ip:port`; a name is never resolved again). Each site is kept on the
  service (`vhosts`, schema 21), shown in `zues scan`, the HTML map, the API and MCP, and
  its technologies reach the CVE stage. At most 200 (name, service) pairs a check; only
  plain DNS names go on httpx's input. The TLS SNI stays the address.
- Alerts are not kept forever: the scheduler deletes, once an hour, those sent or given up
  more than `[notify] keep_days` ago (default 90, 7-3650; `ZUES_NOTIFY_KEEP_DAYS`) and
  those never delivered (e.g. the webhook was removed) raised that long ago. The minimum
  is longer than any alert's deduplication window, so pruning never lets one repeat.
  Settings -> Alerts says how long they are kept.
- Settings → **Sessions**: who is signed in, from where, since when, until when; **End**
  ends a session. API: `GET /api/v1/admin/sessions`, `DELETE /api/v1/admin/sessions/{id}`.
- Audit kind `auth`: signed in, signed out, session ended (by whom), address locked out.
- Alerts are no longer lost: they wait in the database (`alert_outbox`, schema 16) until the
  webhook takes them. A scan's alerts are saved in the same transaction as its run; the
  worker sends them right away and the scheduler retries what failed at every round (after
  1, 2, 4 ... minutes, at most an hour apart, `Retry-After` honoured), giving up after 24
  hours, or at once on a 4xx that retrying cannot change or a redirect. Every retry carries
  the same `X-ZuesScan-Delivery` id for receivers to deduplicate on.
- Signed alerts: with `[notify] secret` (or `ZUES_WEBHOOK_SECRET`) every POST carries
  `X-ZuesScan-Timestamp` and `X-ZuesScan-Signature: sha256=HMAC(secret, "<ts>." + body)`;
  `zues_scan.server.notify.verify()` is the receiver's check.
- New alerts: a target's scans failing `failed_scans` times in a row (default 3, once) and
  working again; a scan not started (refused by its scope, e.g. an expired authorisation;
  once a day); a scan job that failed without saving a run (RQ's failure callback; once
  every 6 hours); an address locked out of the dashboard (once an hour); a test alert.
- Settings → **Alerts**: where alerts go (host only), whether they are signed, each alert's
  delivery state, **Send now**, **Send a test alert**. API: `GET /api/v1/admin/alerts`,
  `POST /api/v1/admin/alerts/test`, `POST /api/v1/admin/alerts/{id}/retry`.
- compose.yaml passes ZUES_WEBHOOK, ZUES_WEBHOOK_SECRET, ZUES_NOTIFY_MIN_PRIORITY and
  ZUES_NOTIFY_FAILED_SCANS (e.g. from a `.env` file): the three-command install can alert.
- `cron` schedules for targets, instead of `every`: `cron = "0 2 * * sat Asia/Ho_Chi_Minh"`
  — the five crontab fields (lists, ranges, steps, month and day names; day of month OR day
  of week when both are set), with an optional time zone (IANA name with daylight saving
  time, `UTC` or `+07:00`). At least 5 minutes between scans. In service.toml, the API and
  the dashboard (the Schedule box takes `24h` or a cron line). `zues-scan[server]` installs
  `tzdata` on Windows, which has no time zone data of its own.
- Compare runs in the dashboard: a run's **Changes** (against the run of the same target
  before it) or any two runs ticked in Runs: hosts that appeared or went away, ports opened
  or closed, software versions that changed, findings that appeared or went away, with the
  caveats `zues diff` gives when runs are not comparable. API:
  `GET /api/v1/runs/{id}/diff[?against=<id>]`; MCP tool `compare_runs`.
- Pages: `GET /api/v1/runs?before=<id>` (the dashboard's **Older runs**) and
  `GET /api/v1/findings?limit=&offset=` with `X-Total-Count` (**Show more**). Without them the
  answers are what they were.
- Every change of a scope, target or token — in the dashboard or with `zues user` — raises a
  `config_changed` alert (who, what), queued in the same transaction as its audit event: one
  admin can widen what may be scanned, and now the others know at once.

### Changed
- Dependabot proposes, monthly and grouped, the updates of the workflows' actions (pinned
  by SHA), the image base's new digest (same tag: Debian / Python security rebuilds) and
  Redis's in `compose.yaml` (G20); the lab's deliberately vulnerable images are left alone.
  The Dockerfile names its base on a plain `FROM ... AS base` line (was an `ARG`), which
  Dependabot reads; `docker/lock.sh` reads it there too.
- The repository is now `B23DCAT011/ZuesScan` (was `reconkit`; GitHub redirects the old
  URLs). README.md is a short English overview; the full Vietnamese documentation moved to
  README.vi.md. Added the MIT LICENSE file the package already declared. SARIF reports point
  at the new URL.
- httpx sends a virtual host's name as the TLS SNI (G29): on a service that looks like TLS,
  each name gets an httpx run of its own with `-sni <name>` (at most 50 names; the others
  share the run without SNI, and the run says so), so a server that picks the site by SNI
  alone (HAProxy, Traefik, a CDN) shows that site instead of its default one.
- httpx asks every open TCP port, not only those nmap calls http: all but the protocols
  nmap names that never speak HTTP (ssh, smtp, mysql, rdp...) and raw printing ports
  (9100-9107). A port that answers HTTP is tested by nuclei as a web service whatever nmap
  called it, and the run says which (a Spring Boot app answering 404 JSON is "nagios-nsca"
  to nmap: its Log4Shell went untested). Unnamed ports are no longer limited to the usual
  web ports.
- `DELETE /api/v1/session` with the session cookie needs the `X-ZuesScan: 1` header, like
  every other change made with the cookie.
- `zues scheduler --once` also sends the alerts that are due, and says how many.
- The webhook is posted without following redirects (a redirect would drop the POST's body).
- The database uses write-ahead logging: a long read (the dashboard, a report) no longer
  holds back the save of a run, and saves no longer block readers; a busy database is
  waited on for 15 seconds (was 5). Set when a database is created or migrated, and by
  `web`, `worker` and `scheduler` at start (e.g. after a restore) — never by merely opening
  one, so reading a backup leaves it byte for byte as hashed. Backups are written as one
  self-contained file. `zues doctor` reports a database that is not in WAL mode. Restoring:
  delete the old `zues.db-wal` / `zues.db-shm` first (README).
- `zues doctor` checks the service that `$ZUES_CONFIG` or the `ZUES_*` variables describe
  when no `--config` is given: in the image (`docker compose exec web zues doctor`) it now
  checks the database and Redis too.
- `zues user add` takes `--expires` (default 90d); `zues user list` shows when each token
  expires.

### Fixed
- A host's port is one service row (schema v24, `UNIQUE (asset_id, port, protocol)`): a
  plugin that reports a port twice keeps its first report (with a warning) instead of
  storing it twice; an older database that holds a port twice keeps its first row, and a
  finding on the removed copy moves to it. Database upgrades keep only the two newest
  `<db>.v<N>.bak` copies (G15).
- The Windows launcher's icon, read by .NET (the token window's title bar, the tray), was
  random pixels: `.ico` entries below 256 px were PNGs, which the shell reads but
  `System.Drawing.Icon` does not. They are 32-bit bitmaps now, drawn from the canvas's
  pixels (`launcher/build_icon.py`, still no image library); 256 px stays a PNG.
- The scheduler stops at once on `docker stop` (SIGTERM). In its container it is PID 1,
  which gets no default action for a signal: Python ignored SIGTERM, so Docker waited
  10 s and killed it (exit 137) in the middle of whatever it was doing - Stop ZuesScan
  took 10 s longer than needed. Now the round in progress ends and it exits 0 (measured:
  0.6 s); the wait between two rounds is cut short.
- External tools no longer read ZuesScan's stdin. httpx reads stdin as more input when it
  is not a terminal: run from a script with a pipe left open (cron, CI, `... | while
  read`), its check waited until the time limit and returned nothing. Every call of
  nmap, httpx, dnsx, naabu, subfinder, nuclei and ssh now gets /dev/null, and a test
  checks every subprocess call has its own stdin.
- A nuclei template run that ended in an error (a refused connection, "interactsh client
  not initialized") was recorded as "tried, not matched"; it is now left out and noted.
- The scheduler read its configuration once, at start: a target added or changed in the
  dashboard (or in service.toml) was never scheduled until the scheduler restarted — the
  three-command install's "add a target, every 24h" did not scan. It now re-reads the
  configuration at every round; an invalid one schedules nothing until it is fixed.
- Scheduled scans drifted: a target was due `every` after its last scan *started* (or was
  queued), so a scan that waited 40 minutes in the queue moved every later one by 40
  minutes. The scheduler now keeps each target's slot: due at the last slot + `every`,
  whenever the scan actually ran; several missed slots are made up with one scan.
- nuclei missed network flaws on busy servers: its network checks (SSH, TLS handshakes) ran
  with the HTTP settings, 10 s per request and one retry. Against a CPU-starved SSH server it
  missed Terrapin (CVE-2023-48795) on 4 of 10 runs — the lab's CI job failed twice that way.
  The network run now waits 30 s with 3 retries (5 of 5); web checks keep 10 s / 1, and the
  check's overall time budget is unchanged.

### Security
- Writing to Redis no longer means running code in a worker (G25, D19). RQ's default
  pickle let any job name any function: a third-party plugin, inside the worker's
  container with its network, could queue a call on the open Redis and have it run outside
  its sandbox (checked for real). Jobs are now JSON, and a worker runs only ZuesScan's scan
  job (and its failure callback): any other job - another function, a foreign callback,
  pickled data - is failed unrun and logged. Redis has a password in compose, made on the
  first start and kept in a `secrets` volume only ZuesScan's user can read;
  `redis_password_file` / `ZUES_REDIS_PASSWORD_FILE` (a file, never a variable a plugin
  could inherit). `zues doctor` warns about a Redis without a password. Upgrading: jobs
  queued by an older version are refused - let the queue drain first.
- Scan limits (D17). A target is never scanned twice at once: while a scan of it waits or
  runs, another request (dashboard, API, MCP, `zues enqueue`) is refused with 409 and the
  job that is there; a scheduled slot that falls then is skipped, the next comes on time.
  Requests at the same moment are serialised by a short per-target Redis lock, so exactly
  one is queued. A token can be held to a number of scan requests in any hour
  (`scans_per_hour`, 1-1000, not for viewers): Scans / hour in Settings,
  `zues user add --scans-per-hour`, `zues user quota NAME N|none`, `scans_per_hour` in
  service.toml, `PUT /api/v1/admin/tokens/{name}/quota` (audited, schema 20). Over it, a
  request is refused with 429 and `Retry-After`; the window slides and is counted in Redis
  (every web process agrees); refused duplicates and the scheduler's scans do not count.
  The MCP server tells the agent to follow the existing job, or not to ask again before then.
  `zues user list` shows each token's limit.
- On Linux, the process that runs a plugin from another package confines itself with
  Landlock (kernel 5.13+, no root needed) before importing it (D16): from then on it, and
  every program it starts, reads only the system (/usr, /lib, ..., a few files of /etc —
  not /etc as a whole), Python, ZuesScan's and the plugin's own packages, ZuesScan's tools
  and the scan's templates and wordlist, and writes only its temporary folder. The
  database, the service configuration, credentials and the CVE cache are out of reach, and
  so is the service's own process (Landlock also blocks ptrace: /proc/<pid>/environ). Where
  the kernel has Landlock but the confinement fails, the call fails instead of running
  unconfined. `zues doctor` says whether plugins are confined on this machine. Programs a
  confined plugin starts cannot gain privileges (no_new_privs): file capabilities such as
  the image's raw sockets for nmap do not apply to them (the built-in nmap is unaffected).
- Plugins from other packages run in processes of their own (D15): their code never runs
  in ZuesScan's process, not even to read their spec. Each call (spec, availability and
  version, scan, check, discover) is a child process `python -I -m zues_scan.plugins.process`
  that receives the call as JSON: the approved addresses or hosts, the scan profile, the
  paths of the nuclei templates and DNS wordlist — and nothing else: no ZUES_* variable
  (database, Redis, webhook secret, tokens), no database, CVE cache, SSH credentials or
  subfinder keys, an empty temporary folder as its working directory and HOME. It runs
  under the profile's time limit plus 60 s, after which its whole process group is killed
  (the tools it started too); its reply is capped at 128 MiB and decoded field by field as
  untrusted input. A pinned package is checked against its pin again in the child, right
  before it is imported. A plugin's crash, `sys.exit` or wrong result type becomes a scan
  error with the reason; its own ScanError comes back whole (message, stderr, output).
- A service loads third-party plugins only when its configuration pins them (D14):
  `[[plugins]]` in service.toml or `ZUES_PLUGINS`, each with its package, version, the
  SHA-256 of the files that package installed (its RECORD) and the `activity` its operator
  judged it has. The pin is checked from the files on disk **before** anything of the
  package is imported: a plugin that is not pinned, another release, a changed or missing
  file, an entry point into another package's module or an editable install is left out
  and its code never runs; a target that uses it stops with the reason. The scope gate
  uses the pinned activity, and a plugin that declares more is refused. Without pins a
  service loads the built-in plugins only. `zues plugins --pin NAME` prints the pin to
  paste, `zues plugins --config` shows what a service loads, `zues doctor` reports changed
  plugins, Settings shows plugins left out and why. `zues scan` on the command line still
  loads every installed plugin unless `ZUES_PLUGINS` is set (`none`: built-ins only).
- Per-target permissions: a viewer or operator token can be limited to some targets, by
  name or pattern (`acme-*`): in Settings (Targets when making a token, **Limit** after),
  `zues user add --targets`, `zues user targets`, `targets = [...]` in service.toml, or
  `PUT /api/v1/admin/tokens/{name}/targets`. It then sees and acts on those targets only —
  targets, scans, jobs, runs (report, SARIF, diff), findings and hosts their runs found,
  MCP included; anything else answers 404 as if it did not exist; the audit trail (all
  targets) is for unlimited tokens. Admin tokens are never limited. Each run records the
  configured target it scanned (schema 19); runs from before are named at `zues web`'s start
  when exactly one target scans that address with that profile.
- Two people for a scope change (`[service] scope_approval = true` or
  `ZUES_SCOPE_APPROVAL=on`, set by whoever runs the server): a scope saved or deleted in the
  dashboard becomes a proposal, with a reason, that another admin approves (applied in the
  same transaction as its audit event), rejects (with a note) or its proposer withdraws.
  Nobody approves their own proposal, nor with a token whose value the proposer has seen
  (made or rotated, through any chain of tokens): a new admin rotates their token first.
  A proposal made against a scope that changed since is not approved. Settings shows what
  waits, with a line diff. Schema 18. API: `GET /api/v1/admin/proposals`,
  `POST /api/v1/admin/proposals/{id}/approve|reject|withdraw`.
- The dashboard's sessions are held by the server: the cookie carries only a random
  session key (its SHA-256 is stored, never the key, never the token). A session ends when
  its owner signs out (on the server: a copied cookie stops working), after 30 minutes
  without use (the page's own refresh does not count), 8 hours after signing in, when its
  token is revoked or re-issued, or when an admin ends it. Database schema 15.
- Failed sign-ins are braked: 10 wrong tokens (sign-in form or `Authorization: Bearer`)
  within 15 minutes lock the address out for 15 minutes (429 with Retry-After, even for a
  right token). Counted in Redis, in the process when Redis is down; logged
  (`auth.locked`) and audited.
- Evidence is masked before it is stored and hashed: the requests and responses nuclei
  keeps when it confirms a flaw no longer carry the target's credentials and secrets
  (`Authorization`, `Cookie` / `Set-Cookie` values, headers named after tokens, secrets or
  sessions; `password=`-style pairs, bearer tokens and JWTs, AWS keys, PEM private keys,
  `/etc/shadow` hashes, passwords in URLs), and a response body is cut to 2 KB with a note.
  A match with nothing to mask is kept byte for byte. `zues_scan/redact.py`.
- Tokens expire. A token made in the dashboard or with `zues user add` is accepted for 90
  days by default (30 days, 1 year, up to 2 years, or `never` for a monitored service
  account; schema 17); `service.toml` tokens take an optional `expires = 2027-06-30`. An
  expired token is refused with its date (not counted as a guess), and the sessions opened
  with it end. A week before, the scheduler raises a `token_expiring` alert.
- Tokens are rotated: Settings → Tokens → **Rotate**, `zues user rotate NAME`,
  `POST /api/v1/admin/tokens/{name}/rotate` give a new value under the same name and role;
  the old value, and every session opened with it, stop working at once. Audited.

## [0.2.0] - 2026-11-24

The first release meant to be installed by others: a service with a web dashboard where
admins set scopes, targets, tools and tokens (no file to edit: three commands to install),
a hardened image, real nuclei / subfinder / dnsx / naabu / httpx integration, plugins, AI
agents over MCP, and a vulnerable lab to try it on.

**Renamed: ReconKit is now ZuesScan.** Package `zues-scan` (import `zues_scan`), command
`zues`, environment variables `ZUES_*` (were `RECONKIT_*`), image `ghcr.io/<owner>/zues-scan`,
plugin entry point group `zues_scan.plugins`, default database `zues.db`. Data written before
the rename keeps working: databases (the `reconkit_version` column keeps its name), CVE data
files in the `reconkit-cve` format, templates with a `.reconkit-version` file, and
`reconkit-*.db` backups (rotated too).

### Added
- Install without editing a file: `--config` is optional for `web`, `worker`, `scheduler`,
  `enqueue` and `user` ($ZUES_CONFIG, else settings from ZUES_DB, ZUES_REDIS_URL,
  ZUES_QUEUE, ZUES_CVE_CACHE, ZUES_WEBHOOK, ZUES_NOTIFY_MIN_PRIORITY, with targets, scopes
  and tokens from the dashboard). compose.yaml no longer needs deploy/service.toml:
  `docker compose up -d`, `docker compose exec web zues user add NAME --role admin`, then
  everything in Settings. The lab keeps its file through ZUES_CONFIG.
- Dashboard **Settings** page (admins): targets, scopes and tokens in tables (service.toml's
  marked read-only), a scope editor with a template and the directives' syntax, a target
  form (scope, profile, schedule, plugins by kind with their activity and whether the
  server has them), token creation shown once and revocation. Errors keep the form as it
  was. The audit view and `zues audit` say what a `config` event did.
- Settings in the dashboard's API, for a new `admin` role (an admin is an operator too):
  scopes (the text of a scope file), targets (address, scope, profile, schedule, scanners,
  checks, discoverers) and tokens, kept in the database (schema 14) next to service.toml,
  which stays read-only and wins a name both define. Checked before saving as a scan
  would: the scope parses, the target is inside it, plugins exist and stay within its
  `@activity`; no server file paths from the dashboard; a used scope or the last admin
  cannot be deleted. Every change is a `config` event in the hash-chained audit trail;
  the services see changes without a restart. `zues user add NAME --role admin` makes the
  first admin (and recovers access). `Scope.from_text`, `ScanSpec.scope_text`.
- httpx check plugin (`--check httpx`): what each web service is — URL, status, title,
  Server header, technologies (Wappalyzer) — fetched with a plain GET of `/`, by address,
  redirects not followed, rate from `check_rate`. Kept on the service (`Service.web`,
  database schema 13), shown by `zues scan`, the HTML map, the API and MCP. Technologies
  with a version and a known CPE name (`TECH_NAMES`) go to the CVE stage as software on
  that port; the same CVE inferred by nmap and httpx is one finding, both observations in
  its evidence. The lab targets run httpx with nuclei, and CI checks it.
- naabu scanner plugin (`--scanner naabu`): nmap finds the live hosts (`-sn`; naabu cannot
  without root), naabu finds their open ports with a connect scan at a fixed rate
  (`max_rate`, default 1000/s; no raw sockets), nmap identifies the services on those ports
  only (names and versions for the CVE stage). Live hosts with nothing open are kept, as
  with nmap; out of time or a failed service detection keeps the ports and marks the run
  partial. Measured on the lab: same results as nmap, slower on a fast LAN (see README).
  `NmapPlugin(ping_only=True)` and `ScanProfile.ping_args()` for host discovery only.
- dnsx discovery plugin (`--discoverer dnsx`): subdomains guessed from a wordlist and
  confirmed in DNS, for names public sources never saw (`vpn.`, `intranet.`). Activity
  `scan` (it queries the domain's own DNS servers), rate capped by the profile's
  `check_rate`, wildcard DNS recognised with two random names, the system's resolvers.
  ZuesScan's own wordlist (~370 common names) or `--dns-wordlist` / `dns_wordlist`.
  Installed by `zues tools install` and in the Docker image (pinned in tools.lock).
- `zues mcp`: ZuesScan as tools for AI agents over the Model Context Protocol (stdio),
  as a client of the web API. Queueing a scan, claiming a fix and reopening a finding need
  the user's confirmation through the MCP client; risk acceptance is not offered to agents;
  only configured targets can be scanned; scan data is cleaned and marked as untrusted.
  Install with `zues-scan[mcp]`.
- Background service: `service.toml` (only listed targets can be scanned), Redis + RQ queue,
  `zues worker`, `zues scheduler` (`every = "24h"`), webhook alerts for fake fixes,
  reappearances and new urgent findings.
- Web API (`/api/v1`) and dashboard (`zues web`): viewer / operator tokens, HttpOnly
  SameSite session cookie with a CSRF header, strict CSP, the attack-surface map per run,
  finding decisions, audit chain check.
- Docker: non-root image (nmap with `cap_net_raw` only, read-only root filesystem in compose),
  dependencies pinned by hash, `compose.yaml` with Redis, web, worker, scheduler.
- `zues backup` (online, checked, rotated) and `--verify`.
- Vulnerable lab (`lab/`): Apache 2.4.49, OpenSSH 7.5, nginx 1.20.0 behind a real router, on
  isolated networks; `lab/up.sh`, `lab/demo.sh`, `lab/down.sh`; run end to end in CI.
- nuclei, subfinder and nuclei-templates pinned by version and SHA-256 (`zues_scan/data/tools.lock`):
  in the image, and on any machine with `zues tools install|verify|list|path` (no admin).
- nuclei checks non-web services (`address:port`, network templates only), runs signed
  templates only, records the templates' version; one time budget, partial results kept.
- `zues doctor`: what a machine can scan with, nmap's raw-socket rights, and the install
  command for this system.
- Plugins: registry with the `zues_scan.plugins` entry point group, `zues plugins`,
  `--scanner/--check/--discoverer`, a contract kit, an example plugin package
  (`examples/zues-exposed-git`), `docs/PLUGINS.md`.
- Scope directive `@activity passive|scan|active`; profile setting `check_rate`;
  `zues --version`.

### Changed
- **A scope allows up to `scan` by default: nuclei (an active check) now needs
  `@activity active` in the scope file.** Without it the scan is refused before anything is
  sent, and the refusal is recorded in the audit trail.
- A check that fails or runs out of time no longer fails the whole scan: the port scan is
  kept and the run is `partial`.
- A finding seen by nuclei and also matched by version keeps the CVE database's CVSS, KEV
  and EPSS (it used to drop them).
- Discovery considers at most `--discover-limit` names (1000), resolves them in parallel and
  drops wildcard-DNS matches.

### Fixed
- Dashboard: an answer arriving late for the page just left (e.g. the overview, when Redis
  is slow) was drawn over the page now shown; each visit now draws into its own element.
- A scanner that reported an incomplete result did not make the run partial (only checks
  did).
- `zues plugins` showed tools installed by `zues tools install` as not ready: it looked on
  PATH only, while the plugins themselves look in ZuesScan's tools directory first.
- The image had no SSH client (authenticated scans could not run in Docker).
- `subfinder -version` wrote a config file into the data volume.
- nmap installed on Windows but not yet on PATH is found.

## [0.1.0] - 2026-11-16

Never published as a release, and still called ReconKit; the state of `main` before the
service work. Command-line
scanner: scope guard, nmap with traceroute, CVE matching (NVD, KEV, EPSS,
priorities), finding lifecycle across runs, evidence and audit trail, HTML / JSON / SARIF
reports, authenticated Debian package checks.

[Unreleased]: https://github.com/B23DCAT011/ZuesScan/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/B23DCAT011/ZuesScan/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/B23DCAT011/ZuesScan/releases/tag/v0.2.0
[0.1.0]: https://github.com/B23DCAT011/ZuesScan/commits/main
