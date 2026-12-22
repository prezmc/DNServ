# Features

Everything DNServ does today, in more detail than the README.

- **Three ways to resolve** (`upstream.mode` or `DNSERV_UPSTREAM_MODE`):

  | Mode | How | ISP sees your lookups | You trust |
  |---|---|---|---|
  | `forward` (default) | DNS over HTTPS/TLS to Cloudflare or your choice | No | That resolver |
  | `recursive` | Bundled Unbound walks from the root servers, validating DNSSEC | Yes (queries to domain servers are unencrypted), but can't fake answers | Nobody but the DNS hierarchy |
  | `tunnel` | Recursive, with every query leaving through a WireGuard VPN | No | The VPN only sees encrypted traffic |

  Recursive mode uses Unbound's hardening: DNSSEC validation, QNAME
  minimisation, randomized query case (0x20), aggressive NSEC, DNS rebinding
  protection, no EDNS Client Subnet. Unbound runs as a supervised child
  process on loopback and is restarted if it exits.
- **DNSSEC checks in forward mode** (off by default; `upstream.dnssec`,
  `DNSERV_UPSTREAM_DNSSEC`, or the checkbox under Network → Upstream &
  cache). Forwarding servers like Cloudflare and Quad9 already validate
  DNSSEC; this checks the signatures again on the DNServ node, so a forged
  answer is refused (SERVFAIL) even if an upstream server, or something on
  the way to it, can't be trusted. A second bundled Unbound runs as a
  validating forwarder on loopback (`recursive.port` + 1) and sends its
  queries through a small loopback bridge (`recursive.port` + 2) to your
  upstream servers, so they still leave over DoH, DoT or DoQ, with the
  same failover. Answers that check out carry the AD flag. Cost: one
  loopback hop and Unbound's checks on lookups that miss DNServ's cache;
  cached answers are unaffected. Reverse lookups for private addresses
  and `home.arpa` are passed on unchecked, and domains forwarded to their
  own servers (Local names) skip the check, so home network names keep
  working. Other private names your upstream answers for (a router's
  `.lan`, say) fail the check because the public DNS says they don't
  exist: add those domains under Domains with their own DNS servers.
- **Encrypted DNS for your devices.** DNS over TLS on port 853 (TCP), DNS
  over QUIC on port 853 (UDP, RFC 9250) and DNS over HTTPS on 443
  (`/dns-query`), alongside plain DNS on 53. DNS over QUIC keeps one
  connection per device and sends each lookup on its own stream, so a
  lost packet holds up only that lookup. Uses your
  certificate, or a self-signed one generated on first start (fine for
  testing; Android Private DNS and most browsers need a trusted
  certificate).
- **Bypass protection.** Answers Firefox's `use-application-dns.net` canary
  so it doesn't switch to its own DoH, and answers `_dns.resolver.arpa`
  (RFC 9462) itself, so phones and computers aren't pointed at the
  upstream's encrypted servers. With `block_bypass` on, also blocks
  well-known public DoH resolvers and iCloud Private Relay.
- **Encrypted upstreams by default.** DNS over HTTPS to Cloudflare
  (`1.1.1.1`), with DNS over TLS as a fallback. DNS over QUIC upstreams
  (`quic://dns.adguard-dns.com`) and plain UDP/TCP upstreams are also
  supported; a QUIC upstream keeps its connection open, so after the
  first lookup there's no handshake at all. With several servers, choose how they are used under
  Network → Upstream & cache: fastest first (the default; the others are timed in
  the background now and then so a server that was slow once can win
  again), in order, round robin, or all at once with the first answer
  used. A server that fails is skipped for 30 seconds. Except in "all at
  once", a server that is much slower than usual to answer (four times its
  usual time, between 60 and 750 ms) gets company: the next one is asked
  too and the first answer wins, so a lost packet costs a fraction of a
  second rather than the whole timeout.
- **Fast cache.** Sharded in-memory cache with prefetch of popular entries
  before they expire, serve-stale when upstream is down (RFC 8767), and
  persistence: the cache is saved to disk every 10 minutes and first thing
  at shutdown, and reloaded on start.
- **Blocklists and custom rules.** Hosts files, plain domain lists and AdBlock
  syntax (`||domain^`, `@@||domain^`, `*.domain`, wildcards, regex,
  `$denyallow`, `$badfilter`). Lists download on a
  schedule and are cached on disk, so a restart works offline. A refresh
  builds a new index off to the side and swaps it in without pausing DNS.
- **Private by default.** Local names (`.lan`, `.local`, `.home.arpa`,
  single-label names) and reverse lookups of private addresses never leave
  your network. Client subnet information is never sent upstream.
- **Safe by default.** Only private networks may query unless you configure
  `allowed_nets`, so a node can't become an open resolver by accident.
  Optional per-client rate limit.
- **Weekly usage summary, on by default, easy to turn off.** The setup
  wizard shows it already picked; choose No thanks to turn it off, or turn
  it off any time under System → General → Weekly usage summary, where you
  can also see exactly what would be sent. Nothing goes out in a new
  install's first day, and older installs keep the choice they made. If on, the leading server sends one short anonymous
  summary a week (version, server count, rough ranges of devices and
  lookups, answer speed, which features are on), never a domain, address
  or name, with no ID linking one week to the next. `DNSERV_USAGE_REPORT=off`
  stops a server sending whatever the admin chose. Totals are public at
  [dnserv.dev/stats.html](https://dnserv.dev/stats.html). See
  [Usage stats](usage-stats.md).
- **Observable.** `/healthz`, `/readyz` and Prometheus `/metrics` (queries by
  outcome, latency histograms, cache and upstream stats).
- **Send queries to your log system.** System → General → **Send queries
  to your log system** sends a copy of every query (or only blocked ones)
  to a syslog server (RFC 5424 over UDP, TCP or TLS on 6514, the query as JSON,
  blocked lookups at notice) and/or a web address that takes JSON lines by POST
  every couple of seconds (Vector, Fluent Bit, Logstash, Graylog, Splunk,
  Loki through an agent), with an optional header and token. Use `https://` and TLS syslog when the
  receiver is on another machine: the page warns when the target isn't
  encrypted, and certificates are always checked. Each server
  sends its own queries; each line has the time, node, client (and its
  encrypted DNS ID as `client_id`, when it sent one), name, type, result,
  rcode, answer time, rule, list and upstream. **Send a test**
  checks the settings before saving. Queries are queued and sent in the
  background: if the receiver is slow or down they're counted and dropped,
  never waited on, and the card shows what was sent, dropped or failed.
  Admins only, since it sends who looked up what off the server. Shared
  by every server; the token is never shown again and isn't in settings
  history or backups.
- **Accounts with mandatory two-factor sign-in.** Admins, power users (an
  admin picks what each one may change) and viewers. Every account must set
  up an authenticator app before it can do anything, and gets ten one-time
  recovery codes. Once that's done, add **passkeys** on your account page
  to sign in with Face ID, Touch ID, Windows Hello or a device PIN instead
  of the 6-digit code (needs the dashboard on HTTPS at a name, not an IP;
  one per server; see [Signing in](sign-in.md#passkeys)). Passwords are hashed with Argon2id; failed sign-ins are
  throttled; sessions end on password change, MFA reset or disable.
- **Single sign-on** with Google, Microsoft Entra ID, Authentik, Keycloak,
  Okta or any OpenID Connect provider, alongside passwords. Users are
  matched by verified email or provider username and then linked by
  account ID. New people from chosen email domains can be added as
  viewers. DNServ's own second step stays on unless you trust the
  provider's. See [Signing in](sign-in.md#single-sign-on-google-microsoft-authentik-and-others).
- **One-click updates.** The **Updates** page says when a new version is
  out and what changed, and **Install update** updates every server one
  at a time (witness first, the leading server last), stopping if one
  doesn't come back healthy. A backup is made before every update, and
  **Roll back** puts the previous version back. Choose **Releases**
  (numbered versions, the default) or **Every change**, and optionally
  install updates automatically at a set hour. A small updater container
  in the compose file does the work; see [Updates](updates.md).

  ![Updates page](images/updates.png)
- **Backups wherever you keep them.** Encrypted backups on a schedule,
  kept on each server and copied to a mounted folder, a network share
  over SMB (nothing to mount) or S3-compatible storage (Amazon S3,
  Backblaze B2, Cloudflare R2, Wasabi, MinIO). See [Backups](backups.md).
- **Dashboard HTTPS.** Off by default; turn it on under Settings and the
  dashboard is at `https://<name>/` on port 443. Built-in Let's Encrypt
  gets one free certificate for every server, checked through your DNS
  host (pick it from a short list of popular hosts and paste a token, or
  any of about 190 others), so nothing needs to be open to the internet.
  See [Dashboard HTTPS](https.md).
- **Settings change live.** Upstream mode, servers, tunnel, allowed
  networks, lists and rules saved through the API apply without a restart,
  and every change is in the audit log with who made it and what it was
  before.
- **API tokens** for scripts and home automation, limited to the
  permissions you pick. Each shows when and from where it was last used,
  and you can rename it or change its permissions without replacing it.
  See [Automating DNServ](automation.md).
- **Block page** (optional): blocked names can point at a page that says
  why the site is blocked, with your own note. Plain HTTP only, since
  browsers show their own certificate warning for HTTPS sites. See
  [Filtering](filtering.md#what-blocked-sites-show).
- **Pause filtering** from the Dashboard for 1, 5, 15 or 30 minutes, an
  hour, or until you turn it back on, on every server at once or just one.
  A banner counts down and turns it back on in one click. The pause goes
  through the cluster like any change, so every node obeys it; it's in the
  audit log but not in settings history or backups. Group schedules that
  are running (bedtime, blocked services during homework) keep blocking
  during a pause, so a pause can't be used to get round them; people who
  can manage devices and groups can tick "Pause group schedules too".
  Admins, power users
  with "Manage blocklists" or "Pause filtering", and viewers given "Pause
  filtering" can use it.
- **Devices and recent queries.** See every device using DNServ, name
  them, and browse its most recent queries (kept in memory) with one-click
  Block or Allow. "Check a domain" says whether a name is blocked and by
  which rule and list. Give DNServ your router's address (`local_dns`) and
  it shows the names your router knows and answers local names such as
  `printer.lan` through it.
- **Devices that change address.** A phone with a private Wi-Fi address,
  a laptop whose lease changes, or a device on mobile data (with
  `allowed_nets` letting it in) keeps its group if it has an **encrypted
  DNS ID**: set one in the device's dialog (say `kids-ipad`) and point the
  device at its own address, `https://<server>/dns-query/kids-ipad` (DNS
  over HTTPS: iPhone and Mac configuration profiles, browsers, Windows),
  or `kids-ipad.<server name>` for DNS over TLS or DNS over QUIC (needs a certificate that
  covers that name, such as a wildcard). The device's group, schedules and
  `$client=` rules then follow the ID, whatever address it asks from; a
  device can have only IDs and no fixed address. The one exception: from
  an address that belongs to a *different* device, that device's own
  group applies, so a child's tablet can't borrow a parent's ID to get
  the parent's filtering. The Query log names the
  device by its ID and lists its lookups from any address, the Devices
  page counts them together.
  AdGuard Home ClientIDs come across in the importer.
- **Devices by hardware address.** Optional, under Devices & groups: a
  small helper next to DNServ reads the server's neighbor (ARP) table, so
  devices on the same network keep their name, group and history when
  DHCP gives them a new IP address. See [devices.md](devices.md).
- **Analytics and query history.** Each node keeps its own query history
  in SQLite (`/data/history.db`): every query for 30 days and hourly
  totals for 90 by default (System → General → Query history, admins only; 0
  keeps none). **Analytics** shows queries over time, blocked share,
  cache hits, response time, top domains, top blocked domains with what
  caught them, and the busiest devices, for the last hour up to 90 days,
  for everyone or one device. Click a domain for its chart, which devices
  asked and one-click Block, Allow or Undo. The **Query log** searches
  every node's history (several words match in any order), pages back in
  time and exports CSV. With several nodes, the dashboard asks each one
  and merges the answers; there is no central database, and a node that
  is down is named as missing. Writing history never slows DNS answers:
  queries are queued and written in batches, and if the disk can't keep
  up they are counted and dropped rather than waited on. People with only
  `dashboard.view` see totals and top domains; devices, the query log and
  exports need `querylog.view` (and `data.export`).
- **A Query log that holds still.** The newest lookups stream in at the
  top while the log is live. **Pause** stops it (the pill beside it says
  Live or Paused) and **Resume** starts it again. It also holds still on
  its own while you read: with the mouse over the list, the page scrolled
  down into it, text selected, a row focused with the keyboard, or just
  after Block or Allow so the note stays put. While it is held, new
  lookups are counted and a pill at the top says "12 new queries"; click
  it to show them.

  ![Query log, paused, with new queries waiting](images/query-log-paused.png)
- **Find any device.** The Devices page search box matches names,
  hostnames, addresses and groups, and forgives typing: letters in order
  ("lvrm" finds "Living room TV") and small typos ("livng") both work.
  The traffic map's device search works the same way.
- **Performance.** The **Performance** page shows how quickly DNServ
  answers: median, 95th and 99th percentile response times, how long
  lookups the cache couldn't answer took, cache hit rate and SERVFAILs,
  over time and by record type, plus each upstream server's speed,
  timeouts and errors (per node, since each has its own path out), the
  slowest domains to look up and each device's cache hits. It flags
  anything unusual against the 7 days before (or the typical bucket for
  longer periods): slow lookups, failure surges, upstream servers timing
  out or slowing down, query surges and cache hit drops. The Dashboard's
  **Response times, last hour** card shows the median and 95% of every
  answer, the median of lookups the cache couldn't answer, and the cache
  share, with a line giving those lookups' median, 95% and average (a
  few slow ones pull the average well above the median). Times too small
  to measure show as "under 0.1 ms". The card also names any warnings, and the **Top blocking lists**
  (Dashboard and Analytics) say which lists block the most. Response
  times come from what each node already measures; they are rolled up
  into 5-minute slots with latency histograms by the history writer, so
  percentiles merge exactly across nodes and nothing is added to the
  query path. Kept as long as the hourly totals. On first start after
  updating, response times are rebuilt from the existing query history.
  Admins can clear the performance stats (Performance page) or all query
  history (System → General → Query history) on every server.
- **Arrange the Dashboard.** **Arrange** lets each user drag the cards
  into their own order (or use the arrow buttons), set each card's size
  (small, medium, large or full width, so cards can sit side by side), or
  hide it. The layout is saved with the account, so it follows the user
  to any browser; **Back to default** undoes it. Cards that refresh keep
  the page still: what you're looking at doesn't move when a card above
  it grows or shrinks.
- **Phones, foldables and tablets.** Card widths follow the space the
  dashboard has: one column on a phone, small cards in pairs on a
  foldable opened out (iPhone Duo) or a phone on its side, halves on a
  tablet held upright (iPad Pro 11"), and the full wide layout on larger
  tablets. Upright tablets and opened foldables get the menu as a top bar.
  The dashboard also installs as a home screen app on iPhone, iPad and
  Android, full screen and clear of the camera and home bar (see
  [sign-in](sign-in.md#on-your-phone-or-tablets-home-screen)).
- **Dashboard numbers.** Top domains lists only lookups that got answers
  (blocked ones are in Top blocked). The cache hit rate counts only
  allowed lookups that could come from the cache (not blocked ones or
  local names), and its hover text gives the share of all queries.
  Queries over time splits each bar into allowed from the cache, allowed
  and looked up, and blocked. The Devices card shows the busiest devices
  over the period, or the most active in the last 15 minutes.
- **Why lookups miss the cache.** The Performance page breaks cache misses
  down by reason: the first lookup of a name, a very short cache time set
  by the site (under a minute), a cache time that ran out, asked again
  while it should still have been cached, or a failed lookup. Each reason
  lists the domains behind it. Worked out from the query history (which
  now keeps each answer's cache time) when the page is opened. Below it,
  **How full the cache is** shows each server's cache: answers held out of
  its size, how many are fresh or kept for when upstream is down, and
  whether answers still good had to be pushed out for room. The size is a
  setting (Network → Upstream & cache → Cache) that applies without a restart. Each server
  also shows how many answers it reloaded from disk at start and when it
  last saved.
- **Repeating lookups.** A Dashboard card lists names a device asks for on
  a steady beat (every 30 seconds, every 5 minutes), as analytics,
  telemetry and trackers do. Hovering a row shows the devices and their
  beat; Block and Allow act on the name.
- **When a list last changed.** The Lists page shows when each list was
  downloaded and when its owner last changed it (from the list's own
  header date, the server's Last-Modified, the first download with new
  contents, or for lists hosted on GitHub the last commit to the file, so a
  header that was never updated doesn't make a list look abandoned), and flags lists that haven't changed in six months.
- **Traffic map.** A Dashboard card draws every lookup as a flow: the
  busiest devices, the DNS server that answered, how it was answered (cache,
  each upstream server, blocked, local names) and the services the lookups
  were for, grouped **By company** (AdGuard's companies database, else the
  site's own domain) or **By category**: what people use them for, such as
  social media, streaming, gaming, shopping, news, messaging, work and
  email, OS and cloud services, smart home and TV, CDNs, ads and tracking
  and network lookups. Categories come from DNServ's own table of popular
  apps and sites (including the blocked services catalog), then from the
  companies database's tracker types and owners; anything else is Other.
  Clicking a category breaks it out into its busiest apps and sites
  (Netflix, YouTube, Spotify…), and **All categories** folds it back. The
  browser remembers which grouping you picked. Switches hide internet, internal or blocked
  lookups; hovering shows counts and shares; clicking a device, an answer
  or a service opens the matching Query log. Clicking a device redraws
  the map with only that device's lookups (the servers that answered them,
  how, and what they were for) and opens its profile: when it is busy,
  the kinds of service and companies it uses, its busiest and most
  blocked sites, risky lookups and anything it looks up on a steady beat.
  **All devices** goes back. The map shows only the busiest ten devices,
  so a search box above it finds any device by name or address (letters
  in order, so "lvrm" finds "Living room TV"). The map also has its own
  page, **Traffic map** in the menu, whose address follows the picked
  device (`#/traffic?device=…`) so it can be bookmarked; each row on the
  Devices page has a **Traffic map** link to it. Each server works out its part
  from its own history when the card is opened, so DNS answers never wait
  for it. History records which upstream server answered each lookup
  (older history shows as "Upstream").

  ![Traffic map grouped by category](images/traffic-map-categories.png)

  ![Streaming opened into its apps and sites](images/traffic-map-category-open.png)

  ![One device's traffic and profile](images/traffic-map-device-page.png)
- **Risk scores and domain types.** Analytics marks risky domains (0-100)
  from public threat feeds (URLhaus and ThreatFox from abuse.ch, Phishing
  Army, HaGeZi's Threat Intelligence Feeds) plus a few signs in the name
  itself (machine-generated look, often-abused top-level domains,
  look-alike characters), and says what each domain is and who runs it
  (Advertising · Google) from AdGuard's companies database (CC BY-SA
  4.0). A **Risky domains** list sits at the top of Analytics, and the
  domain detail and Query log show scores and reasons. Scores never block
  anything. Turn the feeds off, or list trusted domains, under Settings →
  Risk scoring. URLhaus and ThreatFox need a free abuse.ch Auth-Key
  (from [auth.abuse.ch](https://auth.abuse.ch/), non-commercial use),
  entered under System → Risk scoring → abuse.ch key; it is shared with your other
  servers, never shown again and not part of backups. Each node downloads the sources itself, keeps them in
  `/data/threat` and refreshes them twice a day (about 30 MB of memory).
  History also keeps each answer's addresses and aliases (about 33 MB a
  day per 100,000 queries), so a harmless-looking name that answers with a
  known botnet server (Feodo Tracker, Spamhaus DROP) or points to a risky
  name is marked too. These checks run in the history writer, never on
  the DNS path.
- **Security overview.** The Dashboard opens with a verdict for the period:
  "All clear: nothing risky got through", or how many high-risk domains
  devices got answers for, who reached them, and how many threats were
  blocked anyway. **Needs attention** lists each one with its reasons, the
  devices (each opens its Query log) and when, with **Block**, **Trust**
  (a false alarm: never mark it again) and **Dismiss** (hidden until a
  device reaches it again; shared by every server, not in settings history
  or backups). The queries chart marks the hours when something risky got
  through, and a domain's details say when it was checked and nothing was
  found. Missing feeds (no abuse.ch key, a failed download) are named.
  The Query log filters by risk (low and above, medium and above, high
  only), for one device or all, and shows low-risk badges too; the CSV
  export follows the filter.
- **Device reports.** Activity → Device reports. Off until an admin
  ticks **Weekly** (Monday to Sunday) and/or **Monthly**. Soon after each
  period ends, every server adds up what each device did from the hourly
  history (asking the other servers for theirs) and saves the report in
  `data_dir/reports` (the last 26 weekly and 24 monthly), so a report
  survives losing a server. It is made in the background, never while
  answering lookups. Per device: lookups a day against its usual, days
  active, time of day, each day, what it is used for (traffic map
  categories), top apps and sites, most blocked, risky lookups and new
  sites. **Worth a look** flags: risky domains that got answers (High risk
  makes it **Needs a look**), apps blocked for the device under Blocked
  services that it kept trying (100+ tries), and being at least twice as
  busy as usual; notes cover risky domains that were all blocked, one
  unusually busy day, most lookups overnight, mostly blocked, a new device
  and new sites. "Usual" and "new" need a week of history before the
  period. **This week so far** / **This month so far** add up the current
  period without saving it; **Print** prints or saves a PDF. Admins can
  **Run again** a saved report (it is added up again from the history and
  saved on every server, unless the history no longer covers the whole
  period), **Delete** one or **Delete all reports** (on every server; a
  deleted period isn't made again on its own), and **Make last week's /
  last month's report now**. Reports need
  the Query log permission to read, and go with the history when an admin
  clears it.
- **How scores work, and tuning.** System → Risk scoring → **How risk
  scores work** explains the scoring from the numbers in force: the risk
  levels, how points add up, each list's points and entries, the answer
  checks and the name checks. Each domain's details show its own
  arithmetic. **Tune scoring** starts from a preset (Balanced, Sensitive,
  Quieter) and lets you change every number: where Medium and High
  start, each list's points (0 ignores a list), what further lists add,
  each name check and their caps. Before saving it shows what would
  change on the domains seen in the last 7 days. The scoring is a
  setting like any other: shared by every server, in settings history and
  backups, and resettable. In a config file it's `analytics.risk_scoring`.
- **Also on, and VirusTotal.** A domain's details list every enabled list
  with a rule for it ("on your lists"), read from the saved list files
  only when you open it, so it costs no memory. Add your own free
  VirusTotal API key under System → Risk scoring → VirusTotal to get a **Check on
  VirusTotal** button: only the domain you click is sent, at most 4 a
  minute, and results are kept for a day. The key is shared with your
  other nodes, never shown again, and not part of backups.
- **Local names.** Give names to things on your network under **Local
  names**: `nas.home → 192.168.1.20`, an alias like `files.home → nas.home`
  (or to an outside name), or a wildcard like `*.lab.home`. Every node
  answers them, ahead of blocklists, the router and the internet, and
  reverse lookups of their addresses return the name. They're kept with the
  settings, so they're in settings history and backups. In a config file
  they're `dns.records: [{name, value, note}]`.
- **Domains with their own DNS servers.** Under **Local names → Domains
  with their own DNS servers**, send a domain and everything below it to
  the servers that know it: a work network over VPN
  (`corp.example → 10.0.0.53`), a lab, or the reverse lookups of a
  network (`10.in-addr.arpa`). Servers are tried in order and can be
  plain addresses or encrypted (`tls://`, `https://`). Lookups for the
  domain skip the usual upstream and the router, even for names such as
  `.corp` or private reverse lookups that would otherwise stay local, and
  they're still filtered and cached. Checking a name costs a few map
  lookups, and nothing when no domains are set. Shared by every server, in
  settings history and backups; in a config file it's
  `dns.forward_zones: [{domain, servers, note}]`.
- **Groups with their own lists and schedules.** Put devices in a group
  (say, Kids) to give them their own blocklists and categories (including
  lists switched off for everyone else), extra rules, blocked services and
  safe search, to drop the household's custom rules, or to add schedules: pause the internet at bedtime, or block a few sites during
  homework time. Windows that end before they start run overnight. Allow
  rules in a group beat everything, so a school site keeps working at
  bedtime. Schedules follow the time zone set in Settings. Custom rules
  can name a group, device or address with `$client=`
  ([Filtering](filtering.md#device-groups)).

[Back to the README](../README.md)
