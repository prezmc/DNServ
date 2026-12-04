# Admin API

Everything is under `/api/v1` on port 8080. Browsers use a session cookie
plus the `X-CSRF-Token` header from the sign-in response; scripts use
`Authorization: Bearer dns_…` tokens. New to the API? Start with
[Automating DNServ](automation.md): making a token, then recipes for curl,
Home Assistant and Python.

| | Endpoint |
|---|---|
| First run | `GET /setup`, `POST /setup` `{code, username, password}`, `POST /setup/join` `{code, join_code, host}`, or `POST /setup/restore` (multipart: `file`, `passphrase`, `code`) |
| Sign in | `POST /auth/login`, then `POST /auth/mfa` `{code}` (authenticator or recovery code) |
| Passkeys | Sign in alone: `POST /auth/passkey/begin` then `/finish` `{ticket, credential}`. Instead of the code: `POST /auth/mfa/passkey/begin` then `/finish`. Manage: `GET /auth/passkeys`, `POST /auth/passkeys/begin` `{password, host}` then `/finish` `{ticket, name, credential}`, `PATCH /auth/passkeys/{id}` `{name}`, `DELETE /auth/passkeys/{id}`. Browser sessions only |
| Enroll MFA | `POST /auth/totp/begin` (returns the secret and `otpauth://` URL), `POST /auth/totp/confirm` `{code}` |
| You | `GET /auth/me` (includes your `dashboard` layout), `PUT /auth/dashboard` `{layout}` (card names in order; `-name` hides a card, `name:s\|m\|l\|f` sets its size: small, medium, large or full width; `[]` is the default), `POST /auth/password`, `GET`/`DELETE /auth/sessions` (this server's sessions), `POST /auth/sessions/sign-out-others` (ends your other sessions on every server), `POST /auth/logout`, `POST /auth/recovery-codes` `{password}`, `POST /auth/authenticator/begin` `{password}` then `/confirm` `{code}` |
| Users | `GET`/`POST /users`, `PATCH`/`DELETE /users/{id}`, `POST /users/{id}/password`, `POST /users/{id}/reset-mfa`, `POST /users/{id}/sign-out` (every server). Tokens can list, disable, enable, delete and sign users out, but adding users, changing roles or permissions, setting passwords and resetting 2FA need a signed-in person |
| Tokens | `GET /tokens` (each with `last_used` and `last_addr`, recorded every few minutes while in use), `POST /tokens` `{name, perms, expires_days}`, `PATCH /tokens/{id}` `{name, perms}` (rename or change what it can do; the secret stays the same), `DELETE /tokens/{id}`. Making and editing tokens needs a signed-in person, not a token |
| Settings | `GET`/`PATCH /settings`, `POST /settings/reset` `{fields}`. `cache_size` (1,000 to 5,000,000 answers, upstream.manage) resizes each server's cache at once |
| Local names | `PATCH /settings` `{records: [{name, value, note}]}` (the whole list; `value` is an IP address or another name) |
| Domains with their own DNS servers | `PATCH /settings` `{forward_zones: [{domain, servers, note}]}` (the whole list; each server is an address like `10.0.0.53` or a `udp://`, `tcp://`, `tls://` or `https://` URL) |
| Lists | List addresses set through the API must be `http://` or `https://` (a file path can only come from the config file). `POST /lists/update` (download every list again now), `GET /lists/bundles` (category bundles and their lists) |
| Dashboard HTTPS (admin) | `GET /https` (settings without the key or password, and each server's status); `PUT /https` `{mode: ""\|self_signed\|upload\|files\|npm\|acme, redirect, names, cert_pem, key_pem, cert_file, key_file, npm: {url, email, password, cert_id}, acme: {method: dns_api\|helper\|manual, names, email, staging, directory, dns_host, dns_settings: {VAR: value}, helper}}`; `POST /https/npm/certificates` `{url, email, password}` lists Nginx Proxy Manager's certificates; `GET /https/dns-hosts` lists the DNS hosts and their settings |
| Clear history (admin) | `POST /analytics/clear` `{what: performance\|history}` deletes performance stats, or all query history, on every server |
| Pause filtering | `GET /pause`; `POST /pause` `{minutes, node, schedules}` (`minutes` 0 = until turned back on, up to 24 h; `node` omitted = every server; group schedules keep blocking unless `schedules` is true, which needs `devices.manage`); `DELETE /pause` (everything back on) or `DELETE /pause?node=<id>` |
| Block or allow | `POST /domains` `{domain, action: block\|allow\|clear}`, `GET /domains/check?name=` |
| AdGuard Home import (admin) | `POST /import/adguard/preview` `{url, username, password, insecure}` returns `{id, plan}`; `POST /import/adguard/apply` `{id, sections, exclude}` |
| Devices | `GET`/`POST /devices` `{name, addrs, client_ids, group}`, `PUT`/`DELETE /devices/{id}`. `client_ids` are encrypted DNS IDs (1-63 lower-case letters, digits, hyphens); leave it out on `PUT` to keep them. `GET` also gives `seen_addrs`, other addresses a device recently asked from with its ID |
| Groups | `GET`/`POST /groups` `{name, list_mode: ""\|"choose", lists: [url], add_lists: [{name, url}], household_rules: ""\|"off", rules, services, safe_search, schedules: [{name, days, start, end, block_all, rules, services}], devices}`, `PUT`/`DELETE /groups/{id}`. `GET` also returns `lists` (what a group can pick) and each group's `targeted` custom rules (`$client`). The older `skip_blocklists: true` still works and means no lists and `household_rules: "off"` |
| Recent queries | `GET /queries?client=&search=&result=&before=&limit=` (`client` is an IP or device id; `result` is `blocked`, `allowed`, `failed`, …) |
| Analytics | `GET /analytics/summary`, `/analytics/top?by=domains\|allowed\|blocked\|clients\|lists\|countries` (`allowed` leaves out blocked lookups; `countries` needs location data), `/analytics/performance`, `/analytics/domain?name=`, `/analytics/queries?search=&result=&before=`, `/analytics/export` (CSV), `/analytics/risky`, `/analytics/intel` (sources), `/analytics/alsoon?name=`, `POST /analytics/virustotal?name=` (domains.allowblock); `GET`/`PUT /virustotal` `{key}` (never returned); `PUT /abusech` `{key}` (never returned). `/analytics/queries` and `/analytics/export` also take `risk=low\|medium\|high`. The history views take `range=15m\|1h\|24h\|7d\|30d\|90d` and `client=` (IP or device id), `country=` (two-letter code, with location data on; `/analytics/flow` also takes `group=country`), and merge every node's history |
| Query export (admins) | `GET /export` (target, `token_set`, this server's `stats`); `PUT /export` `{syslog, syslog_proto: udp\|tcp, url, header, token, only: ""\|blocked}` (leave out `token` to keep the saved one, `""` removes it; nothing to send to turns export off); `POST /export/test` with the same body sends one made-up query |
| Settings history | `GET /config/versions`, `GET /config/versions/{id}` (with the changes going back would make), `POST /config/versions/{id}/restore` |
| Backups | `GET /backups`, `POST /backups/passphrase` `{passphrase, password}`, `PUT /backups/schedule` `{every: daily\|weekly\|"", at: "HH:MM", keep, offsite}`, `POST /backups/download`, `GET /backups/files/{local\|offsite\|s3\|smb}/{name}`, `PUT /backups/s3` `{endpoint, region, bucket, prefix, access_key, secret_key, path_style}` (checks the bucket first; empty `secret_key` keeps the saved one; empty `bucket` turns uploads off), `PUT /backups/smb` `{server, share, folder, user, password, domain}` (`server` may hold the whole `\\server\share\folder`; same rules as S3), `POST /backups/{s3\|smb}/upload`, `POST /backups/restore` (multipart: `file`, `passphrase`, `password`) |
| Security and traffic | `GET /analytics/security` (verdict, high-risk domains that got answers and who reached them, threats blocked, risky hours), `POST /analytics/dismiss` `{name, undo}` (domains.allowblock), `GET /analytics/flow?group=company\|category` (traffic map; with `client=` just that device's lookups; `open=<category>` breaks one category into its apps and sites). Take `range=` and `client=` like the other history views |
| Cache and repeating lookups | `GET /analytics/cache` (up to 7 days: cache hits, misses and why they missed: `first`, `short` cache time, `expired`, `early`, `failed`, `unknown`, each with its top domains, plus `fill`: each server's cache right now, `{server, fill: {entries, fresh, usable, max, evicted}}`), `GET /analytics/beacons?limit=` (names devices look up on a steady beat in the last 24 hours, with the devices and their period when you may see the Query log). Take `range=` and `client=` |
| Analyze a lookup | `GET /analytics/analyze?client=&name=&t=&window=` (needs Query log permission): the device's lookups around `t` (unix microseconds; default its latest lookup of `name` in the last day) and up to 4 other times it looked `name` up. Returns `guesses` (`label`, `category`, `confidence` likely/possible, `share`, `seen`, `reasons`, `domains`), `companions` (ads, CDNs, blocked services nearby), `timeline` (lookups within `window` seconds, default 60), `lookups`, `moments`, `period` (if `name` repeats on a beat) |
| Risk scoring | `GET /analytics/scoring` (scoring in force, defaults, presets, sources, name checks), `POST /analytics/scoring/preview` with a scoring (levels now vs proposed over the last 7 days, and what would rise or drop). Save with `PATCH /settings` `{risk_scoring}` (lists.manage); reset with `POST /settings/reset` `{fields: ["risk_scoring"]}` |
| Updates | `GET /updates`, `POST /updates/check`, `POST /updates/install` `{nodes}` (empty: all), `POST /updates/rollback`, `PUT /updates/prefs` `{no_check, auto, auto_hour}` |
| Usage summary | `GET /usage` (`?preview=1` adds the summary as it would be sent now), `PUT /usage` `{send}`; admins only. See [Usage stats](usage-stats.md) |
| Cluster | `GET /cluster`, `POST /cluster/join-codes` `{host}`, `PUT /cluster/nodes/{id}` `{name, never_leader}`, `DELETE /cluster/nodes/{id}`, `POST /cluster/preferred` `{id}`, `POST /cluster/transfer` `{to}`, `POST /cluster/recover` `{password, accept_risk}`, `POST /cluster/join` `{join_code, host, password}` |
| Status and audit | `GET /status` (each list's status includes `changed`, when its owner last changed it, and `changed_from`: `list` header date, `server` Last-Modified, or `seen` when new contents arrived), `GET /audit` |

Permissions: `dashboard.view`, `querylog.view`, `data.export`,
`domains.allowblock`, `rules.edit`, `lists.manage`, `filtering.pause`, `devices.manage`,
`upstream.manage`, `network.manage` (any of these can be given to a power
user), and the admin-only `users.manage`, `cluster.manage`,
`backups.manage`, `audit.view`.

Lost your phone, or the only admin is locked out? See
[Locked out](sign-in.md#locked-out) for recovery codes, admin resets and the
`-reset-mfa` recovery command.

[Back to the README](../README.md)
