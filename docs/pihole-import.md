# Moving from Pi-hole

Admins can bring a Pi-hole setup across from **Backups & restore →
Import settings → Pi-hole** (also offered at the end of the setup wizard).
There are two ways, and both end in the same preview and import:

- **Upload a Teleporter file** (Pi-hole 5 and 6). In Pi-hole, open
  Settings → Teleporter and press Export (Backup on Pi-hole 5), then choose
  the file it downloads. This works even if Pi-hole is already switched
  off. The file is read in memory and not kept. Only the lists, domains,
  groups, clients and DNS/DHCP settings are read; password hashes and
  everything else in it are ignored.
- **Connect to Pi-hole** (Pi-hole 6, while it's running). Enter its
  dashboard address and its password, or an app password (Pi-hole:
  Settings → Web interface / API), which needs no two-factor code. DNServ
  signs in to Pi-hole's API, reads, and signs out again. It never changes
  anything in Pi-hole: the only requests it sends are reads plus the
  sign-in and sign-out, and a test checks that. The password is used once
  and not saved.

You then see, section by section, what would be added, what DNServ
already has, and what can't move and why, and tick what to import.
Running it again adds only what's missing.

| Pi-hole | Becomes in DNServ |
|---|---|
| Lists (block and allow) in the Default group | Lists, added next to yours, with the same on/off state |
| Lists used only by other groups | Lists, turned off for everyone, chosen by those groups |
| Exact allowed and blocked domains | Custom rules (`example.com`, `@@example.com`) for that name only |
| Wildcard domains (`(\.|^)example\.com$`) | `\|\|example.com^` rules |
| Other regex domains | `/regex/` rules (RE2, so no look-arounds or back-references) |
| Clients with a comment (by IP address) | Device names |
| Clients in groups other than just Default | A DNServ group per set of Pi-hole groups, with their lists and domains, holding those devices |
| Local DNS records and CNAME records | Local names |
| Upstream DNS servers | Upstream. Off to start with if any are unencrypted or you've already picked one; a resolver on the Pi-hole itself (such as Unbound on `127.0.0.1#5335`) is left out |
| Conditional forwarding | Router for device names |
| Blocking mode | How blocked names are answered |
| DHCP static leases with a name | Device names |

Not moved, and listed as such in the preview: regexes with Pi-hole's own
options (`;querytype=`, `;invert`, `;reply=`), clients known by hostname or
network interface, address ranges, extra dnsmasq lines, DHCP serving and
query history. If Pi-hole hands out addresses, turn DHCP back on in your
router before switching Pi-hole off.

## Safety

- An uploaded Teleporter file is untrusted: at most 32 MB, each file in
  it at most 64 MB unpacked, only named entries are read (no paths are
  written to disk), Pi-hole 6's settings database is opened read-only from
  a private temporary copy with SQLite's defenses on, and a damaged file
  is refused with a message. Tests feed it junk, damaged and oversized
  files.
- Nothing is saved until you press **Import selected**, and then every
  change is checked first: if any part would be refused, nothing is saved.
- One import at a time, and at most 48 changes per run, so the version
  from before the import stays in settings history. **Undo this import**
  (shown after importing) puts settings, devices and groups back in one
  step; Backups & restore → Settings history does the same later.
- One run adds at most 10,000 custom rules. Bigger collections belong in a
  blocklist.
- Changes go through the same replicated commands as editing by hand, so
  every server in a cluster gets them.

[Back to the README](../README.md)
