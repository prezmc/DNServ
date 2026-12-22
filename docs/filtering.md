# Filtering

## Rule syntax

| Rule | Matches |
|---|---|
| `\|\|ads.example^` | `ads.example` and every subdomain |
| `*.ads.example` | subdomains only, not `ads.example` itself |
| `ads.example` or `0.0.0.0 ads.example` | exactly that name |
| `@@\|\|cdn.example^` | never blocks it or its subdomains |
| `\|\|ad-*.cdn.example^` | `*` matches any text: `ad-1.cdn.example`, `x.ad-eu.cdn.example` |
| `\|piwik.` | names that start with `piwik.` (`\|` is the start of the name, `^` the end) |
| `/^[a-z]{5}-[a-z]{5}\.xyz$/` | a regular expression (Go's RE2 syntax, case-insensitive) over the name |
| `\|\|top^$denyallow=good.top` | `top` and its subdomains, except `good.top` and its subdomains |
| `\|\|ads.example^$badfilter` | switches off `\|\|ads.example^` in every list |
| `\|\|tiktok.com^$client=Kids` | custom rules only: just for the devices in the Kids group (see [Groups](#device-groups)) |

Custom rules beat lists. At the same level, an allow rule beats a block.
`$important` is accepted so AdGuard Home rules can be pasted in, but it
changes nothing: custom rules already beat every list, and an allow rule
beats a block rule even if the block rule is marked important.

**Filtering → Custom rules** shows the rules as a list by default: blocked
and allowed in their own columns, each with what it covers in plain words
("and all its subdomains"), who it's for, and an *Important* tag. A block
rule that an allow rule overrides says so, as does a `$client` name that no
group or device has. Rules can be added, switched between block and allow,
or removed from the list; **Text** shows the raw rules for editing, and
**Save** applies either way. *Which rule wins* explains the order.

Answers are checked too, as in AdGuard Home. A name that is an alias
(CNAME) for a blocked name is blocked, and so is an answer whose IPv4
address has a rule of its own (`||203.0.113.9^` or `203.0.113.9`). A name
you allow keeps its answer whatever it points to. The query log shows the
rule that matched, so a block "by CNAME" shows the alias's rule.
Rules that can't apply to a DNS name are skipped and counted, so the index
never claims to block something it doesn't: cosmetic rules, URL rules with a
path or port, regexes RE2 can't run (lookaheads, backreferences), and
modifiers other than `$important`, `$denyallow` and `$badfilter` (`$dnstype`
and `$dnsrewrite` among them, and `$client` inside lists; your custom rules
can use `$client`).

Wildcard and regex rules are indexed by three letters of the text each one
needs, so a lookup only tries the few whose letters the name contains: the
AdGuard DNS filter and Dandelion Sprout's anti-malware list (about 700 such
rules together) add well under a microsecond per lookup.

## Categories

**Filtering → Blocklists > Categories** adds curated lists for one kind of
blocking in one tick: ads and pop-ups, malware and phishing, scams and fake
shops, smart TV tracking, phone and computer tracking, adult sites, gambling,
piracy, and VPN/proxy bypass. Ticking a category adds its lists to the
blocklist table (press Save to apply); unticking removes them, keeping any
list another ticked category also uses. Categories stack on top of the
protection level, and each list stays an ordinary row you can switch off,
rename or remove. A category shows as ticked while all its lists are present
and on. The setup wizard offers the same categories. Each category's **i**
button lists where its lists come from: who maintains each one, what it
covers, and links to the project and the list. The catalog is
`filter.Bundles` (`GET /api/v1/lists/bundles`). When DNServ replaces a list
in the catalog (as with Perflyst's Smart TV list, which moved from the
AdGuard copy `SmartTV-AGH.txt` to the maintained `SmartTV.txt`), servers
that already had the old address switch to the new one by themselves
(`store.MovedLists`).

## Device groups

A group on the **Devices** page gives some devices their own filtering.
Devices not in a group follow the household settings. In the group editor:

![Group editor with its own blocklists](images/group.png)

- **Blocklists:** *Same as the household*, or *Choose lists for this
  group*. Choosing lets you tick any list in Filtering → Blocklists, including
  ones switched off there: a list that's off for the household but ticked by
  a group is downloaded and used for that group only. Ticking a category
  ticks its lists, and adds any that aren't in the settings yet as rows
  switched off for the household (that needs permission to manage
  blocklists). Choosing no lists at all is fine. Allowlists are chosen the
  same way. Filtering → Blocklists shows which groups use each list.

  ![Blocklists with the Groups column](images/lists-groups.png)
- **Use the household's custom rules and blocked services:** on by default.
  Untick it for, say, a work laptop. With no lists as well, the group's
  devices aren't filtered except by the group's own rules and schedules.
- **Extra rules, blocked services, safe search and schedules** of the group's
  own. A group's allow rules beat everything, even its schedules.

A custom rule can also be for some devices only, with AdGuard Home's
`$client` modifier: a group name, a device name (quoted if it has spaces) or
an address, several separated by `|`. Names ignore case.

```
||tiktok.com^$client=Kids
@@||games.example^$client='Living room TV'|192.168.1.20
```

Such a rule works like one of the named group's own rules (or, for a device
not in a group, like a rule just for it), so it applies even to a group that
doesn't use the household's rules, and a targeted allow beats the lists.
Excluding devices (`$client=~name`) isn't supported. The AdGuard Home import
keeps `$client` rules.

Each list is compiled once into one index that remembers which lists have
each domain, so a group with its own lists costs the same per lookup as the
household: no copy of the lists per group.

## Blocked services and safe search

**Filtering → Blocked services** blocks well-known apps and
sites with one tick each (YouTube, TikTok, Roblox, Discord and about 35
more), for everyone. A group on the Devices page can block more services for
its devices, all the time or only during a schedule (homework time, say).
Each service is a short, hand-checked list of the domains it needs, so
blocking one doesn't take shared Google, Meta or Microsoft domains with it.
An allow rule of your own still wins.

**Top-level domains** are on the same page: tick an ending to block every
name that ends with it, such as all of `.zip`. "Often abused" lists the
endings that host a lot of scams for how much they are used (cheap or free
names). "Country endings" lists every country code (`.ru`, `.cn`); the ones
marked "used worldwide" (`.io`, `.me`, `.tv`, `.co`) are popular far beyond
their country, so blocking one blocks many ordinary sites. "Other endings"
takes any other, including international ones (`.xn--p1ai`). Groups and
schedules can block endings too. Each ending is one rule, so it costs
nothing extra per lookup. It goes by the name only, not where a site is
hosted; to see where answers point, turn on location data (see
[risk scoring](risk-scoring.md#location-data)).

**Safe search** makes Google, Bing and DuckDuckGo show only safe results and
puts YouTube in Restricted Mode (moderate), the way those companies ask
networks to do it: the search site's name is answered as an alias for its
safe-search address. A group can turn it on or off for its devices whatever
the household setting is.

## Stopping devices from bypassing DNServ

Blocking resolver names only goes so far, because a device can still use a
resolver by IP. On your router or firewall:

1. Block outbound TCP and UDP port 853 (DNS over TLS and DNS over QUIC) from every device
   except the DNServ hosts.
2. Redirect (DNAT) outbound port 53 from devices to DNServ, so hard-coded
   `8.8.8.8` still reaches it.

[Back to the README](../README.md)

## What blocked sites show

Under **Filtering → Blocklists**, **Blocked domains answer with** sets what
a blocked name gets:

- **0.0.0.0 / ::** (the default): apps fail at once, the fastest choice.
- **Domain does not exist (NXDOMAIN)** or **Refused**: for apps that
  handle those better.
- **A page that says the site is blocked**: blocked names point at a
  DNServ server, which shows a short page with the site's name, why it is
  blocked (a blocklist, a blocked service, a group's rule or a schedule),
  the device group, and an optional note of yours, such as who to ask.
  Every server shows the page, so give the address of any of them, or a
  floating address.

The page has one big limit: **browsers only show it for sites opened over
plain `http://`.** Almost every site uses HTTPS, and for those the
browser expects the real site's certificate and shows its own security
warning instead. No DNS server can get around that without installing its
own certificate authority on every device, which DNServ doesn't do. Pi-hole
dropped its block page for this reason. The page is still worth having
where people should know a block is on purpose, for example on a school
or office network, or for links and apps that use plain HTTP.

It needs port 80 open to the server. In `docker-compose.yml`, remove the
`#` in front of the `80:80` line and run `docker compose up -d`. If port
80 is already taken on the server, the dashboard says the page isn't
showing, and blocked names still fail at once. The listen address is
`http.block_page_listen` (`DNSERV_BLOCK_PAGE_LISTEN`, default `:80`).
