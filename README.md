[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Z7K12DKGOO)

# country_allow — aaPanel plugin (allow only selected countries)

Third-party aaPanel plugin (version 1.4). Import via **App Store → /softs/third → Import plugins**.
After install it adds a **Country allow: N** tab to **Security → Firewall** (after *Area rules*)
with its own management UI.

**Setting** in `/softs/third` opens a diagnostics popup (`index.html`, served via
`plugin/getConfigHtml`): health checks, **Fix issues** (re-apply UI patch, rebuild rules, refresh
lists, recreate systemd/cron, normalize config, fix permissions) and a button that opens
`/security/firewall?action=firewall-country-allow`.

## Features

- Enforcement: `ipset in_bt_country_allow` (IPv4) + `in_bt_country_allow6` (IPv6) and chains
  `IN_BT_Country_Allow` on `iptables` / `ip6tables` (hooked at `INPUT` position 1) — allow selected
  countries, drop everything else.
- **Port policy**: each rule has a port or range (`25`, `8000-8100`), a protocol (`tcp`, `udp`,
  `tcp + udp`), an access mode (`all` = any country, `countries` = selected countries only) and a
  comment. `default_access` controls ports without a rule (`countries` by default, or `all`).
- Always-allow extras: **Custom allowlist** (IP/CIDR + comment) and **Dynamic DNS** (hostnames
  resolved every N minutes, default 5; old IP replaced on change, kept on failure).
- IP lists: [ipdeny.com](https://www.ipdeny.com/ipblocks/data/aggregated/) aggregated zones, IPv4
  and IPv6, updated daily.
  - IPv4: `https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone`
  - IPv6: `https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone`
- Cloudflare IPs: optional `https://www.cloudflare.com/ips-v4` / `ips-v6` (IPv4 and/or IPv6).
- Country names: [ipinfo.io/countries](https://ipinfo.io/countries) (cached 7 days, fallback ipdeny).
- Safety: loopback / ESTABLISHED / private ranges / whitelist always allowed; the current admin IP
  is added to the ipset at apply time; rules auto-rollback after 120s unless confirmed.
- Persistence: names match aaPanel's `BT-FirewallServices` save/restore (`IN_BT*` chain, `*_bt_*`
  ipset) + `country-allow.service` (systemd) + daily refresh cron `/etc/cron.d/country-allow`.

## Mail server (recommended port policy)

Use **Apply mail server preset** in the Port policy card, or add the rules manually:

| Port | Protocol | Access | Purpose |
|---|---|---|---|
| 25 | TCP | All countries | Inbound mail from remote MTAs (MX) |
| 80 | TCP | All countries | ACME HTTP-01 (only if not using DNS-01) |
| 443 | TCP | Selected countries | Webmail / HTTPS |
| 465 | TCP | Selected countries | SMTPS submission |
| 587 | TCP | Selected countries | SMTP submission |
| 993 | TCP | Selected countries | IMAPS |
| 995 | TCP | Selected countries | POP3S |

Notes:
- Outbound mail is OUTPUT traffic and is not affected by INPUT rules; ESTABLISHED,RELATED is allowed.
- If 443 is restricted, MTA-STS, autodiscover and autoconfig are unreachable from other countries.
- Behind a Cloudflare proxy, enable Cloudflare IP ranges or the country check sees Cloudflare.
- Add 143/tcp, 110/tcp and 4190/tcp if your clients use them; HTTP/3 needs UDP 443; DNS hosting
  needs 53/udp and 53/tcp.
- If inbound mail goes through a relay, restrict 25/tcp to the relay IPs instead of opening it.
- Protect port 25 with Postfix rate limiting, SPF/DKIM/DMARC and PTR records; never run an open relay.
- IPv6 uses the same port policy (ip6tables chain `IN_BT_Country_Allow`).

## Install

**Option A — Import plugins (recommended)**

1. Build the package: `bash build.sh` → `dist/country_allow-1.4.zip`
2. aaPanel → App Store → `/softs/third` → **Import plugins** → upload `country_allow-1.4.zip` → Confirm
3. Open **Security → Firewall → Country allow**

**Option B — manual**

```bash
cd country-allow/country_allow
bash install.sh
```

Then in the tab: select countries → choose IPv4 / IPv6 / Cloudflare IPs → **Save** → **Enable** →
**Confirm** within 120s.

## Files

```
country-allow/
├── build.sh                   # builds dist/country_allow-<ver>.zip (import package)
├── CHANGELOG.md               # version history (1.0 – 1.4)
├── dist/country_allow-1.4.zip # upload this in /softs/third -> Import plugins
├── country_allow/
│   ├── info.json              # plugin metadata
│   ├── index.html             # /softs/third -> Setting popup (diagnostics + fix + open settings)
│   ├── templates/index.html   # firewall tab UI rendered at /country_allow/index.html (iframe)
│   ├── country_allow_main.py  # backend (ipset/iptables v4+v6, ipdeny + Cloudflare, port policy, config, diagnose/fix)
│   ├── country_allow_cli.py   # CLI for systemd/cron (apply / refresh / ddns / status)
│   ├── install.sh             # install + patch panel UI (accepts `install` arg from panel)
│   ├── repair.sh              # re-apply UI patch (run after panel update)
│   ├── uninstall.sh           # remove rules + UI patch + files
│   └── icon.png
└── README.md
```

## How the tab is added

The firewall page has no plugin hook, so `install.sh` patches panel files (with `.bak.country_allow.<ts>` backups):

- `BTPanel/static/vite/js/view-security.js` — inserts a 5th tab entry after the `area` tab
  (label `Country allow: N` with a reactive getter: initial count from `get_status`, live updates
  from the iframe via `postMessage`; component = iframe to `/country_allow/index.html`; plain
  component object, NOT `defineComponent` because the firewall `setup()` has a local `let v`
  declared later) and extends the `query.action` watcher with `firewall-country-allow`
- cache-bust chain: `index_new.html` (`index.js?v=`, `app.js?v=`) → `index.js` → `app.js`
  (`view-security.js?v=`) → all vite js chunks — static files are served with
  `Cache-Control: max-age=86400`, so every URL in the module graph must change
- `BTPanel/static/vite/js/app.js` / `app-legacy.js` — clicking the pinned **Country Allow** tile on
  the home page (or Software list) navigates directly to
  `/security/firewall?action=firewall-country-allow`; the `/softs/third` **Setting** button still
  opens the diagnostics popup
- `BTPanel/templates/default/firewall.html` — adds the 5th sub-tab for the legacy `/v2/firewall` page

After a panel update run `bash /www/server/panel/plugin/country_allow/repair.sh` to re-apply.
If the tab doesn't appear after patching, restart the panel (`/etc/init.d/bt restart`) so the
Jinja template cache picks up the new `index_new.html`, then **hard reload the browser** so the
updated JS/CSS is loaded:

- Windows / Linux: `Ctrl + Shift + R` (or `Ctrl + F5`)
- macOS: `Cmd + Shift + R`
- Or open DevTools → Network → check **Disable cache** and reload
- Or clear the panel site's cached files (browser settings → site data)

API: the UI calls `/country_allow/<method>.json` (stype `json`); `/country_allow/index.html`
(stype `html`) is the iframe page (no CSRF header needed, token embedded via `templates/index.html`).

## Security / input validation

- Country codes: `^[A-Z]{2}$` only (validated before any URL, file path or shell command)
- IP/CIDR: parsed with `ipaddress` (`strict=False`), family checked per version; anything else rejected
- Hostnames (DDNS): strict regex (including punycode TLDs), lowercase, max 253 chars, must contain a dot, no IP literals
- Port rules: port/range digits only (`1-65535`, start <= end), protocol `tcp|udp|both`,
  access `all|countries`, deduplicated by `(port, proto)`, max 200 rules
- Comments: control chars stripped, max 200 chars; log lines sanitized (no newline injection)
- Limits: countries 250, allow entries 1000, DDNS 200, port rules 200, interval 1–1440 min,
  list input 64 KB, zone entries 200k, HTTP body 8 MB
- Config is normalized on every load; mutations + rule application are serialized with a lock
- Data files written atomically with `0600` (dir `0700`); HTTPS only, TLS-verify fallback is logged
- UI renders all server values with `textContent` / DOM nodes (no `innerHTML`)

## Data / config

- `/www/server/panel/data/country_allow/config.json` — `{enabled, countries, whitelist, custom, ddns, ddns_interval, ip_versions, cloudflare, port_rules, default_access, last_refresh, pending_confirm}`
- `/www/server/panel/data/country_allow/ips/<CC>.v4.zone` / `<CC>.v6.zone` — cached CIDR lists per country
- `/www/server/panel/data/country_allow/ips/cloudflare.v4.zone` / `cloudflare.v6.zone` — Cloudflare ranges
- `/www/server/panel/data/country_allow/meta.json` — counts + ipdeny/Cloudflare `Last-Modified`
- `/www/server/panel/data/country_allow/country_allow.log` — operation log
