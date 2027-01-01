# Changelog

## 1.4

### Changed
- Removed automatic admin-IP whitelisting (`auto_whitelist`). The current admin IP is still added
  to the ipset at apply time, but it is no longer persisted as a whitelist entry; the Custom
  allowlist shows only manually added whitelist and custom entries.
- Mail server preset confirmation uses an in-page modal dialog instead of `window.confirm()`.
- Clicking the pinned **Country Allow** tile on the home page now navigates directly to
  `/security/firewall?action=firewall-country-allow` (the `/softs/third` Setting popup is unchanged);
  `uninstall.sh` reverts the home-page patch.
- `repair.sh` derives the panel build version from `index_new.html` instead of a hardcoded timestamp.
- `build.sh` passes the `info.json` path as an argument instead of interpolating it into Python code.
- New plugin icon (green outline globe with IP pin, transparent background, 128×128);
  `install.sh` refreshes `BTPanel/static/img/soft_ico/ico-country_allow.png` on upgrade.

### Fixed
- Admin access safety check now tests whether the current IP is covered by whitelist, custom or
  DDNS entries (CIDR containment) instead of comparing IP strings.
- `save_config` keeps existing `countries`, `whitelist`, `ip_versions` and `cloudflare` values when
  the corresponding argument is omitted.
- Hostname validation accepts punycode TLDs (`xn--…`).
- Log rotation writes atomically; the temporary ipset restore file is removed after a successful load.
- `get_countries` tolerates malformed metadata entries.
- Firewall tab UI: Escape closes the confirmation dialog; status polling ignores transient errors;
  the IP list modal subtitle no longer shows the IPv4 timestamp on the IPv6 tab.

### Security
- Port rules, IP/CIDR, hostnames, comments and country codes are validated before any shell command,
  file path or URL; inputs are size/count limited and the configuration is normalized on every load.
- Configuration mutations and rule application are serialized with a re-entrant lock; data files are
  written atomically with `0600` permissions (directories `0700`).
- UI renders server values with `textContent` / DOM nodes (no `innerHTML`); external downloads use
  HTTPS only with response size limits.

## 1.2

### Added
- **Port policy** (per-port country access): port or range, protocol (`tcp`/`udp`/`both`), access
  (`all` = any country, `countries` = selected countries only) and comment.
- **Default for unlisted ports** (`default_access`): `countries` (default) or `all`.
- **Mail server preset**: 25/tcp and 80/tcp open to all countries; 443, 465, 587, 993, 995
  restricted to selected countries.
- API methods `add_port_rule`, `del_port_rule`, `set_default_access`, `apply_mail_preset`;
  `save_config` accepts `port_rules` and `default_access`; `get_status` returns `port_rules`,
  `default_access` and `panel_port`.
- Port policy card in the firewall tab UI with administrative-port warning.
- Diagnostics: `port_policy` check; `rules` check verifies the live chain matches the port policy.
- CLI `status` prints `default_access` and `port_rules`.
- Setting popup collapses passing checks behind a toggle; log file kept at `0600`.

### Changed
- `_apply_chain` builds rules through `_chain_rules(cfg, version)`; the chain is identical to 1.1
  when no port rules are configured.
- Firewall tab UI rebalanced: Port policy under Allowed countries, Active rules / Activity log at
  the bottom of the left column.
- `info.json` version bumped to `1.2`.

## 1.1

### Added
- **Setting popup** in `/softs/third` (via `plugin/getConfigHtml`): diagnostics dashboard with
  health checks, **Fix issues** action and a button that opens the firewall tab directly.
- Diagnostics / repair API (`diagnose`, `fix`).
- **Custom allowlist** (IP/CIDR + comment) and **Dynamic DNS** (hostnames resolved on a
  configurable 1–1440 minute interval, default 5; old IP replaced on change, kept on failure).
- **IP list viewer** per country (IPv4/IPv6 ranges, filter, copy, copy-all) and `get_country_ips`.
- `ddns` CLI mode and DDNS cron entry in `/etc/cron.d/country-allow`.
- Dynamic tab label `Country allow: N` updated live from the tab UI.
- Formal recommendations section in the Setting popup.

### Changed
- Firewall tab UI redesigned: two-column layout, status tiles, searchable country list with chips,
  traffic policy, custom allowlist, Dynamic DNS, maintenance, collapsible rules/log.
- `repair.sh` upgrades older patches automatically.
- `info.json` version bumped to `1.1`.

### Fixed
- Uninstall removes all traces (rules, ipsets, UI patches, backups, icon, systemd unit, cron,
  `plugin_total.db` row, data and plugin directories).
- Setting popup is served as an HTML fragment so `bt.send()` does not redirect to `/login`.
- Firewall tab UI uses the full page width; browser cache is invalidated on install/uninstall
  (versioned iframe URL, cache-bust chain, background panel restart).

## 1.0

### Added
- Initial release: allow only selected countries on all INPUT ports (IPv4 + IPv6) using
  `ipset` (`in_bt_country_allow`, `in_bt_country_allow6`) and `iptables` / `ip6tables` chain
  `IN_BT_Country_Allow` hooked at `INPUT` position 1.
- IP lists from ipdeny.com (IPv4 and IPv6), country names from ipinfo.io (cached 7 days).
- Optional Cloudflare IP ranges (IPv4 and IPv6).
- Whitelist (always permitted), automatic current-IP allowance, 120-second confirm/rollback safety.
- Country Allow tab in **Security → Firewall** (after Area rules), legacy firewall page sub-tab.
- systemd unit `country-allow.service` and daily refresh cron `/etc/cron.d/country-allow`.
