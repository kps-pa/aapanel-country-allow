#!/usr/bin/env python3
# coding: utf-8
# CLI helper for systemd / cron:
#   country_allow_cli.py apply     - re-apply ipset + chain from config (if enabled)
#   country_allow_cli.py refresh   - refresh IP lists (v4+v6) for selected countries, then apply
#   country_allow_cli.py ddns      - resolve due DDNS hostnames and apply if changed
#   country_allow_cli.py status    - print config + ipset/chain state

import os
import sys
import time

PANEL = '/www/server/panel'
for p in (PANEL, os.path.join(PANEL, 'class'), os.path.join(PANEL, 'class_v2'),
          os.path.join(PANEL, 'plugin', 'country_allow')):
    if p not in sys.path:
        sys.path.insert(0, p)

import country_allow_main as m  # noqa: E402


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'apply'
    if mode not in ('apply', 'refresh', 'ddns', 'status'):
        print('usage: country_allow_cli.py [apply|refresh|ddns|status]')
        return 2
    cfg = m._config()
    if mode == 'status':
        print('enabled:', cfg.get('enabled'))
        print('countries:', cfg.get('countries'))
        print('ip_versions:', cfg.get('ip_versions'))
        print('whitelist:', cfg.get('whitelist'))
        print('custom:', cfg.get('custom'))
        print('ddns:', cfg.get('ddns'), 'interval:', cfg.get('ddns_interval'))
        print('default_access:', cfg.get('default_access'))
        print('port_rules:', cfg.get('port_rules'))
        print('ipset v4:', m._ipset_exists(m.IPSET), m._ipset_count(m.IPSET))
        print('ipset v6:', m._ipset_exists(m.IPSET6), m._ipset_count(m.IPSET6))
        print('chain v4:', m._chain_exists('v4'), 'input_hooked:', m._input_hooked('v4'))
        print('chain v6:', m._chain_exists('v6'), 'input_hooked:', m._input_hooked('v6'))
        return 0
    if mode == 'ddns':
        r = m._ddns_check(cfg, force=False, apply=True)
        for x in r.get('results', []):
            print('ddns %s -> %s ok=%s changed=%s' % (x.get('host'), x.get('ip') or '-', x.get('ok'), x.get('changed')))
        return 0
    if not cfg.get('enabled'):
        print('disabled - nothing to do')
        return 0
    if mode == 'refresh':
        try:
            lst = m._country_list(force=True)
            print('country list refreshed: %d entries' % len(lst))
        except Exception as e:
            print('country list refresh failed: %s' % e)
        for cc in cfg.get('countries', []):
            for v in cfg.get('ip_versions', ['v4', 'v6']):
                try:
                    r = m._refresh_country(cc, v)
                    print('refreshed %s %s: %s CIDR' % (cc, v, r.get(v, 0)))
                except Exception as e:
                    print('refresh failed %s %s: %s' % (cc, v, e))
        cfg['last_refresh'] = int(time.time())
        m._save_config(cfg)
        m._ddns_check(cfg, force=True, apply=False)
    counts = m._apply_all(cfg)
    print('applied: v4=%d v6=%d' % (counts.get('v4', 0), counts.get('v6', 0)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
