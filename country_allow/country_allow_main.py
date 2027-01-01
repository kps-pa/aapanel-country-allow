# coding: utf-8
# country_allow - aaPanel plugin: allow only selected countries on all INPUT ports (IPv4 + IPv6)
#
# Enforcement:
#   ipset  in_bt_country_allow   (hash:net, IPv4)   + chain IN_BT_Country_Allow (iptables, INPUT pos 1)
#   ipset  in_bt_country_allow6  (hash:net, IPv6)   + chain IN_BT_Country_Allow (ip6tables, INPUT pos 1)
#     lo / ESTABLISHED,RELATED / open ports (access=all) / private ranges / whitelist /
#     custom / ddns / restricted ports (access=countries, ipset) / ipset -> RETURN
#     everything else -> DROP (or RETURN when default_access=all)
#
# IP lists (cloud): ipdeny.com aggregated zones, IPv4 and IPv6
#   https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone
#   https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone
# Country names: ipinfo.io/countries (cached 7 days, fallback ipdeny listing)
#
# Security notes:
#   - every value that reaches a shell command, a file path or a URL is validated first
#     (country codes ^[A-Z]{2}$, IP/CIDR via ipaddress, hostnames via strict regex)
#   - all inputs are size/count limited; config is normalized on every load
#   - config mutations and rule application are serialized with a re-entrant lock
#   - data files are written atomically with 0600 permissions; log lines are sanitized

import os
import re
import json
import time
import html
import shlex
import socket
import ipaddress
import threading
import urllib.request
import ssl

try:
    import public
except Exception:
    public = None

PANEL = '/www/server/panel'
PLUGIN_DIR = os.path.join(PANEL, 'plugin', 'country_allow')
DATA_DIR = os.path.join(PANEL, 'data', 'country_allow')
CONFIG_FILE = os.path.join(DATA_DIR, 'config.json')
IPS_DIR = os.path.join(DATA_DIR, 'ips')
META_FILE = os.path.join(DATA_DIR, 'meta.json')
LOG_FILE = os.path.join(DATA_DIR, 'country_allow.log')
COUNTRIES_FILE = os.path.join(DATA_DIR, 'countries.json')
COUNTRIES_TTL = 7 * 24 * 3600
IPINFO_URL = 'https://ipinfo.io/countries'
IPDENY_LIST_URL = 'https://www.ipdeny.com/ipblocks/data/aggregated/'
IPSET = 'in_bt_country_allow'
IPSET6 = 'in_bt_country_allow6'
CHAIN = 'IN_BT_Country_Allow'
PROVIDER_V4 = 'https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone'
PROVIDER_V6 = 'https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone'
CF_V4_URL = 'https://www.cloudflare.com/ips-v4'
CF_V6_URL = 'https://www.cloudflare.com/ips-v6'
ROLLBACK_SECONDS = 120
PRIVATE_NETS = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')
PRIVATE_NETS6 = ('::1/128', 'fc00::/7', 'fe80::/10')
VERSIONS = ('v4', 'v6')

# input / resource limits
MAX_HTTP_BODY = 8 * 1024 * 1024
MAX_ZONE_ENTRIES = 200000
MAX_LINE_LEN = 128
MAX_COUNTRIES = 250
MAX_ALLOW_ENTRIES = 1000
MAX_DDNS = 200
MAX_PORT_RULES = 200
MAX_COMMENT = 200
MAX_HOSTNAME = 253
MAX_LIST_INPUT = 65536
MAX_LOG_LINES = 200
DDNS_INTERVAL_DEFAULT = 5
DDNS_INTERVAL_MIN = 1
DDNS_INTERVAL_MAX = 1440
DDNS_RESOLVE_TIMEOUT = 8

CC_RE = re.compile(r'^[A-Z]{2}$')
HOST_RE = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$')
PORT_RE = re.compile(r'^([0-9]{1,5})(?:-([0-9]{1,5}))?$')
PROTOS = ('tcp', 'udp', 'both')
ACCESS = ('all', 'countries')

DEFAULT_CONFIG = {
    'enabled': False,
    'countries': [],
    'whitelist': [],
    'custom': [],
    'ddns': [],
    'ddns_interval': DDNS_INTERVAL_DEFAULT,
    'ip_versions': ['v4', 'v6'],
    'cloudflare': [],
    'port_rules': [],
    'default_access': 'countries',
    'last_refresh': 0,
    'pending_confirm': None,
}

MAIL_PRESET = [
    ('25', 'tcp', 'all', 'Inbound mail (MX)'),
    ('80', 'tcp', 'all', 'ACME HTTP-01'),
    ('443', 'tcp', 'countries', 'Webmail / HTTPS'),
    ('465', 'tcp', 'countries', 'SMTPS submission'),
    ('587', 'tcp', 'countries', 'SMTP submission'),
    ('993', 'tcp', 'countries', 'IMAPS'),
    ('995', 'tcp', 'countries', 'POP3S'),
]

LOCK = threading.RLock()


# ── validation helpers ─────────────────────────────────────────────────────

def _valid_cc(v):
    s = str(v or '').strip().upper()
    return s if CC_RE.match(s) else ''


def _valid_network(v):
    try:
        s = str(v).strip()
        if not s or len(s) > 64 or any(ch.isspace() for ch in s):
            return ''
        return str(ipaddress.ip_network(s, strict=False))
    except Exception:
        return ''


def _valid_ip(v):
    try:
        s = str(v).strip()
        if not s or len(s) > 64 or any(ch.isspace() for ch in s):
            return ''
        return str(ipaddress.ip_address(s))
    except Exception:
        return ''


def _clean_text(v, maxlen=MAX_COMMENT):
    s = str(v or '')
    s = ''.join(ch if (' ' <= ch <= '~' or ord(ch) >= 0xa0) else ' ' for ch in s)
    s = re.sub(r'\s+', ' ', s).strip()
    return s[:maxlen]


def _valid_host(v):
    s = str(v or '').strip().lower().rstrip('.')
    if not s or len(s) > MAX_HOSTNAME:
        return ''
    if not HOST_RE.match(s):
        return ''
    return s


def _valid_interval(v, default=DDNS_INTERVAL_DEFAULT):
    try:
        n = int(str(v).strip())
    except Exception:
        return default
    if n < DDNS_INTERVAL_MIN:
        n = DDNS_INTERVAL_MIN
    if n > DDNS_INTERVAL_MAX:
        n = DDNS_INTERVAL_MAX
    return n


def _valid_version(v):
    s = str(v or '').strip().lower()
    return s if s in VERSIONS else ''


def _valid_port(v):
    """Canonical port or range: '25' or '8000-8100' (1..65535, start <= end)."""
    s = str(v or '').strip()
    if not s or len(s) > 11:
        return ''
    m = PORT_RE.match(s)
    if not m:
        return ''
    try:
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) is not None else a
    except ValueError:
        return ''
    if a < 1 or b < 1 or a > 65535 or b > 65535 or a > b:
        return ''
    return str(a) if a == b else '%d-%d' % (a, b)


def _valid_proto(v):
    s = str(v or '').strip().lower()
    return s if s in PROTOS else ''


def _valid_access(v):
    s = str(v or '').strip().lower()
    return s if s in ACCESS else ''


def _clean_port_rules(v):
    """Normalize a port rule list; dedupe by (port, proto); cap at MAX_PORT_RULES."""
    out = []
    seen = set()
    if not isinstance(v, list):
        return out
    for e in v:
        if not isinstance(e, dict):
            continue
        port = _valid_port(e.get('port'))
        proto = _valid_proto(e.get('proto'))
        access = _valid_access(e.get('access'))
        if not port or not proto or not access:
            continue
        key = (port, proto)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            'port': port,
            'proto': proto,
            'access': access,
            'comment': _clean_text(e.get('comment')),
        })
        if len(out) >= MAX_PORT_RULES:
            break
    return out


def _parse_port_rules(val):
    """Strict parser for the port_rules API argument (list or JSON string).

    Returns (rules, error); (None, '') when the argument is absent.
    """
    if val is None or (isinstance(val, str) and not val.strip()):
        return None, ''
    if isinstance(val, str):
        if len(val) > MAX_LIST_INPUT:
            return None, 'port_rules value is too large'
        try:
            data = json.loads(val)
        except Exception:
            return None, 'Invalid port_rules value'
    else:
        data = val
    if not isinstance(data, list):
        return None, 'Invalid port_rules value'
    if len(data) > MAX_PORT_RULES:
        return None, 'Too many port rules (max %d)' % MAX_PORT_RULES
    out = []
    seen = set()
    for e in data:
        if not isinstance(e, dict):
            return None, 'Invalid port rule entry'
        port = _valid_port(e.get('port'))
        proto = _valid_proto(e.get('proto'))
        access = _valid_access(e.get('access'))
        if not port:
            return None, 'Invalid port: %s' % _clean_text(e.get('port'), 32)
        if not proto:
            return None, 'Invalid protocol: %s' % _clean_text(e.get('proto'), 16)
        if not access:
            return None, 'Invalid access: %s' % _clean_text(e.get('access'), 16)
        key = (port, proto)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            'port': port,
            'proto': proto,
            'access': access,
            'comment': _clean_text(e.get('comment')),
        })
    return out, ''


# ── helpers ────────────────────────────────────────────────────────────────

def _ok(data=None):
    if public is None:
        return {'status': 0, 'message': data}
    return public.return_message(0, 0, data)


def _err(msg):
    if public is None:
        return {'status': -1, 'message': msg}
    return public.return_message(-1, 0, msg)


def _sh(cmd):
    out, err = public.ExecShell(cmd)
    return (out or '').strip(), (err or '').strip()


def _log(msg):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        line = _clean_text(msg, 500)
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except Exception:
            pass
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write('%s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), line))
        try:
            if os.path.getsize(LOG_FILE) > 1024 * 1024:
                with open(LOG_FILE, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.read().splitlines()[-500:]
                tmp = '%s.%d.tmp' % (LOG_FILE, os.getpid())
                with open(tmp, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(lines) + '\n')
                try:
                    os.chmod(tmp, 0o600)
                except Exception:
                    pass
                os.replace(tmp, LOG_FILE)
        except Exception:
            pass
    except Exception:
        pass


def _load_json(path, default):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path, data):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    tmp = '%s.%d.%d.tmp' % (path, os.getpid(), threading.get_ident())
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)


def _config():
    cfg = _load_json(CONFIG_FILE, None)
    if not isinstance(cfg, dict):
        cfg = dict(DEFAULT_CONFIG)
    for k, v in DEFAULT_CONFIG.items():
        cfg.setdefault(k, v)
    cfg['enabled'] = bool(cfg.get('enabled'))
    cs = []
    for c in (cfg.get('countries') if isinstance(cfg.get('countries'), list) else []):
        cc = _valid_cc(c)
        if cc and cc not in cs:
            cs.append(cc)
    cfg['countries'] = cs[:MAX_COUNTRIES]
    vs = cfg.get('ip_versions') if isinstance(cfg.get('ip_versions'), list) else []
    cfg['ip_versions'] = [v for v in VERSIONS if v in vs]
    cf = cfg.get('cloudflare') if isinstance(cfg.get('cloudflare'), list) else []
    cfg['cloudflare'] = [v for v in VERSIONS if v in cf]
    wl = []
    for ip in (cfg.get('whitelist') if isinstance(cfg.get('whitelist'), list) else []):
        n = _valid_network(ip)
        if n and n not in wl:
            wl.append(n)
    cfg['whitelist'] = wl[:MAX_ALLOW_ENTRIES]
    custom = []
    for e in (cfg.get('custom') if isinstance(cfg.get('custom'), list) else []):
        if not isinstance(e, dict):
            continue
        n = _valid_network(e.get('ip'))
        if not n or any(x['ip'] == n for x in custom):
            continue
        custom.append({'ip': n, 'comment': _clean_text(e.get('comment'))})
    cfg['custom'] = custom[:MAX_ALLOW_ENTRIES]
    ddns = []
    for e in (cfg.get('ddns') if isinstance(cfg.get('ddns'), list) else []):
        if not isinstance(e, dict):
            continue
        h = _valid_host(e.get('host'))
        if not h or any(x['host'] == h for x in ddns):
            continue
        ddns.append({
            'host': h,
            'comment': _clean_text(e.get('comment')),
            'last_ip': _valid_ip(e.get('last_ip')),
            'last_checked': int(e.get('last_checked') or 0),
            'ok': bool(e.get('ok')),
        })
    cfg['ddns'] = ddns[:MAX_DDNS]
    cfg['ddns_interval'] = _valid_interval(cfg.get('ddns_interval'))
    cfg['port_rules'] = _clean_port_rules(cfg.get('port_rules'))
    cfg['default_access'] = _valid_access(cfg.get('default_access')) or 'countries'
    try:
        cfg['last_refresh'] = int(cfg.get('last_refresh') or 0)
    except Exception:
        cfg['last_refresh'] = 0
    try:
        pc = cfg.get('pending_confirm')
        cfg['pending_confirm'] = int(pc) if pc is not None else None
    except Exception:
        cfg['pending_confirm'] = None
    return cfg


def _save_config(cfg):
    _save_json(CONFIG_FILE, cfg)


def _http_get(url, timeout=25):
    if not isinstance(url, str) or not url.startswith('https://'):
        raise RuntimeError('refusing non-https url')
    req = urllib.request.Request(url, headers={'User-Agent': 'country-allow/1.4'})
    last_err = None
    for i, ctx in enumerate((ssl.create_default_context(), ssl._create_unverified_context())):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                if i == 1:
                    _log('TLS verification failed, used unverified fallback for %s' % url)
                body = r.read(MAX_HTTP_BODY + 1)
                if len(body) > MAX_HTTP_BODY:
                    raise RuntimeError('response too large')
                return body.decode('utf-8', 'ignore'), dict(r.headers)
        except Exception as e:
            last_err = e
    raise RuntimeError('download failed: %s' % last_err)


def _fetch_countries_ipinfo():
    body, _ = _http_get(IPINFO_URL, timeout=20)
    out = {}
    for m in re.finditer(r'<a[^>]+href="/countries/([a-z]{2})"[^>]*>(?:<[^>]+>)*([^<]+)</a>', body):
        brief = _valid_cc(m.group(1))
        name = _clean_text(html.unescape(m.group(2)), 100)
        if brief and name and brief not in out:
            out[brief] = name
    return [{'brief': k, 'name': v} for k, v in sorted(out.items(), key=lambda x: x[1])]


def _fetch_countries_ipdeny():
    body, _ = _http_get(IPDENY_LIST_URL, timeout=20)
    codes = sorted({_valid_cc(m.group(1)) for m in re.finditer(r'([a-z]{2})-aggregated\.zone', body)} - {''})
    return [{'brief': c, 'name': c} for c in codes]


def _country_list(force=False):
    cache = _load_json(COUNTRIES_FILE, None)
    cached = []
    if isinstance(cache, dict) and isinstance(cache.get('list'), list):
        for c in cache['list']:
            if not isinstance(c, dict):
                continue
            brief = _valid_cc(c.get('brief'))
            if not brief:
                continue
            name = _clean_text(c.get('name'), 100) or brief
            cached.append({'brief': brief, 'name': name})
    if cached:
        try:
            updated = int(cache.get('updated') or 0)
        except Exception:
            updated = 0
        if not force and time.time() - updated < COUNTRIES_TTL:
            return cached
    for source, fn in (('ipinfo.io', _fetch_countries_ipinfo), ('ipdeny.com', _fetch_countries_ipdeny)):
        try:
            lst = fn()
            if lst:
                _save_json(COUNTRIES_FILE, {'updated': int(time.time()), 'source': source, 'list': lst})
                return lst
        except Exception as e:
            _log('country list fetch failed (%s): %s' % (source, e))
    return cached


def _countries_meta():
    cache = _load_json(COUNTRIES_FILE, None)
    if isinstance(cache, dict):
        lst = cache.get('list') if isinstance(cache.get('list'), list) else []
        return {
            'updated': cache.get('updated', 0),
            'source': _clean_text(cache.get('source'), 32),
            'count': len(lst),
        }
    return {'updated': 0, 'source': '', 'count': 0}


def _client_ip(args=None):
    ip = ''
    try:
        if args is not None and hasattr(args, 'client_ip'):
            ip = args.client_ip or ''
        if not ip and public is not None:
            ip = public.GetClientIp() or ''
    except Exception:
        ip = ''
    return _valid_ip(ip)


# ── provider / ip lists ────────────────────────────────────────────────────

def _fetch_zone(cc, version='v4'):
    cc = _valid_cc(cc)
    if not cc:
        raise ValueError('invalid country code')
    if version not in VERSIONS:
        raise ValueError('invalid version')
    url = (PROVIDER_V6 if version == 'v6' else PROVIDER_V4).format(cc=cc.lower())
    body, headers = _http_get(url, timeout=25)
    want = 6 if version == 'v6' else 4
    cidrs = []
    seen = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if len(line) > MAX_LINE_LEN:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version != want:
            continue
        s = str(net)
        if s not in seen:
            seen.add(s)
            cidrs.append(s)
        if len(cidrs) >= MAX_ZONE_ENTRIES:
            break
    return cidrs, _clean_text(headers.get('Last-Modified', ''), 64)


def _ips_path(cc, version):
    cc = _valid_cc(cc)
    if not cc or version not in VERSIONS:
        return ''
    return os.path.join(IPS_DIR, '%s.%s.zone' % (cc, version))


def _load_ips(cc, version='v4'):
    path = _ips_path(cc, version)
    if not path or not os.path.exists(path):
        return []
    want = 6 if version == 'v6' else 4
    out = []
    seen = set()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or len(line) > MAX_LINE_LEN:
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if net.version != want:
                    continue
                s = str(net)
                if s not in seen:
                    seen.add(s)
                    out.append(s)
                if len(out) >= MAX_ZONE_ENTRIES:
                    break
    except Exception:
        return []
    return out


def _refresh_country(cc, version=None):
    cc = _valid_cc(cc)
    if not cc:
        raise ValueError('invalid country code')
    if version is not None and version not in VERSIONS:
        raise ValueError('invalid version')
    versions = [version] if version else list(VERSIONS)
    with LOCK:
        meta = _load_json(META_FILE, {})
        if not isinstance(meta, dict):
            meta = {}
        entry = meta.get(cc) if isinstance(meta.get(cc), dict) else {}
        result = {}
        errors = {}
        for v in versions:
            try:
                cidrs, last_mod = _fetch_zone(cc, v)
                if not cidrs:
                    raise RuntimeError('empty %s zone for %s' % (v, cc))
                os.makedirs(IPS_DIR, exist_ok=True)
                path = _ips_path(cc, v)
                tmp = '%s.%d.tmp' % (path, os.getpid())
                with open(tmp, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(cidrs) + '\n')
                try:
                    os.chmod(tmp, 0o600)
                except Exception:
                    pass
                os.replace(tmp, path)
                entry[v] = {'count': len(cidrs), 'updated': int(time.time()), 'last_modified': last_mod}
                result[v] = len(cidrs)
            except Exception as e:
                errors[v] = _clean_text(str(e), 200)
                _log('refresh %s %s failed: %s' % (cc, v, e))
        if entry:
            meta[cc] = entry
            _save_json(META_FILE, meta)
        if errors and not result:
            raise RuntimeError('; '.join('%s: %s' % (k, v) for k, v in errors.items()))
        if errors:
            result['errors'] = errors
        return result


# ── Cloudflare IP ranges ───────────────────────────────────────────────────

def _cf_path(version):
    if version not in VERSIONS:
        return ''
    return os.path.join(IPS_DIR, 'cloudflare.%s.zone' % version)


def _fetch_cf(version='v4'):
    if version not in VERSIONS:
        raise ValueError('invalid version')
    url = CF_V6_URL if version == 'v6' else CF_V4_URL
    body, headers = _http_get(url, timeout=20)
    want = 6 if version == 'v6' else 4
    cidrs = []
    seen = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if len(line) > MAX_LINE_LEN:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if net.version != want:
            continue
        s = str(net)
        if s not in seen:
            seen.add(s)
            cidrs.append(s)
        if len(cidrs) >= MAX_ZONE_ENTRIES:
            break
    return cidrs, _clean_text(headers.get('Last-Modified', ''), 64)


def _load_cf(version='v4'):
    path = _cf_path(version)
    if not path or not os.path.exists(path):
        return []
    want = 6 if version == 'v6' else 4
    out = []
    seen = set()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or len(line) > MAX_LINE_LEN:
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if net.version != want:
                    continue
                s = str(net)
                if s not in seen:
                    seen.add(s)
                    out.append(s)
                if len(out) >= MAX_ZONE_ENTRIES:
                    break
    except Exception:
        return []
    return out


def _refresh_cf(version='v4'):
    if version not in VERSIONS:
        raise ValueError('invalid version')
    cidrs, last_mod = _fetch_cf(version)
    if not cidrs:
        raise RuntimeError('empty Cloudflare %s list' % version)
    with LOCK:
        os.makedirs(IPS_DIR, exist_ok=True)
        path = _cf_path(version)
        tmp = '%s.%d.tmp' % (path, os.getpid())
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write('\n'.join(cidrs) + '\n')
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
        meta = _load_json(META_FILE, {})
        if not isinstance(meta, dict):
            meta = {}
        cf = meta.get('cloudflare') if isinstance(meta.get('cloudflare'), dict) else {}
        cf[version] = {'count': len(cidrs), 'updated': int(time.time()), 'last_modified': last_mod}
        meta['cloudflare'] = cf
        _save_json(META_FILE, meta)
    return len(cidrs)


# ── ipset / iptables ───────────────────────────────────────────────────────

def _ipset_exists(name=IPSET):
    if name not in (IPSET, IPSET6):
        return False
    out, err = _sh('ipset list -n %s' % name)
    return err == '' and out.strip() == name


def _ipset_count(name=IPSET):
    if name not in (IPSET, IPSET6):
        return 0
    out, err = _sh('ipset list %s' % name)
    m = re.search(r'Number of entries:\s*(\d+)', out)
    return int(m.group(1)) if m else 0


def _build_ipset(entries, name, family='inet'):
    """Atomic: build a temp set, then swap/rename into name."""
    if name not in (IPSET, IPSET6, IPSET + '_new', IPSET6 + '_new'):
        raise ValueError('invalid ipset name')
    want = 6 if family == 'inet6' else 4
    clean = []
    seen = set()
    for e in entries:
        n = _valid_network(e)
        if not n:
            continue
        try:
            net = ipaddress.ip_network(n)
        except ValueError:
            continue
        if net.version != want or n in seen:
            continue
        seen.add(n)
        clean.append(n)
        if len(clean) >= MAX_ZONE_ENTRIES:
            break
    entries = clean
    tmp = name + '_new'
    _sh('ipset destroy %s' % tmp)
    fam = ' family inet6' if family == 'inet6' else ''
    out, err = _sh('ipset create %s hash:net%s maxelem 2000000' % (tmp, fam))
    if err:
        raise RuntimeError('ipset create failed: %s' % err)
    restore = os.path.join(DATA_DIR, 'ipset_restore_%s.txt' % name)
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(restore, 'w', encoding='utf-8') as f:
        for c in entries:
            f.write('add %s %s\n' % (tmp, c))
    try:
        os.chmod(restore, 0o600)
    except Exception:
        pass
    if entries:
        out, err = _sh('ipset restore -! -f %s' % restore)
        if err:
            _sh('ipset destroy %s' % tmp)
            raise RuntimeError('ipset restore failed: %s' % err)
    if _ipset_exists(name):
        out, err = _sh('ipset swap %s %s' % (tmp, name))
        if err:
            _sh('ipset destroy %s' % tmp)
            raise RuntimeError('ipset swap failed: %s' % err)
        _sh('ipset destroy %s' % tmp)
    else:
        out, err = _sh('ipset rename %s %s' % (tmp, name))
        if err:
            _sh('ipset destroy %s' % tmp)
            raise RuntimeError('ipset rename failed: %s' % err)
    try:
        os.remove(restore)
    except Exception:
        pass
    return len(entries)


def _tool(version):
    return 'ip6tables' if version == 'v6' else 'iptables'


def _chain_exists(version='v4'):
    out, err = _sh('%s -w -S %s' % (_tool(version), CHAIN))
    return err == ''


def _input_hooked(version='v4'):
    out, err = _sh('%s -w -C INPUT -j %s' % (_tool(version), CHAIN))
    return err == ''


def _allow_entries(cfg):
    """Validated always-allow entries: whitelist + custom + ddns last_ip."""
    out = []
    for ip in (cfg.get('whitelist') or []):
        n = _valid_network(ip)
        if n:
            out.append(n)
    for e in (cfg.get('custom') or []):
        if isinstance(e, dict):
            n = _valid_network(e.get('ip'))
            if n:
                out.append(n)
    for e in (cfg.get('ddns') or []):
        if isinstance(e, dict):
            n = _valid_network(e.get('last_ip'))
            if n:
                out.append(n)
    return list(dict.fromkeys(out))


def _ip_in_allow_entries(ip, cfg):
    """True when ip is covered by whitelist, custom or DDNS last_ip entries."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in _allow_entries(cfg):
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _port_spec(port):
    """'25' -> '25', '8000-8100' -> '8000:8100' (iptables --dport syntax)."""
    return port.replace('-', ':')


def _rule_protos(proto):
    return ('tcp', 'udp') if proto == 'both' else (proto,)


def _chain_rules(cfg, version='v4'):
    """Ordered rule arguments (without '-A CHAIN') for the given IP version.

    Order:
      1. lo
      2. ESTABLISHED,RELATED
      3. open ports (access=all) -> RETURN (allowed from any country)
      4. private ranges -> RETURN
      5. whitelist / custom / ddns -> RETURN
      6. restricted ports (access=countries) + ipset -> RETURN
      7. default: ipset -> RETURN (default_access=countries) or RETURN (default_access=all)
      8. DROP (only when default_access=countries)
    """
    ipset_name = IPSET6 if version == 'v6' else IPSET
    nets = PRIVATE_NETS6 if version == 'v6' else PRIVATE_NETS
    want = 6 if version == 'v6' else 4
    rules = [
        '-i lo -j RETURN',
        '-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN',
    ]
    port_rules = _clean_port_rules(cfg.get('port_rules'))
    for e in port_rules:
        if e['access'] != 'all':
            continue
        for proto in _rule_protos(e['proto']):
            rules.append('-p %s --dport %s -j RETURN' % (proto, _port_spec(e['port'])))
    for net in nets:
        rules.append('-s %s -j RETURN' % net)
    for ip in _allow_entries(cfg):
        try:
            net = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            continue
        if net.version != want:
            continue
        rules.append('-s %s -j RETURN' % net)
    for e in port_rules:
        if e['access'] != 'countries':
            continue
        for proto in _rule_protos(e['proto']):
            rules.append('-p %s --dport %s -m set --match-set %s src -j RETURN' % (
                proto, _port_spec(e['port']), ipset_name))
    if cfg.get('default_access') == 'all':
        rules.append('-j RETURN')
    else:
        rules.append('-m set --match-set %s src -j RETURN' % ipset_name)
        rules.append('-j DROP')
    return rules


def _apply_chain(cfg, version='v4'):
    t = _tool(version)
    if not _chain_exists(version):
        out, err = _sh('%s -w -N %s' % (t, CHAIN))
        if err:
            raise RuntimeError('%s -N failed: %s' % (t, err))
    _sh('%s -w -F %s' % (t, CHAIN))
    for args in _chain_rules(cfg, version):
        c = '%s -w -A %s %s' % (t, CHAIN, args)
        out, err = _sh(c)
        if err:
            raise RuntimeError('%s -> %s' % (c, err))
    if not _input_hooked(version):
        out, err = _sh('%s -w -I INPUT 1 -j %s' % (t, CHAIN))
        if err:
            raise RuntimeError('%s -I INPUT failed: %s' % (t, err))


def _chain_matches_config(cfg, version='v4'):
    """True when the live chain contains exactly the rules generated from cfg."""
    if not _chain_exists(version):
        return False
    t = _tool(version)
    expected = _chain_rules(cfg, version)
    for args in expected:
        out, err = _sh('%s -w -C %s %s' % (t, CHAIN, args))
        if err:
            return False
    out, err = _sh('%s -w -S %s' % (t, CHAIN))
    if err:
        return False
    actual = [ln for ln in out.splitlines() if ln.startswith('-A ')]
    return len(actual) == len(expected)


def _remove_chain(version='v4'):
    t = _tool(version)
    for _ in range(10):
        out, err = _sh('%s -w -D INPUT -j %s' % (t, CHAIN))
        if err:
            break
    _sh('%s -w -F %s' % (t, CHAIN))
    _sh('%s -w -X %s' % (t, CHAIN))


def _remove_rules():
    _remove_chain('v4')
    _remove_chain('v6')
    for name in (IPSET, IPSET + '_new', IPSET6, IPSET6 + '_new'):
        _sh('ipset destroy %s' % name)


def _has_tool(tool):
    if tool not in ('iptables', 'ip6tables', 'ipset'):
        return False
    out, err = _sh('command -v %s' % tool)
    return bool(out) and not err


def _apply_all(cfg, client_ip=None):
    with LOCK:
        versions = cfg.get('ip_versions') or []
        counts = {'v4': 0, 'v6': 0}
        allow = _allow_entries(cfg)
        cip = _valid_ip(client_ip) if client_ip else ''
        for version in VERSIONS:
            if version not in versions:
                _remove_chain(version)
                _sh('ipset destroy %s' % (IPSET6 if version == 'v6' else IPSET))
                continue
            if version == 'v6' and not _has_tool('ip6tables'):
                _log('ip6tables not found - skipping IPv6')
                continue
            entries = []
            for cc in cfg.get('countries', []):
                cc = _valid_cc(cc)
                if not cc:
                    continue
                ips = _load_ips(cc, version)
                if not ips:
                    try:
                        _refresh_country(cc, version)
                    except Exception as e:
                        _log('no %s list for %s: %s' % (version, cc, e))
                    ips = _load_ips(cc, version)
                entries.extend(ips)
            if version in (cfg.get('cloudflare') or []):
                cf = _load_cf(version)
                if not cf:
                    try:
                        _refresh_cf(version)
                    except Exception as e:
                        _log('no Cloudflare %s list: %s' % (version, e))
                    cf = _load_cf(version)
                entries.extend(cf)
            want = 6 if version == 'v6' else 4
            if cip:
                try:
                    if ipaddress.ip_address(cip).version == want:
                        entries.append(cip + ('/128' if want == 6 else '/32'))
                except ValueError:
                    pass
            for n in allow:
                try:
                    net = ipaddress.ip_network(n, strict=False)
                except ValueError:
                    continue
                if net.version == want:
                    entries.append(str(net))
            entries = list(dict.fromkeys(entries))
            name = IPSET6 if version == 'v6' else IPSET
            counts[version] = _build_ipset(entries, name, 'inet6' if version == 'v6' else 'inet')
            _apply_chain(cfg, version)
        return counts


def _start_rollback_timer():
    def worker():
        time.sleep(ROLLBACK_SECONDS + 2)
        try:
            with LOCK:
                cfg = _config()
                pc = cfg.get('pending_confirm')
                if pc and time.time() >= float(pc):
                    _remove_rules()
                    cfg['enabled'] = False
                    cfg['pending_confirm'] = None
                    _save_config(cfg)
                    _log('auto-rollback: not confirmed in %ss' % ROLLBACK_SECONDS)
        except Exception as e:
            _log('rollback timer error: %s' % e)

    threading.Thread(target=worker, daemon=True).start()


def _parse_list(val):
    if val is None:
        return []
    if isinstance(val, list):
        items = val
    else:
        s = str(val).strip()
        if not s or len(s) > MAX_LIST_INPUT:
            return []
        if s.startswith('['):
            try:
                data = json.loads(s)
                items = data if isinstance(data, list) else []
            except Exception:
                items = []
        else:
            items = [x.strip() for x in re.split(r'[,\s]+', s) if x.strip()]
    out = []
    for x in items[:MAX_ALLOW_ENTRIES]:
        t = str(x).strip()
        if t:
            out.append(t)
    return out


# ── diagnostics / compatibility ────────────────────────────────────────────

PANEL_JS_DIR = os.path.join(PANEL, 'BTPanel/static/vite/js')
PANEL_TPL_DIR = os.path.join(PANEL, 'BTPanel/templates/default')
VIEW_SECURITY = os.path.join(PANEL_JS_DIR, 'view-security.js')
APP_JS = os.path.join(PANEL_JS_DIR, 'app.js')
INDEX_JS = os.path.join(PANEL_JS_DIR, 'index.js')
INDEX_NEW_HTML = os.path.join(PANEL_TPL_DIR, 'index_new.html')
FIREWALL_HTML = os.path.join(PANEL_TPL_DIR, 'firewall.html')
PANEL_COMMON = os.path.join(PANEL, 'class', 'common.py')
PANEL_PLUGIN_V2 = os.path.join(PANEL, 'class_v2', 'panel_plugin_v2.py')
UNIT_FILE = '/etc/systemd/system/country-allow.service'
CRON_FILE = '/etc/cron.d/country-allow'
UI_ANCHOR = 'key:`area`,label:c(`Security.Firewall.index_10`,[0]),component:ve(wa)}]);'
REQUIRED_FILES = ('country_allow_main.py', 'country_allow_cli.py', 'index.html', 'info.json',
                  'install.sh', 'repair.sh', 'uninstall.sh', 'templates/index.html')


def _read_text(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception:
        return ''


def _panel_version():
    m = re.search(r"g\.version\s*=\s*['\"]([^'\"]+)['\"]", _read_text(PANEL_COMMON))
    return m.group(1) if m else ''


def _plugin_version():
    try:
        info = json.loads(_read_text(os.path.join(PLUGIN_DIR, 'info.json')) or '{}')
        return _clean_text(info.get('versions', ''), 16)
    except Exception:
        return ''


def _panel_port():
    try:
        n = int(_read_text(os.path.join(PANEL, 'data', 'port.pl')).strip())
        if 1 <= n <= 65535:
            return str(n)
    except Exception:
        pass
    return '8888'


def _port_covers(port, target):
    """True when the port/range string 'port' includes the single port 'target'."""
    try:
        if '-' in port:
            a, b = port.split('-', 1)
            return int(a) <= int(target) <= int(b)
        return int(port) == int(target)
    except Exception:
        return False


def _is_immutable(path):
    out, err = _sh('lsattr -d %s 2>/dev/null' % shlex.quote(path))
    if not out:
        return False
    return 'i' in out.split()[0]


def _ui_patch_state():
    vs = _read_text(VIEW_SECURITY)
    fh = _read_text(FIREWALL_HTML)
    idx = _read_text(INDEX_NEW_HTML)
    app = _read_text(APP_JS)
    return {
        'view_security_exists': os.path.exists(VIEW_SECURITY),
        'tab_present': '/*country_allow*/' in vs,
        'iframe_ok': '/country_allow/index.html' in vs,
        'anchor_present': (UI_ANCHOR in vs) or ('/*country_allow*/' in vs),
        'patchable': (UI_ANCHOR in vs) or ('/*country_allow*/' in vs),
        'legacy_tab': 'id="countryAllow"' in fh,
        'legacy_iframe_ok': '/country_allow/index.html' in fh,
        'cache_bust': bool(re.search(r'view-security\.js\?v=\d+', app)),
        'index_new_exists': os.path.exists(INDEX_NEW_HTML),
        'index_new_bust': bool(re.search(r'index\.js\?v=\d+', idx)),
    }


def _scheduler_state():
    out, err = _sh('systemctl is-enabled country-allow.service 2>/dev/null')
    cron_s = _read_text(CRON_FILE)
    return {
        'unit_exists': os.path.exists(UNIT_FILE),
        'unit_enabled': out.strip() == 'enabled',
        'cron_exists': os.path.exists(CRON_FILE),
        'cron_refresh': 'country_allow_cli.py refresh' in cron_s,
        'cron_ddns': 'country_allow_cli.py ddns' in cron_s,
    }


def _write_scheduler():
    """Recreate the systemd unit and cron file (idempotent)."""
    unit = (
        '[Unit]\n'
        'Description=country_allow (aaPanel plugin) - allow only selected countries\n'
        'After=network-online.target BT-FirewallServices.service\n'
        'Wants=network-online.target\n\n'
        '[Service]\n'
        'Type=oneshot\n'
        'ExecStart=/www/server/panel/pyenv/bin/python3 '
        '/www/server/panel/plugin/country_allow/country_allow_cli.py apply\n'
        'RemainAfterExit=yes\n\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )
    cron = (
        '# country_allow: refresh country IP lists daily at 04:15\n'
        '15 4 * * * root /www/server/panel/pyenv/bin/python3 '
        '/www/server/panel/plugin/country_allow/country_allow_cli.py refresh '
        '>> /www/server/panel/data/country_allow/cron.log 2>&1\n'
        '# country_allow: check dynamic DNS hostnames every minute (interval is enforced in config)\n'
        '* * * * * root /www/server/panel/pyenv/bin/python3 '
        '/www/server/panel/plugin/country_allow/country_allow_cli.py ddns '
        '>> /www/server/panel/data/country_allow/cron.log 2>&1\n'
    )
    changed = []
    try:
        cur = _read_text(UNIT_FILE)
        if cur != unit:
            with open(UNIT_FILE, 'w', encoding='utf-8') as f:
                f.write(unit)
            changed.append('systemd unit')
        _sh('systemctl daemon-reload >/dev/null 2>&1')
        out, err = _sh('systemctl is-enabled country-allow.service 2>/dev/null')
        if out.strip() != 'enabled':
            _sh('systemctl enable country-allow.service >/dev/null 2>&1')
            changed.append('systemd enable')
    except Exception:
        pass
    try:
        cur = _read_text(CRON_FILE)
        if cur != cron:
            with open(CRON_FILE, 'w', encoding='utf-8') as f:
                f.write(cron)
            try:
                os.chmod(CRON_FILE, 0o644)
            except Exception:
                pass
            changed.append('cron file')
    except Exception:
        pass
    return changed


def _fix_permissions():
    changed = []
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        if (os.stat(DATA_DIR).st_mode & 0o777) != 0o700:
            os.chmod(DATA_DIR, 0o700)
            changed.append('data dir permissions')
        for p in (CONFIG_FILE, META_FILE, LOG_FILE, COUNTRIES_FILE):
            if os.path.exists(p) and (os.stat(p).st_mode & 0o777) != 0o600:
                os.chmod(p, 0o600)
                changed.append('permissions: %s' % os.path.basename(p))
        if os.path.isdir(IPS_DIR):
            for fn in os.listdir(IPS_DIR):
                fp = os.path.join(IPS_DIR, fn)
                if os.path.isfile(fp) and (os.stat(fp).st_mode & 0o777) != 0o600:
                    os.chmod(fp, 0o600)
                    changed.append('permissions: ips/%s' % fn)
    except Exception:
        pass
    return changed


def _run_repair_script():
    """Run repair.sh (constant path). Returns (ok, output)."""
    script = os.path.join(PLUGIN_DIR, 'repair.sh')
    if not os.path.exists(script):
        return False, 'repair.sh not found'
    # temporarily lift immutable flag on the files we patch (restore afterwards)
    targets = [VIEW_SECURITY, APP_JS, INDEX_JS, INDEX_NEW_HTML, FIREWALL_HTML]
    lifted = []
    for p in targets:
        if os.path.exists(p) and _is_immutable(p):
            _sh('chattr -i %s 2>/dev/null' % shlex.quote(p))
            lifted.append(p)
    out, err = _sh('bash %s' % shlex.quote(script))
    for p in lifted:
        _sh('chattr +i %s 2>/dev/null' % shlex.quote(p))
    return (err == ''), (out + ('\n' + err if err else '')).strip()


def _diagnose_checks(cfg=None):
    cfg = cfg or _config()
    checks = []

    def add(cid, title, status, detail, advice='', fixable=False):
        checks.append({'id': cid, 'title': title, 'status': status, 'detail': detail,
                       'advice': advice, 'fixable': bool(fixable)})

    # 1) plugin files
    missing = [f for f in REQUIRED_FILES if not os.path.exists(os.path.join(PLUGIN_DIR, f))]
    if missing:
        add('plugin_files', 'Plugin files', 'error', 'Missing files: %s' % ', '.join(missing),
            'Please reinstall the plugin via App Store > /softs/third > Import plugins.', False)
    else:
        add('plugin_files', 'Plugin files', 'ok', 'All required plugin files are present.')

    # 2) permissions
    loose = []
    try:
        if os.path.isdir(DATA_DIR) and (os.stat(DATA_DIR).st_mode & 0o777) != 0o700:
            loose.append('data dir')
        for p in (CONFIG_FILE, META_FILE, LOG_FILE, COUNTRIES_FILE):
            if os.path.exists(p) and (os.stat(p).st_mode & 0o777) != 0o600:
                loose.append(os.path.basename(p))
        if os.path.isdir(IPS_DIR):
            for fn in os.listdir(IPS_DIR):
                fp = os.path.join(IPS_DIR, fn)
                if os.path.isfile(fp) and (os.stat(fp).st_mode & 0o777) != 0o600:
                    loose.append('ips/' + fn)
    except Exception:
        pass
    if loose:
        add('permissions', 'File permissions', 'warn', 'Loose permissions: %s' % ', '.join(loose[:8]),
            'Click Fix issues to set file permissions to 0600 and directory permissions to 0700.', True)
    else:
        add('permissions', 'File permissions', 'ok', 'Data files use restrictive permissions (0600/0700).')

    # 3) config validity
    raw = _load_json(CONFIG_FILE, None)
    invalid = []
    if isinstance(raw, dict):
        for c in (raw.get('countries') if isinstance(raw.get('countries'), list) else []):
            if not _valid_cc(c):
                invalid.append('country %r' % (c,))
        for ip in (raw.get('whitelist') if isinstance(raw.get('whitelist'), list) else []):
            if not _valid_network(ip):
                invalid.append('whitelist %r' % (ip,))
        for e in (raw.get('custom') if isinstance(raw.get('custom'), list) else []):
            if not isinstance(e, dict) or not _valid_network(e.get('ip')):
                invalid.append('custom %r' % (e,))
        for e in (raw.get('ddns') if isinstance(raw.get('ddns'), list) else []):
            if not isinstance(e, dict) or not _valid_host(e.get('host')):
                invalid.append('ddns %r' % (e,))
        if raw.get('ddns_interval') is not None:
            try:
                iv = int(raw.get('ddns_interval'))
                if iv < DDNS_INTERVAL_MIN or iv > DDNS_INTERVAL_MAX:
                    invalid.append('ddns_interval %r' % (raw.get('ddns_interval'),))
            except Exception:
                invalid.append('ddns_interval %r' % (raw.get('ddns_interval'),))
    elif raw is not None:
        invalid.append('config root')
    if invalid:
        add('config', 'Configuration', 'warn', 'Invalid or non-normalized values: %s' % ', '.join(invalid[:6]),
            'Click Fix issues to normalize and clean up the configuration values.', True)
    else:
        add('config', 'Configuration', 'ok', 'Configuration is valid and normalized.')

    # 4) rules state
    enabled = bool(cfg.get('enabled'))
    v4_chain = _chain_exists('v4'); v4_hook = _input_hooked('v4')
    v4_set = _ipset_exists(IPSET); v4_cnt = _ipset_count(IPSET)
    v6_chain = _chain_exists('v6'); v6_hook = _input_hooked('v6')
    v6_set = _ipset_exists(IPSET6); v6_cnt = _ipset_count(IPSET6)
    versions = cfg.get('ip_versions') or []
    if enabled:
        problems = []
        if 'v4' in versions and (not v4_chain or not v4_hook or not v4_set or v4_cnt == 0):
            problems.append('IPv4 rules incomplete')
        if 'v6' in versions and _has_tool('ip6tables') and (not v6_chain or not v6_hook or not v6_set or v6_cnt == 0):
            problems.append('IPv6 rules incomplete')
        if not cfg.get('countries'):
            problems.append('no countries selected')
        if not problems:
            if 'v4' in versions and not _chain_matches_config(cfg, 'v4'):
                problems.append('IPv4 chain does not match the configured port policy')
            if 'v6' in versions and _has_tool('ip6tables') and not _chain_matches_config(cfg, 'v6'):
                problems.append('IPv6 chain does not match the configured port policy')
        if problems:
            add('rules', 'Firewall rules', 'error', '; '.join(problems),
                'Click Fix issues to rebuild the ipset and iptables rules from the current configuration.', True)
        else:
            add('rules', 'Firewall rules', 'ok', 'IPv4 %d entries, IPv6 %d entries; chain hooked at INPUT and matches the port policy.' % (v4_cnt, v6_cnt))
    else:
        leftovers = []
        if v4_chain or v4_set:
            leftovers.append('IPv4')
        if v6_chain or v6_set:
            leftovers.append('IPv6')
        if leftovers:
            add('rules', 'Firewall rules', 'warn', 'Protection is disabled but leftover rules exist (%s).' % ', '.join(leftovers),
                'Click Fix issues to remove the leftover rules, or enable protection again from the settings page.', True)
        else:
            add('rules', 'Firewall rules', 'ok', 'Protection is disabled; no leftover rules.')

    # 4b) port policy
    pr = cfg.get('port_rules') or []
    open_ports = [e for e in pr if e.get('access') == 'all']
    restricted = [e for e in pr if e.get('access') == 'countries']
    fmt = lambda e: '%s/%s' % (e.get('port'), e.get('proto'))
    policy_detail = 'Open ports: %s; restricted ports: %s; default for unlisted ports: %s.' % (
        ', '.join(fmt(e) for e in open_ports) or 'none',
        ', '.join(fmt(e) for e in restricted) or 'none',
        'allow all countries' if cfg.get('default_access') == 'all' else 'selected countries only')
    admin_ports = ('22', '21', '23', '888', _panel_port())
    risky = []
    for e in open_ports:
        for ap in admin_ports:
            if _port_covers(e.get('port', ''), ap):
                risky.append(fmt(e))
                break
    if risky:
        add('port_policy', 'Port policy', 'warn',
            '%s Administrative ports are open to all countries: %s.' % (policy_detail, ', '.join(risky)),
            'Please confirm that the administrative services on these ports use strong authentication, or restrict them to selected countries or the whitelist.', False)
    else:
        add('port_policy', 'Port policy', 'ok', policy_detail)

    # 5) UI patch
    ui = _ui_patch_state()
    if ui['tab_present'] and ui['iframe_ok'] and ui['legacy_tab'] and ui['legacy_iframe_ok']:
        add('ui_patch', 'Firewall tab integration', 'ok', 'Country Allow tab is present in the firewall page.')
    elif ui['anchor_present']:
        add('ui_patch', 'Firewall tab integration', 'error', 'Firewall tab patch is missing or outdated.',
            'Click Fix issues to re-apply the Firewall page patch (the panel will restart automatically).', True)
    else:
        add('ui_patch', 'Firewall tab integration', 'error', 'Patch anchor not found in view-security.js (panel version may have changed).',
            'Please update the plugin or run repair.sh after updating the panel.', False)

    # 6) panel compatibility
    pv = _panel_version()
    has_get_config_html = 'def getConfigHtml' in _read_text(PANEL_PLUGIN_V2)
    if ui['anchor_present'] and has_get_config_html:
        add('compatibility', 'Panel compatibility', 'ok',
            'aaPanel %s — compatible with the current patch anchors.' % (pv or 'unknown'))
    else:
        add('compatibility', 'Panel compatibility', 'warn',
            'aaPanel %s — one or more patch anchors were not found.' % (pv or 'unknown'),
            'After updating the panel, please run diagnostics and click Fix issues again.', False)

    # 7) scheduler
    sc = _scheduler_state()
    if sc['unit_exists'] and sc['unit_enabled'] and sc['cron_exists'] and sc['cron_refresh'] and sc['cron_ddns']:
        add('scheduler', 'Scheduled tasks', 'ok', 'systemd unit enabled; daily refresh and DDNS cron are installed.')
    else:
        miss = []
        if not sc['unit_exists'] or not sc['unit_enabled']:
            miss.append('systemd unit')
        if not sc['cron_exists'] or not sc['cron_refresh']:
            miss.append('refresh cron')
        if not sc['cron_exists'] or not sc['cron_ddns']:
            miss.append('ddns cron')
        add('scheduler', 'Scheduled tasks', 'warn', 'Missing or disabled: %s' % ', '.join(miss),
            'Click Fix issues to recreate the systemd unit and cron entries.', True)

    # 8) IP lists
    stale = []
    missing_lists = []
    now = int(time.time())
    for cc in cfg.get('countries') or []:
        for v in (cfg.get('ip_versions') or []):
            ips = _load_ips(cc, v)
            if not ips:
                missing_lists.append('%s %s' % (cc, v))
                continue
            path = _ips_path(cc, v)
            try:
                if now - int(os.path.getmtime(path)) > 48 * 3600:
                    stale.append('%s %s' % (cc, v))
            except Exception:
                pass
    for v in (cfg.get('cloudflare') or []):
        if not _load_cf(v):
            missing_lists.append('cloudflare %s' % v)
    if missing_lists:
        add('ip_lists', 'IP lists', 'warn', 'Missing cached lists: %s' % ', '.join(missing_lists[:8]),
            'Click Fix issues to download the latest IP lists from ipdeny.com.', True)
    elif stale:
        add('ip_lists', 'IP lists', 'warn', 'Lists older than 48 hours: %s' % ', '.join(stale[:8]),
            'Click Fix issues or Refresh IP lists to update the cached ranges.', True)
    else:
        add('ip_lists', 'IP lists', 'ok', 'All required IP lists are cached and up to date.')

    # 9) DDNS
    ddns_bad = [e['host'] for e in (cfg.get('ddns') or []) if not e.get('ok') or not e.get('last_ip')]
    if ddns_bad:
        add('ddns', 'Dynamic DNS', 'warn', 'Unresolved or failed hostnames: %s' % ', '.join(ddns_bad[:8]),
            'Please verify the hostname and click Fix issues to resolve it again (default every 5 minutes).', True)
    elif cfg.get('ddns'):
        add('ddns', 'Dynamic DNS', 'ok', '%d hostname(s) resolved; interval %d minute(s).' % (
            len(cfg['ddns']), cfg.get('ddns_interval', DDNS_INTERVAL_DEFAULT)))
    else:
        add('ddns', 'Dynamic DNS', 'ok', 'No dynamic DNS entries configured.')

    # 10) pending confirmation
    pc = cfg.get('pending_confirm')
    if pc and int(pc) > now:
        add('pending_confirm', 'Pending confirmation', 'warn',
            'Rules are awaiting confirmation (%ds remaining).' % (int(pc) - now),
            'Please open the Country Allow page and click Confirm within the time limit, otherwise the rules will be rolled back automatically.', False)

    # 11) immutable flags
    imm = []
    for p in (VIEW_SECURITY, APP_JS, INDEX_JS, INDEX_NEW_HTML, FIREWALL_HTML):
        if os.path.exists(p) and _is_immutable(p):
            imm.append(os.path.basename(p))
    if imm:
        add('immutable', 'Immutable attributes', 'warn', 'Immutable flag set on: %s' % ', '.join(imm),
            'The immutable attribute may cause the Firewall page patch to fail. Click Fix issues to temporarily lift and restore it automatically.', True)

    # 12) whitelist / admin access safety
    cip = _client_ip()
    if enabled:
        if not (cfg.get('whitelist') or cfg.get('custom') or cfg.get('ddns')):
            add('whitelist', 'Admin access safety', 'warn', 'No whitelist or custom entries are configured.',
                'It is recommended to add an administrator IP or a DDNS hostname to the allowlist before enabling protection to avoid locking yourself out.', True)
        elif cip and not _ip_in_allow_entries(cip, cfg):
            add('whitelist', 'Admin access safety', 'warn', 'Your current IP (%s) is not covered by the whitelist, custom allowlist or DDNS entries.' % cip,
                'It is recommended to add your current IP address to the whitelist.', True)
        else:
            add('whitelist', 'Admin access safety', 'ok', 'Whitelist/custom entries are configured.')
    else:
        add('whitelist', 'Admin access safety', 'ok', 'Whitelist/custom entries are configured.')

    # 13) log size
    try:
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 1024 * 1024:
            add('log', 'Activity log', 'info', 'Log file exceeds 1 MB; it will be rotated automatically.')
    except Exception:
        pass

    summary = {'ok': 0, 'warn': 0, 'error': 0, 'info': 0}
    for c in checks:
        summary[c['status']] = summary.get(c['status'], 0) + 1
    return checks, summary


# ── DDNS ───────────────────────────────────────────────────────────────────

def _resolve_host(host):
    """Resolve a hostname to a list of IPs (A + AAAA) using the system resolver."""
    host = _valid_host(host)
    if not host:
        return []
    ips = []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        for fam, _, _, _, sockaddr in infos:
            if fam not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = _valid_ip(sockaddr[0])
            if ip and ip not in ips:
                ips.append(ip)
    except Exception:
        return []
    return ips


def _ddns_due(entry, interval, now=None):
    now = int(now or time.time())
    last = int(entry.get('last_checked') or 0)
    if last <= 0:
        return True
    return now - last >= interval * 60


def _ddns_check(cfg, force=False, apply=True):
    """Resolve all DDNS hostnames that are due; replace old IP with the new one."""
    with LOCK:
        now = int(time.time())
        interval = _valid_interval(cfg.get('ddns_interval'))
        changed = False
        results = []
        for e in cfg.get('ddns') or []:
            if not isinstance(e, dict):
                continue
            host = _valid_host(e.get('host'))
            if not host:
                continue
            if not force and not _ddns_due(e, interval, now):
                continue
            ips = _resolve_host(host)
            old_ip = _valid_ip(e.get('last_ip'))
            new_ip = ips[0] if ips else ''
            e['last_checked'] = now
            if new_ip:
                e['ok'] = True
                if new_ip != old_ip:
                    e['last_ip'] = new_ip
                    changed = True
                    _log('ddns %s: %s -> %s' % (host, old_ip or '-', new_ip))
                results.append({'host': host, 'ip': new_ip, 'ok': True, 'changed': new_ip != old_ip})
            else:
                # resolution failed -> keep previous IP
                e['ok'] = False
                results.append({'host': host, 'ip': old_ip, 'ok': False, 'changed': False})
                _log('ddns %s: resolve failed (keeping %s)' % (host, old_ip or '-'))
        if results:
            cfg['ddns'] = cfg.get('ddns') or []
            _save_config(cfg)
        if changed and apply and cfg.get('enabled'):
            _apply_all(cfg)
        return {'results': results, 'changed': changed}


# ── plugin entry ───────────────────────────────────────────────────────────

class country_allow_main:
    _plugin_path = PLUGIN_DIR

    def index(self, args):
        # Served via /country_allow/index.html (stype=html): panel renders
        # templates/index.html with this dict as `data` (no CSRF header needed
        # for the iframe GET). The template embeds data.token as x-http-token.
        token = ''
        try:
            token = public.get_csrf_sess_html_token_value() or ''
        except Exception:
            pass
        return {'token': token}

    def get_status(self, args):
        try:
            cfg = _config()
            meta = _load_json(META_FILE, {})
            if not isinstance(meta, dict):
                meta = {}
            cm = _countries_meta()
            cf_meta = meta.get('cloudflare') if isinstance(meta.get('cloudflare'), dict) else {}
            return _ok({
                'enabled': bool(cfg.get('enabled')),
                'countries': cfg.get('countries', []),
                'whitelist': cfg.get('whitelist', []),
                'custom': cfg.get('custom', []),
                'ddns': cfg.get('ddns', []),
                'ddns_interval': cfg.get('ddns_interval', DDNS_INTERVAL_DEFAULT),
                'ip_versions': cfg.get('ip_versions', []),
                'cloudflare': cfg.get('cloudflare', []),
                'port_rules': cfg.get('port_rules', []),
                'default_access': cfg.get('default_access', 'countries'),
                'panel_port': _panel_port(),
                'cloudflare_meta': cf_meta,
                'last_refresh': cfg.get('last_refresh', 0),
                'pending_confirm': cfg.get('pending_confirm'),
                'now': int(time.time()),
                'rollback_seconds': ROLLBACK_SECONDS,
                'ipset_exists': _ipset_exists(IPSET),
                'ipset_count': _ipset_count(IPSET),
                'chain_exists': _chain_exists('v4'),
                'input_hooked': _input_hooked('v4'),
                'ipset6_exists': _ipset_exists(IPSET6),
                'ipset6_count': _ipset_count(IPSET6),
                'chain6_exists': _chain_exists('v6'),
                'input6_hooked': _input_hooked('v6'),
                'countries_updated': cm['updated'],
                'countries_source': cm['source'],
                'countries_count': cm['count'],
                'meta': meta,
                'client_ip': _client_ip(args),
            })
        except Exception as e:
            return _err(str(e))

    def get_countries(self, args):
        try:
            cfg = _config()
            meta = _load_json(META_FILE, {})
            if not isinstance(meta, dict):
                meta = {}
            force = str(getattr(args, 'force', '') or '').lower() in ('1', 'true', 'yes')
            sel = set(cfg.get('countries', []))
            out = []
            for c in _country_list(force=force):
                brief = _valid_cc(c.get('brief'))
                if not brief:
                    continue
                m = meta.get(brief)
                if not isinstance(m, dict):
                    m = {}
                v4 = m.get('v4', {}) if isinstance(m.get('v4'), dict) else {}
                v6 = m.get('v6', {}) if isinstance(m.get('v6'), dict) else {}
                out.append({
                    'brief': brief,
                    'name': _clean_text(c.get('name'), 100) or brief,
                    'selected': brief in sel,
                    'v4_count': int(v4.get('count', 0) or 0),
                    'v6_count': int(v6.get('count', 0) or 0),
                    'v4_last_modified': _clean_text(v4.get('last_modified', ''), 64),
                    'v6_last_modified': _clean_text(v6.get('last_modified', ''), 64),
                })
            out.sort(key=lambda x: x['name'])
            return _ok(out)
        except Exception as e:
            return _err(str(e))

    def get_country_ips(self, args):
        try:
            cc = _valid_cc(getattr(args, 'cc', ''))
            if not cc:
                return _err('Invalid country code')
            version = _valid_version(getattr(args, 'version', 'v4')) or 'v4'
            ips = _load_ips(cc, version)
            meta = _load_json(META_FILE, {})
            entry = meta.get(cc) if isinstance(meta, dict) and isinstance(meta.get(cc), dict) else {}
            vm = entry.get(version) if isinstance(entry.get(version), dict) else {}
            return _ok({
                'cc': cc,
                'version': version,
                'count': len(ips),
                'ips': ips[:MAX_ZONE_ENTRIES],
                'last_modified': _clean_text(vm.get('last_modified', ''), 64),
                'updated': int(vm.get('updated', 0) or 0),
            })
        except Exception as e:
            return _err(str(e))

    def save_config(self, args):
        try:
            with LOCK:
                cfg = _config()
                raw_countries = getattr(args, 'countries', None)
                countries = _parse_list(raw_countries) if raw_countries is not None else list(cfg.get('countries') or [])
                raw_whitelist = getattr(args, 'whitelist', None)
                whitelist = _parse_list(raw_whitelist) if raw_whitelist is not None else list(cfg.get('whitelist') or [])
                raw_versions = getattr(args, 'ip_versions', None)
                versions = _parse_list(raw_versions) if raw_versions is not None else []
                raw_cf = getattr(args, 'cloudflare', None)
                cf = _parse_list(raw_cf) if raw_cf is not None else []
                valid = {_valid_cc(c.get('brief')) for c in _country_list()} - {''}
                clean_countries = []
                for c in countries:
                    cc = _valid_cc(c)
                    if not cc:
                        return _err('Invalid country code: %s' % _clean_text(c, 16))
                    if valid and cc not in valid:
                        continue
                    if cc not in clean_countries:
                        clean_countries.append(cc)
                clean_countries = clean_countries[:MAX_COUNTRIES]
                clean_wl = []
                for ip in whitelist:
                    n = _valid_network(ip)
                    if not n:
                        return _err('Invalid whitelist IP/CIDR: %s' % _clean_text(ip, 64))
                    if n not in clean_wl:
                        clean_wl.append(n)
                if len(clean_wl) > MAX_ALLOW_ENTRIES:
                    return _err('Too many whitelist entries (max %d)' % MAX_ALLOW_ENTRIES)
                if versions:
                    versions = [v for v in versions if v in VERSIONS]
                    if not versions:
                        return _err('ip_versions must be v4 and/or v6')
                    cfg['ip_versions'] = [v for v in VERSIONS if v in versions]
                if raw_cf is not None:
                    cfg['cloudflare'] = [v for v in VERSIONS if v in cf]
                pr_raw = getattr(args, 'port_rules', None)
                pr, pr_err = _parse_port_rules(pr_raw)
                if pr_err:
                    return _err(pr_err)
                if pr is not None:
                    cfg['port_rules'] = pr
                da_raw = getattr(args, 'default_access', None)
                if da_raw is not None and str(da_raw).strip() != '':
                    da = _valid_access(da_raw)
                    if not da:
                        return _err('default_access must be "countries" or "all"')
                    cfg['default_access'] = da
                cfg['countries'] = clean_countries
                cfg['whitelist'] = clean_wl
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                    _log('config saved + re-applied: countries=%s versions=%s cloudflare=%s ports=%d default=%s' % (
                        clean_countries, cfg['ip_versions'], cfg['cloudflare'], len(cfg['port_rules']), cfg['default_access']))
                else:
                    _log('config saved: countries=%s versions=%s cloudflare=%s ports=%d default=%s' % (
                        clean_countries, cfg['ip_versions'], cfg['cloudflare'], len(cfg['port_rules']), cfg['default_access']))
                return _ok({
                    'countries': cfg['countries'],
                    'whitelist': cfg['whitelist'],
                    'ip_versions': cfg['ip_versions'],
                    'cloudflare': cfg['cloudflare'],
                    'port_rules': cfg['port_rules'],
                    'default_access': cfg['default_access'],
                })
        except Exception as e:
            _log('save_config failed: %s' % e)
            return _err(str(e))

    def enable(self, args):
        try:
            with LOCK:
                cfg = _config()
                countries = cfg.get('countries') or []
                if not countries:
                    return _err('Please select at least one country first')
                if not cfg.get('ip_versions'):
                    return _err('Please select at least one IP version (IPv4/IPv6)')
                for cc in countries:
                    for v in cfg['ip_versions']:
                        if not _load_ips(cc, v):
                            try:
                                _refresh_country(cc, v)
                            except Exception as e:
                                _log('no %s list for %s: %s' % (v, cc, e))
                for v in cfg.get('cloudflare', []):
                    if not _load_cf(v):
                        try:
                            _refresh_cf(v)
                        except Exception as e:
                            _log('no Cloudflare %s list: %s' % (v, e))
                ip = _client_ip(args)
                counts = _apply_all(cfg, ip)
                cfg['enabled'] = True
                cfg['last_refresh'] = int(time.time())
                cfg['pending_confirm'] = int(time.time()) + ROLLBACK_SECONDS
                _save_config(cfg)
                _start_rollback_timer()
                _log('enabled: countries=%s versions=%s entries=%s whitelist=%s' % (countries, cfg['ip_versions'], counts, cfg['whitelist']))
                return _ok({
                    'enabled': True,
                    'ipset_count': counts['v4'],
                    'ipset6_count': counts['v6'],
                    'pending_confirm': cfg['pending_confirm'],
                    'rollback_seconds': ROLLBACK_SECONDS,
                })
        except Exception as e:
            _log('enable failed: %s' % e)
            return _err(str(e))

    def confirm_apply(self, args):
        try:
            with LOCK:
                cfg = _config()
                cfg['pending_confirm'] = None
                _save_config(cfg)
                _log('confirmed')
                return _ok({'enabled': bool(cfg.get('enabled'))})
        except Exception as e:
            return _err(str(e))

    def rollback(self, args):
        try:
            with LOCK:
                _remove_rules()
                cfg = _config()
                cfg['enabled'] = False
                cfg['pending_confirm'] = None
                _save_config(cfg)
                _log('rollback: rules removed')
                return _ok({'enabled': False})
        except Exception as e:
            return _err(str(e))

    def disable(self, args):
        try:
            with LOCK:
                _remove_rules()
                cfg = _config()
                cfg['enabled'] = False
                cfg['pending_confirm'] = None
                _save_config(cfg)
                _log('disabled: rules removed')
                return _ok({'enabled': False})
        except Exception as e:
            _log('disable failed: %s' % e)
            return _err(str(e))

    def refresh_ips(self, args):
        try:
            with LOCK:
                cfg = _config()
                countries = _parse_list(getattr(args, 'countries', None)) or cfg.get('countries', [])
                versions = _parse_list(getattr(args, 'ip_versions', None)) or cfg.get('ip_versions', [])
                versions = [v for v in versions if v in VERSIONS] or list(VERSIONS)
                clean_countries = []
                for c in countries:
                    cc = _valid_cc(c)
                    if cc and cc not in clean_countries:
                        clean_countries.append(cc)
                clean_countries = clean_countries[:MAX_COUNTRIES]
                result = {}
                errors = {}
                try:
                    _country_list(force=True)
                except Exception as e:
                    _log('country list refresh failed: %s' % e)
                for cc in clean_countries:
                    for v in versions:
                        try:
                            r = _refresh_country(cc, v)
                            errs = r.pop('errors', {}) if isinstance(r, dict) else {}
                            if r:
                                result.setdefault(cc, {}).update(r)
                            if errs:
                                errors.setdefault(cc, {}).update(errs)
                        except Exception as e:
                            errors.setdefault(cc, {})[v] = _clean_text(str(e), 200)
                cf_versions = _parse_list(getattr(args, 'cloudflare', None)) or cfg.get('cloudflare', [])
                for v in cf_versions:
                    if v not in VERSIONS:
                        continue
                    try:
                        result.setdefault('cloudflare', {})[v] = _refresh_cf(v)
                    except Exception as e:
                        errors.setdefault('cloudflare', {})[v] = _clean_text(str(e), 200)
                if cfg.get('enabled') and result:
                    _apply_all(cfg, _client_ip(args))
                cfg['last_refresh'] = int(time.time())
                _save_config(cfg)
                _log('refresh_ips: ok=%s errors=%s' % (result, errors))
                return _ok({'refreshed': result, 'errors': errors, 'last_refresh': cfg['last_refresh']})
        except Exception as e:
            _log('refresh_ips failed: %s' % e)
            return _err(str(e))

    def get_rules(self, args):
        try:
            out, err = _sh('iptables -w -S %s' % CHAIN)
            out6, err6 = _sh('ip6tables -w -S %s' % CHAIN)
            ipset_out, ipset_err = _sh('ipset list %s' % IPSET)
            ipset6_out, ipset6_err = _sh('ipset list %s' % IPSET6)
            return _ok({
                'chain': out.splitlines() if out else [],
                'chain_error': err,
                'chain6': out6.splitlines() if out6 else [],
                'chain6_error': err6,
                'ipset': ipset_out.splitlines()[:20],
                'ipset_error': ipset_err,
                'ipset6': ipset6_out.splitlines()[:20],
                'ipset6_error': ipset6_err,
                'input_hooked': _input_hooked('v4'),
                'input6_hooked': _input_hooked('v6'),
            })
        except Exception as e:
            return _err(str(e))

    def add_whitelist(self, args):
        try:
            with LOCK:
                ip = _valid_network(getattr(args, 'ip', ''))
                if not ip:
                    return _err('Invalid IP/CIDR: %s' % _clean_text(getattr(args, 'ip', ''), 64))
                cfg = _config()
                if ip not in cfg['whitelist']:
                    if len(cfg['whitelist']) >= MAX_ALLOW_ENTRIES:
                        return _err('Too many whitelist entries (max %d)' % MAX_ALLOW_ENTRIES)
                    cfg['whitelist'].append(ip)
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('whitelist add: %s' % ip)
                return _ok({'whitelist': cfg['whitelist']})
        except Exception as e:
            return _err(str(e))

    def del_whitelist(self, args):
        try:
            with LOCK:
                ip = _valid_network(getattr(args, 'ip', ''))
                if not ip:
                    return _err('Invalid IP/CIDR')
                cfg = _config()
                if ip in cfg['whitelist']:
                    cfg['whitelist'].remove(ip)
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('whitelist del: %s' % ip)
                return _ok({'whitelist': cfg['whitelist']})
        except Exception as e:
            return _err(str(e))

    # ── custom allowlist (IP/CIDR + comment) ───────────────────────────────

    def add_custom(self, args):
        try:
            with LOCK:
                ip = _valid_network(getattr(args, 'ip', ''))
                if not ip:
                    return _err('Invalid IP/CIDR: %s' % _clean_text(getattr(args, 'ip', ''), 64))
                comment = _clean_text(getattr(args, 'comment', ''))
                cfg = _config()
                for e in cfg['custom']:
                    if e['ip'] == ip:
                        e['comment'] = comment
                        break
                else:
                    if len(cfg['custom']) >= MAX_ALLOW_ENTRIES:
                        return _err('Too many custom entries (max %d)' % MAX_ALLOW_ENTRIES)
                    cfg['custom'].append({'ip': ip, 'comment': comment})
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('custom add: %s (%s)' % (ip, comment))
                return _ok({'custom': cfg['custom']})
        except Exception as e:
            return _err(str(e))

    def del_custom(self, args):
        try:
            with LOCK:
                ip = _valid_network(getattr(args, 'ip', ''))
                if not ip:
                    return _err('Invalid IP/CIDR')
                cfg = _config()
                cfg['custom'] = [e for e in cfg['custom'] if e['ip'] != ip]
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('custom del: %s' % ip)
                return _ok({'custom': cfg['custom']})
        except Exception as e:
            return _err(str(e))

    # ── port policy ────────────────────────────────────────────────────────

    def add_port_rule(self, args):
        try:
            with LOCK:
                port = _valid_port(getattr(args, 'port', ''))
                if not port:
                    return _err('Invalid port or range (use 25 or 8000-8100): %s' % _clean_text(getattr(args, 'port', ''), 32))
                proto = _valid_proto(getattr(args, 'proto', 'tcp') or 'tcp')
                if not proto:
                    return _err('Invalid protocol (tcp, udp or both)')
                access = _valid_access(getattr(args, 'access', '') or '')
                if not access:
                    return _err('Invalid access (all or countries)')
                comment = _clean_text(getattr(args, 'comment', ''))
                cfg = _config()
                for e in cfg['port_rules']:
                    if e['port'] == port and e['proto'] == proto:
                        e['access'] = access
                        e['comment'] = comment
                        break
                else:
                    if len(cfg['port_rules']) >= MAX_PORT_RULES:
                        return _err('Too many port rules (max %d)' % MAX_PORT_RULES)
                    cfg['port_rules'].append({'port': port, 'proto': proto, 'access': access, 'comment': comment})
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('port rule add: %s/%s access=%s (%s)' % (port, proto, access, comment))
                return _ok({'port_rules': cfg['port_rules'], 'default_access': cfg['default_access']})
        except Exception as e:
            return _err(str(e))

    def del_port_rule(self, args):
        try:
            with LOCK:
                port = _valid_port(getattr(args, 'port', ''))
                proto = _valid_proto(getattr(args, 'proto', 'tcp') or 'tcp')
                if not port or not proto:
                    return _err('Invalid port or protocol')
                cfg = _config()
                cfg['port_rules'] = [e for e in cfg['port_rules'] if not (e['port'] == port and e['proto'] == proto)]
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('port rule del: %s/%s' % (port, proto))
                return _ok({'port_rules': cfg['port_rules'], 'default_access': cfg['default_access']})
        except Exception as e:
            return _err(str(e))

    def set_default_access(self, args):
        try:
            with LOCK:
                access = _valid_access(getattr(args, 'access', ''))
                if not access:
                    return _err('Invalid access (all or countries)')
                cfg = _config()
                cfg['default_access'] = access
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('default access set: %s' % access)
                return _ok({'port_rules': cfg['port_rules'], 'default_access': cfg['default_access']})
        except Exception as e:
            return _err(str(e))

    def apply_mail_preset(self, args):
        try:
            with LOCK:
                cfg = _config()
                for port, proto, access, comment in MAIL_PRESET:
                    for e in cfg['port_rules']:
                        if e['port'] == port and e['proto'] == proto:
                            e['access'] = access
                            e['comment'] = comment
                            break
                    else:
                        if len(cfg['port_rules']) >= MAX_PORT_RULES:
                            break
                        cfg['port_rules'].append({'port': port, 'proto': proto, 'access': access, 'comment': comment})
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('mail server preset applied: ports=%d' % len(cfg['port_rules']))
                return _ok({'port_rules': cfg['port_rules'], 'default_access': cfg['default_access']})
        except Exception as e:
            return _err(str(e))

    # ── dynamic DNS ────────────────────────────────────────────────────────

    def add_ddns(self, args):
        try:
            with LOCK:
                host = _valid_host(getattr(args, 'host', ''))
                if not host:
                    return _err('Invalid hostname: %s' % _clean_text(getattr(args, 'host', ''), 64))
                comment = _clean_text(getattr(args, 'comment', ''))
                cfg = _config()
                existing = next((e for e in cfg['ddns'] if e['host'] == host), None)
                if existing:
                    existing['comment'] = comment
                else:
                    if len(cfg['ddns']) >= MAX_DDNS:
                        return _err('Too many DDNS entries (max %d)' % MAX_DDNS)
                    cfg['ddns'].append({'host': host, 'comment': comment, 'last_ip': '', 'last_checked': 0, 'ok': False})
                _save_config(cfg)
                _ddns_check(cfg, force=True, apply=True)
                return _ok({'ddns': cfg['ddns']})
        except Exception as e:
            return _err(str(e))

    def del_ddns(self, args):
        try:
            with LOCK:
                host = _valid_host(getattr(args, 'host', ''))
                if not host:
                    return _err('Invalid hostname')
                cfg = _config()
                cfg['ddns'] = [e for e in cfg['ddns'] if e['host'] != host]
                _save_config(cfg)
                if cfg.get('enabled'):
                    _apply_all(cfg, _client_ip(args))
                _log('ddns del: %s' % host)
                return _ok({'ddns': cfg['ddns']})
        except Exception as e:
            return _err(str(e))

    def set_ddns_interval(self, args):
        try:
            with LOCK:
                raw = str(getattr(args, 'interval', '') or '').strip()
                try:
                    interval = int(raw)
                except Exception:
                    interval = 0
                if interval < DDNS_INTERVAL_MIN or interval > DDNS_INTERVAL_MAX:
                    return _err('Interval must be %d-%d minutes' % (DDNS_INTERVAL_MIN, DDNS_INTERVAL_MAX))
                cfg = _config()
                cfg['ddns_interval'] = interval
                _save_config(cfg)
                _log('ddns interval set: %d min' % interval)
                return _ok({'ddns_interval': interval})
        except Exception as e:
            return _err(str(e))

    def check_ddns(self, args):
        try:
            with LOCK:
                cfg = _config()
                r = _ddns_check(cfg, force=True, apply=True)
                return _ok({'ddns': cfg['ddns'], 'results': r.get('results', []), 'changed': r.get('changed', False)})
        except Exception as e:
            return _err(str(e))

    # ── diagnostics / repair (Setting popup) ───────────────────────────────

    def diagnose(self, args):
        try:
            with LOCK:
                cfg = _config()
                checks, summary = _diagnose_checks(cfg)
                return _ok({
                    'checks': checks,
                    'summary': summary,
                    'panel_version': _panel_version(),
                    'version': _plugin_version(),
                    'compatible': summary.get('error', 0) == 0,
                    'enabled': bool(cfg.get('enabled')),
                    'countries': len(cfg.get('countries') or []),
                    'ipset_count': _ipset_count(IPSET),
                    'ipset6_count': _ipset_count(IPSET6),
                    'client_ip': _client_ip(args),
                    'now': int(time.time()),
                })
        except Exception as e:
            return _err(str(e))

    def fix(self, args):
        try:
            with LOCK:
                cfg = _config()
                actions = []
                restart = False
                raw = _load_json(CONFIG_FILE, None)
                if isinstance(raw, dict) and raw != cfg:
                    _save_config(cfg)
                    actions.append('normalized configuration')
                actions.extend(_fix_permissions())
                ui = _ui_patch_state()
                if not (ui['tab_present'] and ui['iframe_ok'] and ui['legacy_tab'] and ui['legacy_iframe_ok']):
                    if ui['anchor_present']:
                        ok, out = _run_repair_script()
                        if ok:
                            actions.append('re-applied firewall UI patch')
                            restart = True
                        else:
                            actions.append('UI patch failed: %s' % _clean_text(out, 120))
                    else:
                        actions.append('UI patch anchor not found (manual repair required)')
                actions.extend(_write_scheduler())
                for cc in cfg.get('countries') or []:
                    for v in cfg.get('ip_versions') or []:
                        if not _load_ips(cc, v):
                            try:
                                _refresh_country(cc, v)
                                actions.append('refreshed %s %s' % (cc, v))
                            except Exception as e:
                                actions.append('refresh %s %s failed: %s' % (cc, v, _clean_text(str(e), 80)))
                for v in cfg.get('cloudflare') or []:
                    if not _load_cf(v):
                        try:
                            _refresh_cf(v)
                            actions.append('refreshed cloudflare %s' % v)
                        except Exception as e:
                            actions.append('refresh cloudflare %s failed: %s' % (v, _clean_text(str(e), 80)))
                if cfg.get('ddns'):
                    r = _ddns_check(cfg, force=True, apply=False)
                    if r.get('changed'):
                        actions.append('updated dynamic DNS addresses')
                cip = _client_ip(args)
                # re-apply rules if enabled and state is inconsistent
                if cfg.get('enabled'):
                    versions = cfg.get('ip_versions') or []
                    v4_ok = ('v4' not in versions) or (_chain_exists('v4') and _input_hooked('v4') and _ipset_exists(IPSET) and _ipset_count(IPSET) > 0 and _chain_matches_config(cfg, 'v4'))
                    v6_ok = ('v6' not in versions) or (not _has_tool('ip6tables')) or (_chain_exists('v6') and _input_hooked('v6') and _ipset_exists(IPSET6) and _ipset_count(IPSET6) > 0 and _chain_matches_config(cfg, 'v6'))
                    if not (v4_ok and v6_ok):
                        _apply_all(cfg, cip)
                        actions.append('re-applied firewall rules')
                else:
                    if _chain_exists('v4') or _chain_exists('v6') or _ipset_exists(IPSET) or _ipset_exists(IPSET6):
                        _remove_rules()
                        actions.append('removed leftover firewall rules')
                if restart:
                    _sh("nohup sh -c 'sleep 2; /etc/init.d/bt restart' >/dev/null 2>&1 &")
                checks, summary = _diagnose_checks(cfg)
                _log('fix: actions=%s restart=%s' % (actions, restart))
                return _ok({
                    'actions': actions,
                    'restart': restart,
                    'checks': checks,
                    'summary': summary,
                    'compatible': summary.get('error', 0) == 0,
                })
        except Exception as e:
            _log('fix failed: %s' % e)
            return _err(str(e))

    def get_log(self, args):
        try:
            lines = []
            if os.path.exists(LOG_FILE):
                with open(LOG_FILE, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.read().splitlines()[-MAX_LOG_LINES:]
            return _ok({'log': lines})
        except Exception as e:
            return _err(str(e))
