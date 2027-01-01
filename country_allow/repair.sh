#!/bin/bash
# Re-apply the UI patches (new SPA tab + legacy firewall.html tab).
# Safe to run repeatedly; also run after a panel update.
PANEL="${PANEL:-/www/server/panel}"
PY=/www/server/panel/pyenv/bin/python3
[ -x "$PY" ] || PY=python3
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# keep the /softs/third icon in sync after upgrades / panel updates
if [ -f "$SRC/icon.png" ] && [ -d "$PANEL/BTPanel/static/img/soft_ico" ]; then
    cp -f "$SRC/icon.png" "$PANEL/BTPanel/static/img/soft_ico/ico-country_allow.png" 2>/dev/null || true
    chmod 644 "$PANEL/BTPanel/static/img/soft_ico/ico-country_allow.png" 2>/dev/null || true
fi

"$PY" - "$PANEL" "$SRC" <<'PYEOF'
import sys, os, time, re, json

panel = sys.argv[1]
src = sys.argv[2]
ts = time.strftime('%Y%m%d%H%M%S')
changed = []

def _plugin_version():
    try:
        info = json.loads(open(os.path.join(src, 'info.json'), 'r', encoding='utf-8').read())
        return str(info.get('versions', '') or '').strip()
    except Exception:
        return ''

VER = _plugin_version()
IFRAME_SRC = '/country_allow/index.html' + (('?v=' + VER) if VER else '')

# 1) new SPA (Security -> Firewall): add tab entry next to "Area rules"
#    - label is dynamic: "Country allow: N" (N = selected countries)
#    - count comes from the iframe via postMessage, and from get_status on first render
#    - NOTE: do NOT use defineComponent (`v(...)`) here - the firewall setup() has a
#      local `let v = ...` declared later, so `v` is in TDZ at that point.
#      Use a plain component object wrapped in markRaw (`ve`).
vs = os.path.join(panel, 'BTPanel/static/vite/js/view-security.js')
if os.path.exists(vs):
    s = open(vs, 'r', encoding='utf-8').read()
    new_tab = (
        '{key:`country_allow`,'
        'get label(){'
        'if(!window.__caCountRef){'
        'window.__caCountRef=T(0);'
        'try{'
        'var el=document.getElementById(`request_token_head`);'
        'var tk=(el&&el.getAttribute)?(el.getAttribute(`token`)||``):``;'
        'fetch(`/country_allow/get_status.json`,{method:`POST`,credentials:`same-origin`,'
        'headers:{"x-http-token":tk,"Content-Type":`application/x-www-form-urlencoded`},body:``})'
        '.then(function(r){return r.json()})'
        '.then(function(r){var m=r&&r.message;if(m&&Array.isArray(m.countries))window.__caCountRef.value=m.countries.length})'
        '.catch(function(){})'
        '}catch(e){}'
        '}'
        'return `Country allow: `+(window.__caCountRef.value||0)'
        '},'
        'component:ve({__name:`country_allow`,setup(){'
        'if(!window.__caMsgBound){window.__caMsgBound=true;'
        'window.addEventListener(`message`,function(e){'
        'if(e&&e.data&&e.data.type===`country_allow_count`&&typeof e.data.count===`number`){'
        'if(!window.__caCountRef)window.__caCountRef=T(0);'
        'window.__caCountRef.value=Math.max(0,Math.min(9999,Math.floor(e.data.count)))'
        '}})'
        '}'
        'return()=>F(`iframe`,{src:`' + IFRAME_SRC + '`,'
        'style:`width:100%;height:calc(100vh - 170px);border:0`})'
        '}})}/*country_allow*/'
    )
    old_tab_re = re.compile(r'\{key:`country_allow`.*?/\*country_allow\*/', re.S)
    if 'country_allow' in s:
        if new_tab not in s:
            # upgrade old patch (TDZ fix / iframe URL fix / static label)
            open(vs + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
            s2 = old_tab_re.sub(new_tab, s, count=1)
            open(vs, 'w', encoding='utf-8').write(s2)
            changed.append('view-security.js (upgraded)')
        else:
            print('view-security.js: already patched')
    else:
        anchor = 'key:`area`,label:c(`Security.Firewall.index_10`,[0]),component:ve(wa)}]);'
        if anchor in s:
            ins = ('key:`area`,label:c(`Security.Firewall.index_10`,[0]),component:ve(wa)},'
                   + new_tab + ']);')
            open(vs + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
            open(vs, 'w', encoding='utf-8').write(s.replace(anchor, ins, 1))
            changed.append('view-security.js')
        else:
            print('WARN: anchor not found in view-security.js (panel version changed?)')
    # 1b) query.action watcher: allow /security/firewall?action=firewall-country-allow
    s = open(vs, 'r', encoding='utf-8').read()
    old_w = 'e===`firewall-area-add`&&(l.value=`area`)'
    new_w = 'e===`firewall-area-add`?l.value=`area`:e===`firewall-country-allow`&&(l.value=`country_allow`)'
    if old_w in s:
        open(vs + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
        open(vs, 'w', encoding='utf-8').write(s.replace(old_w, new_w, 1))
        changed.append('view-security.js (action watcher)')
else:
    print('WARN: view-security.js not found')

# 1c) home page / pinned software tile: open the firewall tab directly instead of
#     the diagnostics popup (the /softs/third Setting button still opens the popup)
HOME_CLICK = 'if(e.name===`country_allow`){window.location.href=`/security/firewall?action=firewall-country-allow`;return}'
home_pat = re.compile(
    r'(async function [A-Za-z_$][\w$]*\(e\)\{)'
    r'(\[`mysql`,`nginx`,`pureftpd`,`redis`,`mongodb`,`apache`,`memcached`,`openlitespeed`,`pdns`\]\.includes\(e\.name\)\?)'
)
for fn in ('app.js', 'app-legacy.js'):
    fp = os.path.join(panel, 'BTPanel/static/vite/js', fn)
    if not os.path.exists(fp):
        continue
    s = open(fp, 'r', encoding='utf-8').read()
    if HOME_CLICK in s:
        print(fn + ': home tile already patched')
        continue
    s2, n = home_pat.subn(lambda m: m.group(1) + HOME_CLICK + m.group(2), s, count=1)
    if n and s2 != s:
        open(fp + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
        open(fp, 'w', encoding='utf-8').write(s2)
        changed.append(fn + ' (home tile)')
    else:
        print('WARN: home tile anchor not found in ' + fn)

# 2) cache-bust view-security.js import in app.js
aj = os.path.join(panel, 'BTPanel/static/vite/js/app.js')
if os.path.exists(aj):
    s = open(aj, 'r', encoding='utf-8').read()
    s2, n = re.subn(r'view-security\.js\?v=[0-9]+', 'view-security.js?v=%d' % int(time.time()), s)
    if n and s2 != s:
        open(aj + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
        open(aj, 'w', encoding='utf-8').write(s2)
        changed.append('app.js (cache-bust x%d)' % n)

# 2b) cache-bust the SPA entry chain: index_new.html -> index.js -> app.js -> view-security.js
#     (static files are served with Cache-Control: max-age=86400)
idx = os.path.join(panel, 'BTPanel/templates/default/index_new.html')
BUILD_V = ''
if os.path.exists(idx):
    s = open(idx, 'r', encoding='utf-8').read()
    m = re.search(r'index\.js\?v=(\d+)', s)
    BUILD_V = m.group(1) if m else ''
    new_v = str(int(time.time()))
    s2 = s.replace('?v=' + BUILD_V, '?v=' + new_v) if BUILD_V else s
    s2, n1 = re.subn(r'app\.js\?v=[0-9]+', 'app.js?v=' + new_v, s2)
    s2, n2 = re.subn(r'index\.js\?v=[0-9]+', 'index.js?v=' + new_v, s2)
    if (n1 or n2) and s2 != s:
        open(idx + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
        open(idx, 'w', encoding='utf-8').write(s2)
        changed.append('index_new.html (cache-bust x%d)' % (n1 + n2))

ij = os.path.join(panel, 'BTPanel/static/vite/js/index.js')
if os.path.exists(ij):
    s = open(ij, 'r', encoding='utf-8').read()
    s2, n = re.subn(r'app\.js\?v=[0-9]+', 'app.js?v=%d' % int(time.time()), s)
    if n and s2 != s:
        open(ij + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
        open(ij, 'w', encoding='utf-8').write(s2)
        changed.append('index.js (cache-bust x%d)' % n)

# every chunk imports app.js?v=... and other chunks with ?v=<build> - bump the
# whole module graph so the browser fetches the new app.js / view-security.js
# (static files are served with Cache-Control: max-age=86400)
js_dir = os.path.join(panel, 'BTPanel/static/vite/js')
if os.path.isdir(js_dir):
    total = 0
    new_v = str(int(time.time()))
    for fn in os.listdir(js_dir):
        if not fn.endswith('.js'):
            continue
        fp = os.path.join(js_dir, fn)
        try:
            s = open(fp, 'r', encoding='utf-8').read()
        except Exception:
            continue
        if '?v=' not in s:
            continue
        s2 = s.replace('?v=' + BUILD_V, '?v=' + new_v) if BUILD_V else s
        s2, n = re.subn(r'app\.js\?v=[0-9]+', 'app.js?v=' + new_v, s2)
        if s2 != s:
            open(fp, 'w', encoding='utf-8').write(s2)
            total += 1
    if total:
        changed.append('vite js chunks (module graph cache-bust x%d files)' % total)

# 3) legacy firewall page (/v2/firewall): add 5th sub-tab
fh = os.path.join(panel, 'BTPanel/templates/default/firewall.html')
if os.path.exists(fh):
    s = open(fh, 'r', encoding='utf-8').read()
    if 'id="countryAllow"' in s:
        s2 = s
        if 'src="/country_allow/index"' in s2:
            s2 = s2.replace('src="/country_allow/index"', 'src="/country_allow/index.html"')
        if 'Country Allow: <i>0</i>' in s2:
            s2 = s2.replace('Country Allow: <i>0</i>', 'Country allow: <i>0</i>')
        s2 = re.sub(r'src="/country_allow/index\.html(\?v=[^"]*)?"', 'src="' + IFRAME_SRC + '"', s2)
        if s2 != s:
            open(fh + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
            open(fh, 'w', encoding='utf-8').write(s2)
            changed.append('firewall.html (upgraded)')
        else:
            print('firewall.html: already patched')
    else:
        span_anchor = "<span>{{ data['lan']['F4'] }}: <i>0</i></span>"
        block_anchor = '<div class="tab-block" id="countryRegion"></div>'
        if span_anchor in s and block_anchor in s:
            s2 = s.replace(span_anchor, span_anchor + '\n\t\t\t\t\t<span>Country allow: <i>0</i></span>', 1)
            s2 = s2.replace(block_anchor, block_anchor +
                            '\n\t\t\t\t\t<div class="tab-block" id="countryAllow">'
                            '<iframe src="' + IFRAME_SRC + '" '
                            'style="width:100%;height:calc(100vh - 260px);border:0"></iframe></div>', 1)
            open(fh + '.bak.country_allow.' + ts, 'w', encoding='utf-8').write(s)
            open(fh, 'w', encoding='utf-8').write(s2)
            changed.append('firewall.html')
        else:
            print('WARN: anchor not found in firewall.html')
else:
    print('WARN: firewall.html not found')

print('patched:', ', '.join(changed) if changed else 'nothing')
PYEOF
