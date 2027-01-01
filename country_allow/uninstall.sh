#!/bin/bash
# country_allow - uninstaller: remove rules, UI patches, backups, icon, systemd/cron, data, plugin dir
# Called by the panel as:  bash install.sh uninstall  (install.sh delegates here)
# Safe to run repeatedly; also works when the plugin directory is already gone.

PANEL="${PANEL:-/www/server/panel}"
PLUGIN=$PANEL/plugin/country_allow
DATA=$PANEL/data/country_allow
PY=/www/server/panel/pyenv/bin/python3
[ -x "$PY" ] || PY=python3

[ "$(id -u)" = "0" ] || [ -n "${CA_ALLOW_NONROOT:-}" ] || { echo "ERROR: must run as root"; exit 1; }

echo "[1/6] removing iptables/ipset rules"
for t in iptables ip6tables; do
    command -v "$t" >/dev/null 2>&1 || continue
    for i in 1 2 3 4 5 6 7 8; do
        $t -w -D INPUT -j IN_BT_Country_Allow 2>/dev/null || break
    done
    $t -w -F IN_BT_Country_Allow 2>/dev/null || true
    $t -w -X IN_BT_Country_Allow 2>/dev/null || true
done
if command -v ipset >/dev/null 2>&1; then
    for s in in_bt_country_allow in_bt_country_allow_new in_bt_country_allow6 in_bt_country_allow6_new; do
        ipset destroy "$s" 2>/dev/null || true
    done
fi

echo "[2/6] reverting panel UI patches"
"$PY" - "$PANEL" <<'PYEOF'
import sys, os, re, glob, subprocess

panel = sys.argv[1]
changed = []

def is_immutable(p):
    try:
        out = subprocess.run(['lsattr', '-d', p], capture_output=True, text=True).stdout
        return bool(out) and 'i' in out.split()[0]
    except Exception:
        return False

def edit(path, fn):
    if not os.path.exists(path):
        return
    try:
        s = open(path, 'r', encoding='utf-8').read()
    except Exception:
        return
    s2 = fn(s)
    if s2 != s:
        imm = is_immutable(path)
        if imm:
            subprocess.run(['chattr', '-i', path], capture_output=True)
        open(path, 'w', encoding='utf-8').write(s2)
        if imm:
            subprocess.run(['chattr', '+i', path], capture_output=True)
        changed.append(os.path.basename(path))

def fix_vs(s):
    # remove the 5th tab entry
    s = re.sub(r',\{key:`country_allow`.*?/\*country_allow\*/', '', s, count=1, flags=re.S)
    # revert the query.action watcher branch
    s = s.replace('e===`firewall-area-add`?l.value=`area`:e===`firewall-country-allow`&&(l.value=`country_allow`)',
                  'e===`firewall-area-add`&&(l.value=`area`)')
    return s

def fix_fh(s):
    s = re.sub(r'\n[ \t]*<span>Country [Aa]llow: <i>0</i></span>', '', s)
    s = re.sub(r'\n[ \t]*<div class="tab-block" id="countryAllow">.*?</div>', '', s, count=1, flags=re.S)
    return s

edit(os.path.join(panel, 'BTPanel/static/vite/js/view-security.js'), fix_vs)
edit(os.path.join(panel, 'BTPanel/templates/default/firewall.html'), fix_fh)

def fix_home(s):
    return s.replace('if(e.name===`country_allow`){window.location.href=`/security/firewall?action=firewall-country-allow`;return}', '')

edit(os.path.join(panel, 'BTPanel/static/vite/js/app.js'), fix_home)
edit(os.path.join(panel, 'BTPanel/static/vite/js/app-legacy.js'), fix_home)

# remove backup files created by repair.sh
removed_bak = 0
for d in (os.path.join(panel, 'BTPanel/static/vite/js'),
          os.path.join(panel, 'BTPanel/templates/default')):
    for f in glob.glob(os.path.join(d, '*.bak.country_allow.*')):
        try:
            os.remove(f)
            removed_bak += 1
        except Exception:
            pass

# remove the plugin icon copied by the panel
icon = os.path.join(panel, 'BTPanel/static/img/soft_ico/ico-country_allow.png')
if os.path.exists(icon):
    try:
        os.remove(icon)
        changed.append('ico-country_allow.png')
    except Exception:
        pass

if changed:
    print('reverted: ' + ', '.join(changed))
if removed_bak:
    print('removed %d backup file(s)' % removed_bak)
PYEOF

echo "[2b/6] bumping cache-bust chain (so browsers load the reverted JS)"
"$PY" - "$PANEL" <<'PYEOF'
import sys, os, re, time
panel = sys.argv[1]
new_v = str(int(time.time()))
changed = 0

def bump(path, fn):
    global changed
    if not os.path.exists(path):
        return
    try:
        s = open(path, 'r', encoding='utf-8').read()
    except Exception:
        return
    s2 = fn(s)
    if s2 != s:
        try:
            open(path, 'w', encoding='utf-8').write(s2)
            changed += 1
        except Exception:
            pass

idx = os.path.join(panel, 'BTPanel/templates/default/index_new.html')
def fix_idx(s):
    s = re.sub(r'app\.js\?v=[0-9]+', 'app.js?v=' + new_v, s)
    s = re.sub(r'index\.js\?v=[0-9]+', 'index.js?v=' + new_v, s)
    return s
bump(idx, fix_idx)

ij = os.path.join(panel, 'BTPanel/static/vite/js/index.js')
bump(ij, lambda s: re.sub(r'app\.js\?v=[0-9]+', 'app.js?v=' + new_v, s))

aj = os.path.join(panel, 'BTPanel/static/vite/js/app.js')
bump(aj, lambda s: re.sub(r'view-security\.js\?v=[0-9]+', 'view-security.js?v=' + new_v, s))

js_dir = os.path.join(panel, 'BTPanel/static/vite/js')
if os.path.isdir(js_dir):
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
        s2 = re.sub(r'app\.js\?v=[0-9]+', 'app.js?v=' + new_v, s)
        s2 = re.sub(r'view-security\.js\?v=[0-9]+', 'view-security.js?v=' + new_v, s2)
        if s2 != s:
            try:
                open(fp, 'w', encoding='utf-8').write(s2)
                changed += 1
            except Exception:
                pass

print('cache-bust bumped: %d file(s)' % changed)
PYEOF

echo "[3/6] removing systemd unit / cron"
systemctl disable country-allow.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/country-allow.service
rm -f /etc/systemd/system/multi-user.target.wants/country-allow.service
rm -f /etc/systemd/system/*.wants/country-allow.service
systemctl daemon-reload >/dev/null 2>&1 || true
rm -f /etc/cron.d/country-allow

echo "[4/6] removing plugin statistics row"
"$PY" - "$PANEL" <<'PYEOF'
import sys, os, sqlite3
db = os.path.join(sys.argv[1], 'data/plugin_total.db')
if os.path.exists(db):
    try:
        con = sqlite3.connect(db)
        con.execute("DELETE FROM open_total WHERE plugin_name='country_allow'")
        con.commit()
        con.close()
        print('plugin_total.db: cleaned')
    except Exception:
        pass
PYEOF

echo "[5/6] removing data and plugin files"
rm -rf "$DATA" "$PLUGIN"

echo "[6/6] done"
# restart the panel in the background so the Jinja template cache picks up the
# reverted index_new.html (new cache-bust values) without a manual restart
if [ -x /etc/init.d/bt ]; then
    nohup sh -c 'sleep 3; /etc/init.d/bt restart' >/dev/null 2>&1 &
fi
echo "Uninstalled."
