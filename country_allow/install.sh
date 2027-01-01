#!/bin/bash
# country_allow - aaPanel plugin installer
# Usage: bash install.sh            (manual install)
#        bash install.sh install    (called by panel after Import plugins / softs/third)
#        bash install.sh uninstall  (called by panel on uninstall)
set -e

PANEL="${PANEL:-/www/server/panel}"
PLUGIN=$PANEL/plugin/country_allow
DATA=$PANEL/data/country_allow
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# the panel uninstalls plugins by running `install.sh uninstall`
if [ "${1:-}" = "uninstall" ]; then
    if [ -f "$SRC/uninstall.sh" ]; then
        exec bash "$SRC/uninstall.sh"
    fi
    exit 0
fi

[ "$(id -u)" = "0" ] || { echo "ERROR: must run as root"; exit 1; }
[ -d "$PANEL" ] || { echo "ERROR: aaPanel not found at $PANEL"; exit 1; }

echo "[1/6] checking ipset"
if ! command -v ipset >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y ipset || {
        echo "ERROR: failed to install ipset"; exit 1; }
fi

echo "[2/6] installing plugin files -> $PLUGIN"
mkdir -p "$PLUGIN" "$DATA/ips"
if [ "$SRC" != "$PLUGIN" ]; then
    cp -f "$SRC"/country_allow_main.py "$SRC"/country_allow_cli.py "$SRC"/index.html \
          "$SRC"/info.json "$SRC"/install.sh "$SRC"/uninstall.sh "$SRC"/repair.sh "$PLUGIN"/
    [ -d "$SRC"/templates ] && cp -rf "$SRC"/templates "$PLUGIN"/ || true
    [ -f "$SRC"/icon.png ] && cp -f "$SRC"/icon.png "$PLUGIN"/ || true
fi
chmod 600 "$PLUGIN"/*.py "$PLUGIN"/index.html "$PLUGIN"/info.json "$PLUGIN"/*.sh 2>/dev/null || true
[ -f "$PLUGIN"/templates/index.html ] && chmod 600 "$PLUGIN"/templates/index.html || true
[ -f "$PLUGIN"/icon.png ] && chmod 600 "$PLUGIN"/icon.png || true
# refresh the icon shown in /softs/third (the panel copies it on install; this covers upgrades)
ICO_DIR="$PANEL/BTPanel/static/img/soft_ico"
if [ -f "$PLUGIN"/icon.png ] && [ -d "$ICO_DIR" ]; then
    cp -f "$PLUGIN"/icon.png "$ICO_DIR/ico-country_allow.png" 2>/dev/null || true
    chmod 644 "$ICO_DIR/ico-country_allow.png" 2>/dev/null || true
fi

echo "[3/6] patching panel UI (firewall tab)"
bash "$PLUGIN/repair.sh"

echo "[4/6] installing systemd unit"
cat > /etc/systemd/system/country-allow.service <<'EOF'
[Unit]
Description=country_allow (aaPanel plugin) - allow only selected countries
After=network-online.target BT-FirewallServices.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/country_allow/country_allow_cli.py apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable country-allow.service >/dev/null 2>&1 || true

echo "[5/6] installing daily IP refresh cron"
cat > /etc/cron.d/country-allow <<'EOF'
# country_allow: refresh country IP lists daily at 04:15
15 4 * * * root /www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/country_allow/country_allow_cli.py refresh >> /www/server/panel/data/country_allow/cron.log 2>&1
# country_allow: check dynamic DNS hostnames every minute (interval is enforced in config)
* * * * * root /www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/country_allow/country_allow_cli.py ddns >> /www/server/panel/data/country_allow/cron.log 2>&1
EOF
chmod 644 /etc/cron.d/country-allow

echo "[6/6] done"
# restart the panel in the background so the Jinja template cache picks up the
# patched index_new.html (new cache-bust values) without a manual restart
if [ -x /etc/init.d/bt ]; then
    nohup sh -c 'sleep 3; /etc/init.d/bt restart' >/dev/null 2>&1 &
fi
echo
echo "Plugin installed: $PLUGIN"
echo "Open: Security -> Firewall -> tab 'Country Allow'"
echo "  (or directly: https://<panel>/country_allow/index)"
echo
echo "First time: select countries -> Save -> Enable (confirm within 120s or rules roll back)."
echo "If the tab does not appear, hard reload the browser (Ctrl+Shift+R / Cmd+Shift+R)."
