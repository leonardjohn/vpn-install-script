#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib/common.sh"

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  echo 'Usage: sudo bash install.sh [--config /path/to/server.env]'
  exit 0
fi
if (( $# != 0 )); then
  [[ $# == 2 && $1 == --config && -f $2 ]] || die 'Specify --config with an existing file.'
fi
need_root
[[ "$(. /etc/os-release; echo "$ID:$VERSION_ID")" == debian:12 ]] || die 'Only Debian 12 is supported.'
[[ "$(dpkg --print-architecture)" == amd64 ]] || die 'Only amd64 is supported.'
systemctl show-environment >/dev/null || die 'A running systemd instance is required.'
exec 9>/run/lock/vpn-deploy-install.lock
flock -n 9 || die 'Another toolkit installation is running.'
SUB_COMMAND=/usr/local/bin/vpn-sub
CTL_COMMAND=/usr/local/bin/vpnctl
DNS_COMMAND=/usr/local/bin/vpn-dns
[[ ! -e "$DNS_COMMAND" && ! -L "$DNS_COMMAND" ]] || die "Refusing to replace existing $DNS_COMMAND"
STATE=/etc/vpn-deploy
TLS=/etc/ssl/vpn
NGINX=/etc/nginx/conf.d/vpn-deploy.conf
UNITS=/etc/systemd/system
SERVICES=(xray sing-box nginx)
paths=("$STATE" "$TLS" "$NGINX" "$UNITS/xray.service" "$UNITS/sing-box.service"
       "$UNITS/vpn-cert-renew.service" "$UNITS/vpn-cert-renew.timer" "$SUB_COMMAND" "$CTL_COMMAND")
for path in "${paths[@]}"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "Existing deployment path: $path"
done
for service in xray sing-box vpn-cert-renew; do
  [[ "$(systemctl show -p LoadState --value "$service.service")" == not-found ]] ||
    die "Existing unit: $service.service"
done
[[ "$(systemctl show -p LoadState --value vpn-cert-renew.timer)" == not-found ]] ||
  die 'Existing renewal timer.'
if command -v apache2 >/dev/null; then die 'Existing Apache installation detected.'; fi
if command -v nginx >/dev/null; then
  [[ -f /var/lib/vpn-deploy-nginx-baseline ]] &&
    sha256sum --status -c /var/lib/vpn-deploy-nginx-baseline &&
    ! systemctl is-active --quiet nginx &&
    ! systemctl is-enabled --quiet nginx ||
    die 'Existing Nginx installation detected outside the toolkit baseline.'
  [[ -z "$(find /etc/nginx/conf.d -mindepth 1 -print -quit)" &&
     -z "$(find /etc/nginx/sites-enabled -mindepth 1 ! -name default -print -quit)" ]] ||
    die 'Existing Nginx site configuration detected.'
fi
# Debian's installed Nginx package may be reused after a failed toolkit run, via
# its clean package baseline. Existing independently configured Nginx is refused above.
export DEBIAN_FRONTEND=noninteractive
command -v python3 >/dev/null || { apt-get update; apt-get install -y python3; }
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
if (( $# == 0 )); then
  python3 "$HERE/scripts/interactive-install.py" "$tmp/server.env"
else
  install -m 0600 "$2" "$tmp/server.env"
fi
CONFIG="$tmp/server.env"
python3 "$HERE/scripts/validate-server-config.py" "$CONFIG"
value() {
  PYTHONPATH="$HERE/scripts" python3 -c 'import sys; from config_reader import parse_env; print(parse_env(sys.argv[1]).get(sys.argv[2], ""))' "$CONFIG" "$1"
}
command -v ss >/dev/null && command -v openssl >/dev/null ||
  { apt-get update; apt-get install -y iproute2 openssl ca-certificates; }
mode="$(value ADDRESS_MODE)"
network_mode="$(value TCP_CONGESTION_CONTROL)"
network_mode="${network_mode:-default}"
network_backup="$STATE/bbr"
python3 "$HERE/scripts/bbr.py" check "$network_mode"
target="$(value REALITY_TARGET)"
sni="$(value REALITY_SNI)"
if [[ "$target" != 127.0.0.1:* ]]; then
  bash "$HERE/scripts/check-reality-target.sh" "$target" "$sni"
fi

port_free tcp 80
for name in REALITY XHTTP ANYTLS SS TROJAN VMESS SUBSCRIPTION; do
  port_free tcp "$(value "${name}_PORT")"
done
for name in HY2 TUIC SS; do port_free udp "$(value "${name}_PORT")"; done
if [[ "$target" == 127.0.0.1:* ]]; then port_free tcp "$(value FALLBACK_PORT)"; fi

source "$HERE/locks/binaries.env"
existing=0
if [[ -e /usr/local/bin/xray || -e /usr/local/bin/sing-box ]] ||
   command -v xray >/dev/null || command -v sing-box >/dev/null; then
  [[ -x /usr/local/bin/xray && -x /usr/local/bin/sing-box &&
     "$(command -v xray)" == /usr/local/bin/xray &&
     "$(command -v sing-box)" == /usr/local/bin/sing-box ]] ||
    die 'Both approved binaries must be installed under /usr/local/bin, or both must be absent.'
  xray_version="$(/usr/local/bin/xray version)"
  sing_version="$(/usr/local/bin/sing-box version)"
  [[ "$xray_version" == "Xray ${XRAY_TAG#v} "* &&
     "$sing_version" == "sing-box version ${SINGBOX_TAG#v}"$'\n'* ]] ||
    die 'Existing binaries do not match the pinned versions.'
  existing=1
fi

# Install dependencies before creating managed state. Debian may start its
# default Nginx service during package installation.
apt-get update
apt-get install -y ca-certificates curl unzip jq file openssl iproute2 socat nginx-common kmod qrencode
if (( ! existing )); then bash "$HERE/scripts/install-pinned-binaries.sh"; fi
# Stop the Debian default service before applying the managed configuration.
apt-get install -y nginx
systemctl disable --now nginx
sha256sum /etc/nginx/nginx.conf /etc/nginx/sites-available/default > /var/lib/vpn-deploy-nginx-baseline

rollback() {
  rc=$?
  trap - EXIT
  set +e
  if (( rc != 0 )); then
    echo 'Removing toolkit units, configuration and certificate state from this failed installation.' >&2
    systemctl disable --now vpn-cert-renew.timer
    systemctl stop vpn-cert-renew.service
    systemctl disable --now "${SERVICES[@]}"
    rm -f "$NGINX" "${paths[@]:3:4}"
    if [[ "$(readlink "$SUB_COMMAND")" == "$STATE/scripts/vpn-sub" ]]; then rm -f "$SUB_COMMAND"; fi
    if [[ "$(readlink "$CTL_COMMAND")" == "$STATE/scripts/vpnctl" ]]; then rm -f "$CTL_COMMAND"; fi
    if [[ "$(readlink "$DNS_COMMAND")" == "$STATE/scripts/vpn-dns" ]]; then rm -f "$DNS_COMMAND"; fi
    if [[ -L "$tmp/default-site" ]]; then
      mv -T "$tmp/default-site" /etc/nginx/sites-enabled/default
    fi
    if [[ -d "$network_backup" ]] && ! python3 "$HERE/scripts/bbr.py" restore; then
      echo 'ERROR: Network rollback failed; inspect the retained backup.' >&2
      cp -a "$network_backup" /root/vpn-network-recovery-"$(date +%s)"
    fi
    rm -rf "$STATE" "$TLS"
    systemctl daemon-reload
    echo 'Debian packages, service accounts and verified binaries are retained.' >&2
  fi
  rm -rf "$tmp"
  exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
getent group vpncert >/dev/null || groupadd --system vpncert
for service in xray sing-box; do
  id "$service" >/dev/null 2>&1 ||
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$service"
done
install -d -m 0711 "$STATE"
install -d -m 0700 "$STATE/scripts"
install -d -m 0750 -g vpncert "$TLS" "$TLS/shared"
install -m 0600 "$CONFIG" "$STATE/server.env"
install -m 0600 "$HERE"/scripts/{certificates.py,config_reader.py,validate-server-config.py,render_subscriptions.py,vpnctl-info.py,bbr.py,vpn_dns.py} "$STATE/scripts/"
install -m 0700 "$HERE/scripts/vpn-sub" "$STATE/scripts/vpn-sub"
install -m 0700 "$HERE/scripts/vpnctl" "$STATE/scripts/vpnctl"
install -m 0700 "$HERE/scripts/vpn-dns" "$STATE/scripts/vpn-dns"
for name in fullchain.pem private.key; do ln -s "current/$name" "$TLS/shared/$name"; done
python3 "$STATE/scripts/certificates.py" initial

python3 "$HERE/scripts/generate-credentials.py" --output "$STATE/secrets"
python3 "$HERE/scripts/generate-reality-keys.py" --credentials "$STATE/secrets/credentials.json" --xray /usr/local/bin/xray
python3 "$HERE/scripts/render-configs.py" --config "$CONFIG" \
  --credentials "$STATE/secrets/credentials.json" --output "$tmp/rendered"
install -d -m 0711 "$STATE/engine"
for service in xray sing-box; do
  group="$(id -gn "$service")"
  install -d -m 0750 -g "$group" "$STATE/engine/$service"
  install -m 0640 -g "$group" "$tmp/rendered/$service-config.json" "$STATE/engine/$service/config.json"
done
install -d -m 0750 -g www-data "$STATE/subscriptions"
python3 "$HERE/scripts/render-subscriptions.py" "$CONFIG" "$STATE/secrets/credentials.json" "$STATE/subscriptions"
chown root:www-data "$STATE/subscriptions/"*
chmod 0640 "$STATE/subscriptions/"*
sub_token="$(jq -er '.subscription_token' "$STATE/secrets/credentials.json")"
sub_host="$(value SUBSCRIPTION_HOST)"
if [[ "$mode" == ipv4 ]]; then sub_host="$(value SERVER_ADDRESS)"; fi
cat > "$NGINX" <<NGINX_CONF
server {
    listen 0.0.0.0:$(value SUBSCRIPTION_PORT) ssl;
    server_name $sub_host;
    ssl_certificate $TLS/shared/fullchain.pem;
    ssl_certificate_key $TLS/shared/private.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    error_log /dev/null;
    location / { return 404; }
NGINX_CONF
for profile in mihomo.yaml shadowrocket.txt v2rayng.txt; do
  printf '    location = /%s/%s { alias %s/subscriptions/%s; default_type text/plain; }\n' \
    "$sub_token" "$profile" "$STATE" "$profile" >> "$NGINX"
done
printf '}\n' >> "$NGINX"
if [[ -f "$tmp/rendered/nginx-reality-fallback.conf" ]]; then
  cat "$tmp/rendered/nginx-reality-fallback.conf" >> "$NGINX"
fi

for service in xray sing-box; do
  if [[ "$service" == xray ]]; then args='run -config'; else args='run -c'; fi
  cat > "$UNITS/$service.service" <<UNIT
[Unit]
Description=VPN Toolkit $service
Wants=network-online.target
After=network-online.target nginx.service

[Service]
User=$service
SupplementaryGroups=vpncert
ExecStart=/usr/local/bin/$service $args $STATE/engine/$service/config.json
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
done
cat > "$UNITS/vpn-cert-renew.service" <<'UNIT'
[Unit]
Description=VPN Toolkit certificate renewal
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 /etc/vpn-deploy/scripts/certificates.py renew
UNIT
cat > "$UNITS/vpn-cert-renew.timer" <<'UNIT'
[Unit]
Description=Check VPN Toolkit certificate renewal four times daily

[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
/usr/local/bin/xray run -test -config "$STATE/engine/xray/config.json"
/usr/local/bin/sing-box check -c "$STATE/engine/sing-box/config.json"
if [[ -L /etc/nginx/sites-enabled/default ]]; then
  mv /etc/nginx/sites-enabled/default "$tmp/default-site"
fi
nginx -t
systemctl daemon-reload
python3 "$STATE/scripts/bbr.py" fresh "$network_mode"
systemctl enable --now nginx
if [[ "$target" == 127.0.0.1:* ]]; then
  bash "$HERE/scripts/check-reality-target.sh" "$target" "$sni"
fi
systemctl enable --now xray sing-box
systemctl is-active --quiet xray && systemctl is-active --quiet sing-box || die 'VPN service failed to start.'
printf '{"version":"0.1.0-pre9.3","address_mode":"%s","tcp_congestion_control":"%s"}\n' "$mode" "$network_mode" >"$STATE/state.json"
python3 - "$STATE" <<'PYTHON'
import hashlib, json, os, sys
from pathlib import Path
state=Path(sys.argv[1])
names=("certificates.py", "vpn_dns.py", "vpn-dns", "vpnctl-info.py")
components={name:hashlib.sha256((state/"scripts"/name).read_bytes()).hexdigest() for name in names}
metadata={"version":"0.1.0-pre10-phase-cd2.2", "deployment_version":"0.1.0-pre9.3", "components":components}
path=state/"component-state.json"
fd=os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
with os.fdopen(fd,"w") as file:
    json.dump(metadata,file,sort_keys=True,indent=2); file.write("\n"); file.flush(); os.fsync(file.fileno())
os.chmod(path,0o600)
PYTHON
systemctl enable --now vpn-cert-renew.timer
ln -s "$STATE/scripts/vpn-sub" "$SUB_COMMAND"
ln -s "$STATE/scripts/vpnctl" "$CTL_COMMAND"
ln -s "$STATE/scripts/vpn-dns" "$DNS_COMMAND"
rm -f /var/lib/vpn-deploy-nginx-baseline
log 'VPN services installed. Run the deployment acceptance checks in README-UPDATE.md.'
