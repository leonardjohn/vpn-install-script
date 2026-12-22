#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib/common.sh"
source "$HERE/lib/platform.sh"

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  echo 'Usage: sudo bash install.sh [--config /path/to/server.env [--resume-oracle-nginx]]'
  exit 0
fi
resume_nginx=0
if [[ $# == 3 && $1 == --config && -f $2 && $3 == --resume-oracle-nginx ]]; then
  resume_nginx=1
elif (( $# != 0 )); then
  [[ $# == 2 && $1 == --config && -f $2 ]] || die 'Specify --config with an existing file.'
fi
need_root
platform_detect || die 'Unsupported or incomplete host platform.'
if [[ "$PLATFORM_FAMILY" == debian && "$PLATFORM_VERSION" == 13 ]]; then
  [[ "${VPN_CD49B_FRESH:-}" == 1 && $# == 2 && "$1" == --config ]] ||
    die 'Debian 13 is a fresh combined-install candidate; use install-vpn.sh.'
fi
if (( resume_nginx )); then
  [[ "$PLATFORM_FAMILY" == oracle ]] || die 'Nginx retry is Oracle-only.'
  for cmd in python3 ss openssl nginx rpm cmp semanage getenforce; do
    command -v "$cmd" >/dev/null || die "Missing prerequisite for a verified retry: $cmd"
  done
fi
if ! command -v python3 >/dev/null 2>&1; then
  if [[ "$PLATFORM_FAMILY" == debian ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update && apt-get install -y python3
  else
    dnf -y install python3
  fi
fi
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
if command -v apache2 >/dev/null || command -v httpd >/dev/null; then die 'Existing Apache installation detected.'; fi
if (( resume_nginx )); then
  platform_nginx_retry_check || die 'Refusing Nginx retry: vendor configuration, state or toolkit baseline mismatch.'
elif command -v nginx >/dev/null; then
  platform_nginx_existing_is_clean ||
    die 'Existing Nginx installation detected outside the toolkit package baseline.'
elif [[ -d /etc/nginx ]] && find /etc/nginx -mindepth 1 -print -quit 2>/dev/null | grep -q .; then
  die 'Existing Nginx configuration directory detected without the expected package binary.'
fi
# An independently configured Nginx installation is never adopted or overwritten.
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
fallback_port=
if [[ "$(value REALITY_TARGET)" == 127.0.0.1:* ]]; then fallback_port="$(value FALLBACK_PORT)"; fi
# Check before DNS onboarding if policy tools are already present. Always
# repeat after installing dependencies, before issuing any certificate.
if command -v getenforce >/dev/null && command -v semanage >/dev/null; then
  platform_selinux_ports_preflight "$(value SUBSCRIPTION_PORT)" "$fallback_port" ||
    die 'Check the subscription and local fallback SELinux port labels.'
fi
# Optional first-install DNS onboarding. Never run for --config/non-interactive
# deployments, IPv4 mode, or the established RackNerd preset. DNS registration
# remains explicitly opt-in and the DNS manager requires the operator to type CREATE.
if (( $# == 0 )) && [[ "$(value ADDRESS_MODE)" == domain ]] &&
   [[ -f /etc/oracle-release ]] && [[ -t 0 ]]; then
  printf '\nOracle Cloud DNS onboarding is available for this domain deployment.\n'
  if [[ "$(value BASE_DOMAIN)" != "" && "$(value CF_TOKEN_FILE)" != "" ]]; then
    if read -r -p 'Automatically register this Oracle instance wildcard DNS record? [y/N]: ' dns_onboard; then
      case "$dns_onboard" in
        y|Y|yes|YES)
          token_file="$(value CF_TOKEN_FILE)"
          [[ "$token_file" == /* ]] || die 'Cloudflare token path must be absolute.'
          [[ -f "$token_file" && ! -L "$token_file" ]] || die 'Cloudflare token file is missing or is a symlink.'
          python3 "$HERE/scripts/vpn_dns.py" register \
            --provider auto --region auto --domain "$(value BASE_DOMAIN)" \
            --token-file "$token_file"
          python3 "$HERE/scripts/vpn_dns.py" configure --config "$CONFIG"
          python3 "$HERE/scripts/validate-server-config.py" "$CONFIG"
          log 'Oracle wildcard DNS registered and deployment hostnames populated from the protected manifest.'
          ;;
        *) log 'Oracle DNS onboarding skipped; manually configured hostnames will be used.' ;;
      esac
    fi
  else
    die 'Oracle DNS onboarding requires BASE_DOMAIN and CF_TOKEN_FILE in the deployment configuration.'
  fi
fi
command -v ss >/dev/null && command -v openssl >/dev/null || {
  if [[ "$PLATFORM_FAMILY" == debian ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update && apt-get install -y iproute2 openssl ca-certificates
  else
    dnf -y install iproute openssl ca-certificates
  fi
}
platform_package_preflight || die 'Required packages are unavailable in enabled repositories.'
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

if (( ! resume_nginx )); then port_free tcp 80; fi
for name in REALITY XHTTP ANYTLS SS TROJAN VMESS SUBSCRIPTION; do
  port_free tcp "$(value "${name}_PORT")"
done
for name in HY2 TUIC SS; do port_free udp "$(value "${name}_PORT")"; done
if [[ "$target" == 127.0.0.1:* ]]; then port_free tcp "$(value FALLBACK_PORT)"; fi

source "$HERE/locks/binaries.env"
# The approved /usr/local/bin paths are checked directly below. Also refuse an
# engine executable found elsewhere on sudo's PATH, without requiring the
# approved directory itself to be present in secure_path.
for engine in xray sing-box; do
  resolved="$(type -P "$engine" 2>/dev/null || true)"
  [[ -z "$resolved" || "$resolved" == "/usr/local/bin/$engine" ]] ||
    die "Unexpected $engine executable on installer PATH: $resolved"
done
existing=0
binary_state="$(platform_binary_pair_state /usr/local/bin/xray /usr/local/bin/sing-box "$PLATFORM_ARCH")" ||
  die 'Existing VPN engine binaries are incomplete, unsafe or built for another architecture.'
if [[ "$binary_state" == present ]]; then
  platform_oracle_binary_metadata /usr/local/bin/xray /usr/local/bin/sing-box ||
    die 'Unsafe existing Oracle engine executable metadata.'
  xray_version="$(/usr/local/bin/xray version)"
  sing_version="$(/usr/local/bin/sing-box version)"
  [[ "$xray_version" == "Xray ${XRAY_TAG#v} "* &&
     "$sing_version" == "sing-box version ${SINGBOX_TAG#v}"$'\n'* ]] ||
    die 'Existing binaries do not match the pinned versions.'
  existing=1
fi

# Record Nginx's original state before package operations can start or alter it.
platform_nginx_capture_service_state || die 'Cannot safely capture the original Nginx service state.'

if (( resume_nginx )); then
  [[ "$NGINX_BASELINE_ACTIVE_STATE" == active && "$NGINX_BASELINE_ENABLED_STATE" == disabled ]] ||
    die 'Nginx state changed while preparing retry.'
  platform_nginx_retry_check || die 'Nginx retry baseline changed.'
fi

retry_stop_pending=0
rollback() {
  rc=$?
  trap - EXIT
  set +e
  if (( rc != 0 && retry_stop_pending )); then
    platform_nginx_restore_service_state || echo 'CRITICAL: Nginx retry restoration failed.' >&2
    rm -rf -- "$tmp"
    exit "$rc"
  fi
  if (( rc != 0 )); then
    echo 'Removing toolkit units, configuration and certificate state from this failed installation.' >&2
    systemctl disable --now vpn-cert-renew.timer
    systemctl stop vpn-cert-renew.service
    systemctl disable --now "${SERVICES[@]}"
    rm -f "$NGINX" "$UNITS/xray.service" "$UNITS/sing-box.service" \
      "$UNITS/vpn-cert-renew.service" "$UNITS/vpn-cert-renew.timer"
    if [[ "$(readlink "$SUB_COMMAND")" == "$STATE/scripts/vpn-sub" ]]; then rm -f "$SUB_COMMAND"; fi
    if [[ "$(readlink "$CTL_COMMAND")" == "$STATE/scripts/vpnctl" ]]; then rm -f "$CTL_COMMAND"; fi
    if [[ "$(readlink "$DNS_COMMAND")" == "$STATE/scripts/vpn-dns" ]]; then rm -f "$DNS_COMMAND"; fi
    platform_selinux_rollback
    if [[ -e "$tmp/default-site" || -L "$tmp/default-site" ]]; then
      mkdir -p "$(dirname "$NGINX_DEFAULT_CANDIDATE")"
      mv -f -- "$tmp/default-site" "$NGINX_DEFAULT_CANDIDATE"
    fi
    if [[ -d "$network_backup" ]] && ! python3 "$HERE/scripts/bbr.py" restore; then
      echo 'ERROR: Network rollback failed; inspect the retained backup.' >&2
      cp -a "$network_backup" /root/vpn-network-recovery-"$(date +%s)"
    fi
    rm -rf "$STATE" "$TLS"
    systemctl daemon-reload
    if ! platform_nginx_restore_service_state; then
      echo 'CRITICAL: Nginx did not return to its original service state; inspect systemctl status nginx.' >&2
    fi
    echo 'OS packages, service accounts and verified binaries are retained.' >&2
  fi
  rm -rf "$tmp"
  exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if (( resume_nginx )); then
  retry_stop_pending=1
  systemctl stop nginx.service
  port_free tcp 80
  platform_nginx_existing_is_clean || die 'Nginx baseline failed after stop.'
  retry_stop_pending=0
fi

# Install platform dependencies before creating managed state. Package installation may
# start the distribution's default Nginx service; it is stopped before toolkit config.
platform_install_packages
platform_selinux_ports_preflight "$(value SUBSCRIPTION_PORT)" "$fallback_port" ||
  die 'SELinux port policy unavailable or incompatible with requested listeners.'
if (( ! existing )); then bash "$HERE/scripts/install-pinned-binaries.sh"; fi
platform_selinux_binary_labels /usr/local/bin/xray /usr/local/bin/sing-box ||
  die 'Cannot verify the SELinux executable labels.'
platform_install_nginx
systemctl disable --now nginx
platform_nginx_baseline_write

getent group vpncert >/dev/null || groupadd --system vpncert
NOLOGIN_SHELL=$(platform_nologin_shell)
for service in xray sing-box; do
  id "$service" >/dev/null 2>&1 ||
    useradd --system --user-group --no-create-home --shell "$NOLOGIN_SHELL" "$service"
done
install -d -m 0711 "$STATE"
install -d -m 0700 "$STATE/scripts"
install -d -m 0750 -g vpncert "$TLS" "$TLS/shared"
install -m 0600 "$CONFIG" "$STATE/server.env"
install -m 0600 "$HERE"/scripts/{certificates.py,config_reader.py,validate-server-config.py,render_subscriptions.py,vpnctl-info.py,bbr.py,vpn_dns.py,ssh_pq.py} "$STATE/scripts/"
if [[ "$PLATFORM_FAMILY" == debian && "$PLATFORM_VERSION" == 13 ]]; then
  /usr/bin/python3 -I -B "$HERE/scripts/stage-debian13-cert.py" "$STATE/scripts/certificates.py"
fi
install -m 0600 "$HERE/tools/lifecycle/traffic_control.py" "$STATE/scripts/traffic-control.py"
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
install -d -m 0750 -g "$NGINX_GROUP" "$STATE/subscriptions"
python3 "$HERE/scripts/render-subscriptions.py" "$CONFIG" "$STATE/secrets/credentials.json" "$STATE/subscriptions"
chown "root:$NGINX_GROUP" "$STATE/subscriptions/"*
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
platform_nginx_save_default "$tmp/default-site"
platform_selinux_apply "$(value SUBSCRIPTION_PORT)" "$fallback_port"
nginx -t
systemctl daemon-reload
python3 "$STATE/scripts/bbr.py" fresh "$network_mode"
systemctl enable --now nginx
if [[ "$target" == 127.0.0.1:* ]]; then
  bash "$HERE/scripts/check-reality-target.sh" "$target" "$sni"
fi
systemctl enable --now xray sing-box
platform_wait_services_stable nginx.service xray.service sing-box.service ||
  die 'VPN service startup did not remain stable.'
listeners=()
for name in REALITY XHTTP TROJAN VMESS; do listeners+=("tcp/$(value "${name}_PORT")/xray"); done
for name in ANYTLS SS; do listeners+=("tcp/$(value "${name}_PORT")/sing-box"); done
for name in HY2 TUIC SS; do listeners+=("udp/$(value "${name}_PORT")/sing-box"); done
listeners+=("tcp/$(value SUBSCRIPTION_PORT)/nginx")
if [[ -n "$fallback_port" ]]; then listeners+=("tcp/$fallback_port/nginx/127.0.0.1:$fallback_port"); fi
platform_verify_vpn_listeners "${listeners[@]}" || die 'VPN listener verification failed.'
printf '{"version":"0.1.0-pre9.3","address_mode":"%s","tcp_congestion_control":"%s"}\n' "$mode" "$network_mode" >"$STATE/state.json"
python3 - "$STATE" <<'PYTHON'
import hashlib, json, os, sys
from pathlib import Path
state=Path(sys.argv[1])
names=("certificates.py", "vpn_dns.py", "vpn-dns", "vpnctl-info.py")
components={name:hashlib.sha256((state/"scripts"/name).read_bytes()).hexdigest() for name in names}
# Preserve historical component version on the old platforms.
version="0.1.0-pre10-phase-cd4.9.2" if components["certificates.py"]=="18fafd227a8e5e1e6610c5aa6ef4b17e4ca47a2171aabe594bfedd5c9949fce7" else "0.1.0-pre10-phase-cd3.3.8"
metadata={"version":version, "deployment_version":"0.1.0-pre9.3", "components":components}
path=state/"component-state.json"
fd=os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
with os.fdopen(fd,"w") as file:
    json.dump(metadata,file,sort_keys=True,indent=2); file.write("\n"); file.flush(); os.fsync(file.fileno())
os.chmod(path,0o600)
PYTHON
systemctl enable --now vpn-cert-renew.timer
systemctl is-active --quiet vpn-cert-renew.timer || die 'Renewal timer failed to start.'
ln -s "$STATE/scripts/vpn-sub" "$SUB_COMMAND"
ln -s "$STATE/scripts/vpnctl" "$CTL_COMMAND"
ln -s "$STATE/scripts/vpn-dns" "$DNS_COMMAND"
rm -f /var/lib/vpn-deploy-nginx-baseline
printf 'Firewall policy was not modified. Ensure provider/host firewall allows TCP 80, %s and the configured VPN TCP/UDP ports.\n' "$(value SUBSCRIPTION_PORT)"
log "VPN services installed on $PLATFORM_LABEL. Run the deployment acceptance checks in README-UPDATE.md."
