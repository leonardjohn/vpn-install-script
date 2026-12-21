#!/usr/bin/env bash
# Supported host platform adapter for the VPN Deployment Toolkit.
# Sourced by install.sh and server-preflight.sh; does not mutate the host on source.

platform_detect() {
  [[ -r /etc/os-release ]] || { echo 'Cannot identify operating system.' >&2; return 1; }
  # shellcheck disable=SC1091
  . /etc/os-release
  PLATFORM_ID=${ID:-unknown}
  PLATFORM_VERSION=${VERSION_ID:-unknown}
  PLATFORM_ARCH=$(uname -m)

  case "$PLATFORM_ID:$PLATFORM_VERSION:$PLATFORM_ARCH" in
    debian:12:x86_64|debian:13:x86_64)
      PLATFORM_FAMILY=debian
      PLATFORM_LABEL="Debian ${PLATFORM_VERSION} amd64"
      NGINX_USER=www-data
      NGINX_GROUP=www-data
      NGINX_DEFAULT_SITE=/etc/nginx/sites-enabled/default
      NGINX_BASELINE_FILES=(/etc/nginx/nginx.conf /etc/nginx/sites-available/default)
      NGINX_DEFAULT_CANDIDATE=/etc/nginx/sites-enabled/default
      CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
      NGINX_PACKAGE=(nginx-common nginx)
      BASE_PACKAGES=(ca-certificates curl unzip jq file openssl iproute2 socat kmod qrencode python3)
      ;;
    ol:9.*:aarch64)
      PLATFORM_FAMILY=oracle
      PLATFORM_LABEL='Oracle Linux 9 aarch64'
      NGINX_USER=nginx
      NGINX_GROUP=nginx
      NGINX_DEFAULT_SITE=/etc/nginx/conf.d/default.conf
      NGINX_BASELINE_FILES=(/etc/nginx/nginx.conf /etc/nginx/conf.d/default.conf)
      NGINX_DEFAULT_CANDIDATE=/etc/nginx/conf.d/default.conf
      CA_BUNDLE=/etc/pki/tls/certs/ca-bundle.crt
      NGINX_PACKAGE=(nginx)
      BASE_PACKAGES=(ca-certificates curl unzip jq file openssl iproute socat kmod python3 policycoreutils policycoreutils-python-utils libselinux-utils)
      ;;
    *)
      echo "Unsupported platform: ${PLATFORM_ID}:${PLATFORM_VERSION}:${PLATFORM_ARCH}. Supported adapters: Debian 12/13 x86_64 (13 fresh candidate) and Oracle Linux 9 aarch64." >&2
      return 1
      ;;
  esac

  [[ -x "$(command -v systemctl 2>/dev/null || true)" ]] || {
    echo 'A systemd host is required.' >&2; return 1;
  }
}



# Return "absent" only when neither approved engine binary exists. If either
# exists, require the complete, regular, executable pair at the approved paths
# and verify the ELF machine using Python (independent of sudo's restricted PATH).
platform_binary_pair_state() {
  local xray_path="$1" sing_path="$2" arch="$3"
  local xray_present=0 sing_present=0
  [[ -e "$xray_path" || -L "$xray_path" ]] && xray_present=1
  [[ -e "$sing_path" || -L "$sing_path" ]] && sing_present=1
  if (( ! xray_present && ! sing_present )); then
    printf '%s\n' absent
    return 0
  fi
  if (( ! xray_present || ! sing_present )); then
    echo 'Only one approved VPN engine binary exists; refusing a partial binary installation.' >&2
    return 1
  fi
  local path
  for path in "$xray_path" "$sing_path"; do
    if [[ ! -f "$path" || ! -x "$path" || -L "$path" ]]; then
      echo "Approved VPN engine path must be a regular executable, not a symlink: $path" >&2
      return 1
    fi
    python3 - "$path" "$arch" <<'PYELF' || return 1
import sys
path, arch = sys.argv[1:]
expected = {"aarch64": 183, "x86_64": 62}
try:
    with open(path, "rb") as stream:
        header = stream.read(20)
    if len(header) < 20 or header[:4] != b"\x7fELF" or header[4] != 2:
        raise ValueError("not a 64-bit ELF executable")
    endian = {1: "little", 2: "big"}.get(header[5])
    if endian is None:
        raise ValueError("unsupported ELF byte order")
    machine = int.from_bytes(header[18:20], endian)
    if arch not in expected or machine != expected[arch]:
        raise ValueError(f"ELF machine {machine} does not match {arch}")
except (OSError, ValueError) as exc:
    print(f"ERROR: invalid approved binary {path}: {exc}", file=sys.stderr)
    sys.exit(1)
PYELF
  done
  printf '%s\n' present
}

# A staged file moved from /var/tmp can retain user_tmp_t on Oracle. Correct
# only the two approved engine paths, using the installed policy's default
# executable type. Do not change file-context policy or SELinux enforcement.
platform_selinux_binary_tools() {
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  local mode tool
  command -v getenforce >/dev/null 2>&1 || {
    echo 'Cannot determine Oracle SELinux mode.' >&2; return 1;
  }
  mode=$(getenforce) || return 1
  case "$mode" in
    Disabled) return 0 ;;
    Enforcing|Permissive) ;;
    *) echo 'Unknown SELinux mode.' >&2; return 1 ;;
  esac
  for tool in restorecon matchpathcon; do
    command -v "$tool" >/dev/null 2>&1 || {
      echo "Required SELinux executable-label utility missing: $tool" >&2; return 1;
    }
  done
}

platform_oracle_binary_metadata() {
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  local path
  for path in "$@"; do
    [[ -f "$path" && ! -L "$path" && -x "$path" ]] &&
      [[ "$(stat -c '%u:%g:%a:%h' "$path")" == 0:0:755:1 ]] || {
      echo "Unsafe engine executable metadata: $path" >&2; return 1;
    }
  done
}

platform_selinux_binary_labels() {
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  local path mode actual expected type
  local -a paths=("$1" "$2")
  platform_oracle_binary_metadata "${paths[@]}" || return 1
  platform_selinux_binary_tools || return 1
  mode=$(getenforce) || return 1
  case "$mode" in
    Disabled) return 0 ;;
    Enforcing|Permissive) ;;
    *) echo 'Unknown SELinux mode.' >&2; return 1 ;;
  esac
  # Inspect both paths before changing either one. The installer checks the
  # pinned versions and ELF architecture; the standalone installer has also
  # verified the downloaded archive digests before placement.
  for path in "${paths[@]}"; do
    expected=$(matchpathcon -n "$path") || return 1
    if [[ ! "$expected" =~ ^[^:[:space:]]+:[^:[:space:]]+:bin_t:[^[:space:]]+$ ]]; then
      echo "Unexpected SELinux policy default for $path; review before installation." >&2
      return 1
    fi
    actual=$(stat -c '%C' "$path") || return 1
    if [[ ! "$actual" =~ ^[^:[:space:]]+:[^:[:space:]]+:[^:[:space:]]+:[^[:space:]]+$ ]]; then
      echo "Cannot read SELinux context for $path." >&2; return 1
    fi
  done
  for path in "${paths[@]}"; do
    actual=$(stat -c '%C' "$path") || return 1
    type=$(cut -d: -f3 <<< "$actual") || return 1
    if [[ "$type" != bin_t ]]; then
      restorecon -v "$path" || return 1
    fi
    actual=$(stat -c '%C' "$path") || return 1
    type=$(cut -d: -f3 <<< "$actual") || return 1
    [[ "$type" == bin_t ]] || {
      echo "SELinux executable-label readback failed for $path." >&2; return 1;
    }
    printf 'SELinux executable label verified: %s (%s).\n' "$path" "$type"
  done
}

# A Type=simple service can initially look active while exec is failing.
# Capture a running main process, successful execution and activation identity.
platform_running_service_snapshot() {
  local unit="$1" info key val active= sub= pid= restarts= entered= result= status=
  info=$(systemctl show --no-pager "$unit" -p ActiveState -p SubState -p MainPID \
    -p NRestarts -p ActiveEnterTimestampMonotonic -p Result -p ExecMainStatus) || return 1
  while IFS='=' read -r key val; do
    case "$key" in
      ActiveState) active="$val" ;;
      SubState) sub="$val" ;;
      MainPID) pid="$val" ;;
      NRestarts) restarts="$val" ;;
      ActiveEnterTimestampMonotonic) entered="$val" ;;
      Result) result="$val" ;;
      ExecMainStatus) status="$val" ;;
    esac
  done <<< "$info"
  [[ "$active" == active && "$sub" == running && "$result" == success && "$status" == 0 &&
     "$pid" =~ ^[1-9][0-9]*$ && "$restarts" =~ ^[0-9]+$ && "$entered" =~ ^[1-9][0-9]*$ ]] || {
    echo "Service is not running successfully: $unit (active=$active sub=$sub result=$result status=$status)." >&2
    return 1
  }
  # The fresh-install gate requires both engine units to have been absent.
  # Even a recovered automatic engine restart within startup is a failure.
  case "$unit" in
    xray.service|sing-box.service)
      [[ "$restarts" == 0 ]] || {
        echo "Unexpected automatic startup restart: $unit ($restarts)." >&2; return 1;
      } ;;
  esac
  printf '%s:%s:%s\n' "$pid" "$restarts" "$entered"
}

platform_wait_services_stable() {
  local sample i snapshot unit
  local -a units=("$@") initial=()
  (( ${#units[@]} > 0 )) || return 1
  # Four snapshots, five seconds apart. No success while restarting and no
  # retries that might mask a real startup failure.
  for sample in 0 1 2 3; do
    if (( sample > 0 )); then sleep 5 || return 1; fi
    for i in "${!units[@]}"; do
      unit="${units[i]}"
      snapshot=$(platform_running_service_snapshot "$unit") || return 1
      if (( sample == 0 )); then initial[i]="$snapshot"
      elif [[ "$snapshot" != "${initial[i]}" ]]; then
        echo "Service identity changed during startup observation: $unit." >&2; return 1
      fi
    done
  done
  printf 'Verified sustained service startup (15 seconds): %s\n' "${units[*]}"
}

# Check all configured transport/port pairs with their owning process. Fallback
# is additionally confined to its one expected loopback address.
platform_verify_vpn_listeners() {
  local listing spec proto port owner address
  listing=$(ss -H -lntup) || return 1
  for spec in "$@"; do
    IFS=/ read -r proto port owner address <<< "$spec"
    if ! awk -v proto="$proto" -v port="$port" -v owner="$owner" -v address="$address" '
      $1 == proto && $5 ~ (":" port "$") {
        if (index($0, "(\"" owner "\",pid=") == 0 || (address != "" && $5 != address)) wrong=1
        else found=1
      }
      END { exit !(found && !wrong) }
    ' <<< "$listing"; then
      echo "Missing or unexpected VPN listener: $spec." >&2; return 1
    fi
    printf 'VPN listener verified: %s\n' "$spec"
  done
}

platform_package_preflight() {
  if [[ "$PLATFORM_FAMILY" == oracle ]] && ! command -v qrencode >/dev/null 2>&1; then
    dnf -q list --available qrencode 2>/dev/null | grep -Eq '^qrencode([.]|[[:space:]])' || {
      echo 'qrencode is not available in the currently enabled Oracle Linux repositories. The installer will not enable EPEL or add repositories automatically. Enable a trusted repository that supplies qrencode, then rerun; no package changes have been made.' >&2
      return 1
    }
  fi
}

platform_install_packages() {
  if [[ "$PLATFORM_FAMILY" == debian ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y "${BASE_PACKAGES[@]}" "${NGINX_PACKAGE[@]}"
  else
    dnf -y install "${BASE_PACKAGES[@]}" "${NGINX_PACKAGE[@]}"
    if ! command -v qrencode >/dev/null 2>&1; then dnf -y install qrencode; fi
  fi
}


# Capture the pre-install Nginx unit state before package operations can start or
# alter the distribution service. Only ordinary enabled/disabled units are
# adopted; unusual states fail closed instead of being silently rewritten.
platform_nginx_capture_service_state() {
  local load enabled active
  load="$(systemctl show -p LoadState --value nginx.service)" || {
    echo 'Unable to inspect the original Nginx unit state.' >&2
    return 1
  }
  NGINX_BASELINE_LOAD_STATE="$load"
  if [[ "$load" == not-found ]]; then
    NGINX_BASELINE_ENABLED_STATE=not-found
    NGINX_BASELINE_ACTIVE_STATE=inactive
    printf 'Captured original Nginx state: unit absent.\n'
    return 0
  fi
  [[ "$load" == loaded ]] || {
    echo "Unsupported original Nginx unit load state: $load" >&2
    return 1
  }
  enabled="$(systemctl is-enabled nginx.service 2>/dev/null || true)"
  case "$enabled" in
    enabled|disabled) ;;
    *)
      echo "Unsupported original Nginx enablement state: ${enabled:-unknown}" >&2
      return 1
      ;;
  esac
  active="$(systemctl is-active nginx.service 2>/dev/null || true)"
  case "$active" in
    active|inactive) ;;
    *)
      echo "Unsupported original Nginx activity state: ${active:-unknown}" >&2
      return 1
      ;;
  esac
  NGINX_BASELINE_ENABLED_STATE="$enabled"
  NGINX_BASELINE_ACTIVE_STATE="$active"
  printf 'Captured original Nginx state: %s, %s.\n' "$active" "$enabled"
}

# Restore the exact active/inactive and enabled/disabled combination captured
# above after a failed first install. If Nginx did not exist before the install
# but package installation introduced it, leave the new unit stopped/disabled.
platform_nginx_restore_service_state() {
  local current_load failed=0
  [[ -n "${NGINX_BASELINE_LOAD_STATE:-}" ]] || {
    echo 'Original Nginx state was not captured; cannot restore it safely.' >&2
    return 1
  }
  current_load="$(systemctl show -p LoadState --value nginx.service 2>/dev/null || true)"
  if [[ "$NGINX_BASELINE_LOAD_STATE" == not-found ]]; then
    if [[ "$current_load" != not-found ]]; then
      systemctl disable --now nginx.service || failed=1
    fi
    (( failed == 0 )) || {
      echo 'ERROR: Could not return newly installed Nginx to the original absent/stopped state.' >&2
      return 1
    }
    printf 'Restored original Nginx state: unit absent (new package unit stopped/disabled if present).\n'
    return 0
  fi
  [[ "$NGINX_BASELINE_LOAD_STATE" == loaded && "$current_load" == loaded ]] || {
    echo "ERROR: Nginx unit load state changed unexpectedly (original=${NGINX_BASELINE_LOAD_STATE}, current=${current_load:-unknown})." >&2
    return 1
  }
  case "$NGINX_BASELINE_ENABLED_STATE" in
    enabled) systemctl enable nginx.service || failed=1 ;;
    disabled) systemctl disable nginx.service || failed=1 ;;
    *)
      echo "ERROR: Invalid captured Nginx enablement state: ${NGINX_BASELINE_ENABLED_STATE:-unset}" >&2
      return 1
      ;;
  esac
  case "$NGINX_BASELINE_ACTIVE_STATE" in
    active) systemctl start nginx.service || failed=1 ;;
    inactive) systemctl stop nginx.service || failed=1 ;;
    *)
      echo "ERROR: Invalid captured Nginx activity state: ${NGINX_BASELINE_ACTIVE_STATE:-unset}" >&2
      return 1
      ;;
  esac
  (( failed == 0 )) || {
    echo 'ERROR: Failed to restore the original Nginx active/enabled state.' >&2
    return 1
  }
  printf 'Restored original Nginx state: %s, %s.\n' "$NGINX_BASELINE_ACTIVE_STATE" "$NGINX_BASELINE_ENABLED_STATE"
}

platform_install_nginx() {
  if [[ "$PLATFORM_FAMILY" == debian ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y nginx
  else
    dnf -y install nginx
  fi
}

platform_nologin_shell() {
  if [[ -x /usr/sbin/nologin ]]; then printf '%s\n' /usr/sbin/nologin
  elif [[ -x /sbin/nologin ]]; then printf '%s\n' /sbin/nologin
  else printf '%s\n' /bin/false
  fi
}

platform_nginx_baseline_write() {
  local file
  : > /var/lib/vpn-deploy-nginx-baseline
  for file in "${NGINX_BASELINE_FILES[@]}"; do
    [[ -f "$file" && ! -L "$file" ]] && sha256sum "$file" >> /var/lib/vpn-deploy-nginx-baseline
  done
  [[ -s /var/lib/vpn-deploy-nginx-baseline ]] || {
    echo 'Could not establish a clean Nginx package baseline.' >&2; return 1;
  }
  chmod 0600 /var/lib/vpn-deploy-nginx-baseline
}

platform_nginx_existing_is_clean() {
  [[ -f /var/lib/vpn-deploy-nginx-baseline && ! -L /var/lib/vpn-deploy-nginx-baseline ]] || return 1
  sha256sum --status -c /var/lib/vpn-deploy-nginx-baseline || return 1
  ! systemctl is-active --quiet nginx || return 1
  ! systemctl is-enabled --quiet nginx || return 1
  local entry
  if [[ "$PLATFORM_FAMILY" == debian ]]; then
    [[ -z "$(find /etc/nginx/conf.d -mindepth 1 -print -quit 2>/dev/null)" ]] || return 1
    find /etc/nginx/sites-enabled -mindepth 1 ! -name default -print -quit 2>/dev/null | grep -q . && return 1
  else
    find /etc/nginx/conf.d -mindepth 1 ! -name default.conf -print -quit 2>/dev/null | grep -q . && return 1
    [[ -z "$(find /etc/nginx/sites-enabled -mindepth 1 -print -quit 2>/dev/null)" ]] || return 1
  fi
  return 0
}

# Explicit Oracle-only retry of the vendor default Nginx from a prior
# toolkit attempt. Keep the ordinary fresh-install gate unchanged.
platform_nginx_retry_check() {
  local baseline=/var/lib/vpn-deploy-nginx-baseline conf=/etc/nginx/nginx.conf
  local path contents expected unit dropins enabled active digest package_files
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 1
  [[ -f "$baseline" && ! -L "$baseline" && -f "$conf" && ! -L "$conf" ]] || return 1
  [[ "$(stat -c '%u:%g:%a:%h' "$baseline")" == 0:0:600:1 ]] || return 1
  [[ "$(stat -c '%u:%g:%a:%h' "$conf")" == 0:0:644:1 ]] || return 1
  expected="$(sha256sum "$conf")" || return 1
  printf '%s\n' "$expected" | cmp -s - "$baseline" || return 1
  digest="${expected%% *}"
  package_files="$(rpm -qf --qf '[%{FILENAMES} %{FILEDIGESTS}\n]' "$conf")" || return 1
  grep -Fxq "$conf $digest" <<< "$package_files" || return 1
  for path in /etc/nginx/conf.d /etc/nginx/default.d /etc/nginx/sites-enabled; do
    [[ ! -L "$path" ]] || return 1
    if [[ -e "$path" ]]; then
      [[ -d "$path" ]] || return 1
      contents="$(find "$path" -mindepth 1 -print -quit)" || return 1
      [[ -z "$contents" ]] || return 1
    fi
  done
  [[ -d /etc/nginx/conf.d && ! -L /etc/nginx ]] || return 1
  unit="$(systemctl show -p FragmentPath --value nginx.service)" || return 1
  dropins="$(systemctl show -p DropInPaths --value nginx.service)" || return 1
  enabled="$(systemctl show -p UnitFileState --value nginx.service)" || return 1
  active="$(systemctl show -p ActiveState --value nginx.service)" || return 1
  [[ "$unit" == /usr/lib/systemd/system/nginx.service && -z "$dropins" &&
     "$enabled" == disabled && "$active" == active ]] || return 1
}

platform_nginx_save_default() {
  local destination="$1"
  if [[ -L "$NGINX_DEFAULT_CANDIDATE" || -f "$NGINX_DEFAULT_CANDIDATE" ]]; then
    mv -- "$NGINX_DEFAULT_CANDIDATE" "$destination"
  fi
}

# Parse a complete C-locale semanage listing. Ignore ONLY the observed
# generic OL9 pool. An exact unreserved entry or any service-specific
# overlapping range still participates in conflict detection.
platform_selinux_port_owners() {
  local port="$1" protocol="$2" listing
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
  listing="$(LC_ALL=C semanage port -l)" || {
    echo 'Cannot read SELinux port policy.' >&2; return 1;
  }
  LC_ALL=C awk -v wanted="$port" -v proto="$protocol" '
    NF==0 || ($1=="SELinux" && $2=="Port") { next }
    $2=="udp" || $2=="sctp" || $2=="dccp" { next }
    $2 != proto || NF<3 || $1 !~ /^[[:alnum:]_]+_t$/ { bad=1; next }
    {
      seen=1
      line=$0
      sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "", line)
      sub(/[[:space:]]+$/, "", line)
      count=split(line, entries, /[[:space:]]*,[[:space:]]*/)
      for (i=1; i<=count; i++) {
        item=entries[i]
        if (item !~ /^[0-9]+(-[0-9]+)?$/) { bad=1; continue }
        n=split(item, bounds, "-")
        lo=bounds[1]+0; hi=bounds[n]+0
        if (hi>65535 || lo>hi) { bad=1; continue }
        if (wanted+0<lo || wanted+0>hi) continue
        if ($1=="unreserved_port_t" && item=="1024-32767") continue
        owners[$1]=1
      }
    }
    END {
      if (!seen || bad) { print "Incomplete or malformed SELinux port listing." > "/dev/stderr"; exit 1 }
      for (owner in owners) print owner
    }
  ' <<< "$listing"
}

# The local fallback must already be HTTP-labelled. Only the subscription
# listener may request a new exact mapping. Never relabel an existing service.
platform_selinux_port_check() {
  local port="$1" protocol="$2" type="$3" allow_new="$4" owners
  owners="$(platform_selinux_port_owners "$port" "$protocol")" || return 1
  if [[ "$owners" == "$type" ]]; then
    printf '%s\n' existing
  elif [[ -z "$owners" && "$allow_new" == yes ]]; then
    printf '%s\n' available
  else
    echo "Conflicting SELinux port assignment for $port/$protocol: ${owners:-unlabelled} (required: $type)." >&2
    return 1
  fi
}

platform_selinux_port_add() {
  local port="$1" protocol="$2" type="$3" flag="$4" disposition
  disposition="$(platform_selinux_port_check "$port" "$protocol" "$type" yes)" || return 1
  if [[ "$disposition" == existing ]]; then
    printf 'SELinux port %s/%s already has the required %s label.\n' "$port" "$protocol" "$type"
    return 0
  fi
  semanage port -a -t "$type" -p "$protocol" "$port" || return 1
  printf -v "$flag" '%s' 1
  platform_selinux_port_check "$port" "$protocol" "$type" no >/dev/null || return 1
  printf 'Added SELinux port mapping %s/%s -> %s.\n' "$port" "$protocol" "$type"
}

platform_selinux_ports_preflight() {
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  local mode
  mode=$(getenforce) || return 1
  case "$mode" in
    Disabled) return 0 ;;
    Enforcing|Permissive) ;;
    *) echo 'Unknown SELinux mode.' >&2; return 1 ;;
  esac
  platform_selinux_port_check "$1" tcp http_port_t yes >/dev/null || return 1
  if [[ -n "${2:-}" ]]; then
    platform_selinux_port_check "$2" tcp http_port_t no >/dev/null || return 1
  fi
}

platform_selinux_apply() {
  local http_port="${1:-8448}"
  [[ "$http_port" =~ ^[0-9]+$ ]] && (( http_port >= 1 && http_port <= 65535 )) || { echo "Invalid SELinux HTTP port: $http_port" >&2; return 1; }
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  platform_selinux_ports_preflight "$http_port" "${2:-}" || return 1
  local mode
  mode=$(getenforce) || return 1
  [[ "$mode" != Disabled ]] || return 0
  SELINUX_RULES_ADDED=1
  SELINUX_ADDED_HTTP_PORT=0
  SELINUX_HTTP_PORT="$http_port"
  command -v semanage >/dev/null 2>&1 || {
    echo 'SELinux is enabled but semanage is unavailable; refusing an unsafe install.' >&2; return 1;
  }
  command -v restorecon >/dev/null 2>&1 || {
    echo 'SELinux is enabled but restorecon is unavailable; refusing an unsafe install.' >&2; return 1;
  }
  # The parent rule grants traversal only; the subscription subtree gets the
  # narrower read-only HTTP content type. Existing custom rules are never replaced.
  SELINUX_ADDED_TLS=0
  SELINUX_ADDED_STATE=0
  SELINUX_ADDED_SUBS=0
  platform_selinux_port_add "$http_port" tcp http_port_t SELINUX_ADDED_HTTP_PORT || return 1
  platform_fcontext_add '/etc/ssl/vpn(/.*)?' cert_t SELINUX_ADDED_TLS || return 1
  platform_fcontext_add '/etc/vpn-deploy' httpd_sys_content_t SELINUX_ADDED_STATE || return 1
  platform_fcontext_add '/etc/vpn-deploy/subscriptions(/.*)?' httpd_sys_content_t SELINUX_ADDED_SUBS || return 1
  restorecon -RF /etc/ssl/vpn /etc/vpn-deploy
}

platform_fcontext_add() {
  local expression="$1" type="$2" flag="$3" rules existing
  rules=$(semanage fcontext -l -C) || return 1
  existing=$(printf '%s\n' "$rules" | awk -v rule="$expression" '$1==rule') || return 1
  if [[ -n "$existing" ]]; then
    printf '%s\n' "$existing" | grep -Fq ":$type:" || {
      echo "Conflicting pre-existing SELinux file-context rule: $expression" >&2; return 1;
    }
    return 0
  fi
  semanage fcontext -a -t "$type" "$expression" || return 1
  printf -v "$flag" '%s' 1
}

platform_selinux_rollback() {
  [[ "${PLATFORM_FAMILY:-}" == oracle ]] || return 0
  [[ "${SELINUX_ADDED_HTTP_PORT:-0}" == 1 ]] && semanage port -d -p tcp "${SELINUX_HTTP_PORT:-8448}" 2>/dev/null || true
  [[ "${SELINUX_ADDED_SUBS:-0}" == 1 ]] && semanage fcontext -d '/etc/vpn-deploy/subscriptions(/.*)?' 2>/dev/null || true
  [[ "${SELINUX_ADDED_STATE:-0}" == 1 ]] && semanage fcontext -d '/etc/vpn-deploy' 2>/dev/null || true
  [[ "${SELINUX_ADDED_TLS:-0}" == 1 ]] && semanage fcontext -d '/etc/ssl/vpn(/.*)?' 2>/dev/null || true
  command -v restorecon >/dev/null 2>&1 && restorecon -RF /etc/ssl/vpn /etc/vpn-deploy 2>/dev/null || true
}
