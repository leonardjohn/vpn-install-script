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
    debian:12:x86_64)
      PLATFORM_FAMILY=debian
      PLATFORM_LABEL='Debian 12 amd64'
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
      BASE_PACKAGES=(ca-certificates curl unzip jq file openssl iproute socat kmod python3 policycoreutils policycoreutils-python-utils)
      ;;
    *)
      echo "Unsupported platform: ${PLATFORM_ID}:${PLATFORM_VERSION}:${PLATFORM_ARCH}. Supported: Debian 12 x86_64 and Oracle Linux 9 aarch64." >&2
      return 1
      ;;
  esac

  [[ -x "$(command -v systemctl 2>/dev/null || true)" ]] || {
    echo 'A systemd host is required.' >&2; return 1;
  }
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

platform_nginx_save_default() {
  local destination="$1"
  if [[ -L "$NGINX_DEFAULT_CANDIDATE" || -f "$NGINX_DEFAULT_CANDIDATE" ]]; then
    mv -- "$NGINX_DEFAULT_CANDIDATE" "$destination"
  fi
}

platform_selinux_apply() {
  [[ "$PLATFORM_FAMILY" == oracle ]] || return 0
  command -v getenforce >/dev/null 2>&1 || return 0
  local mode
  mode=$(getenforce)
  [[ "$mode" != Disabled ]] || return 0
  SELINUX_RULES_ADDED=1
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
  platform_fcontext_add '/etc/ssl/vpn(/.*)?' cert_t SELINUX_ADDED_TLS
  platform_fcontext_add '/etc/vpn-deploy' httpd_sys_content_t SELINUX_ADDED_STATE
  platform_fcontext_add '/etc/vpn-deploy/subscriptions(/.*)?' httpd_sys_content_t SELINUX_ADDED_SUBS
  restorecon -RF /etc/ssl/vpn /etc/vpn-deploy
}

platform_fcontext_add() {
  local expression="$1" type="$2" flag="$3" rules existing
  rules=$(semanage fcontext -l -C)
  existing=$(printf '%s\n' "$rules" | grep -F -- "$expression" || true)
  if [[ -n "$existing" ]]; then
    printf '%s\n' "$existing" | grep -Fq ":$type:" || {
      echo "Conflicting pre-existing SELinux file-context rule: $expression" >&2; return 1;
    }
    return 0
  fi
  semanage fcontext -a -t "$type" "$expression"
  printf -v "$flag" '%s' 1
}

platform_selinux_rollback() {
  [[ "${PLATFORM_FAMILY:-}" == oracle ]] || return 0
  [[ "${SELINUX_ADDED_SUBS:-0}" == 1 ]] && semanage fcontext -d '/etc/vpn-deploy/subscriptions(/.*)?' 2>/dev/null || true
  [[ "${SELINUX_ADDED_STATE:-0}" == 1 ]] && semanage fcontext -d '/etc/vpn-deploy' 2>/dev/null || true
  [[ "${SELINUX_ADDED_TLS:-0}" == 1 ]] && semanage fcontext -d '/etc/ssl/vpn(/.*)?' 2>/dev/null || true
  command -v restorecon >/dev/null 2>&1 && restorecon -RF /etc/ssl/vpn /etc/vpn-deploy 2>/dev/null || true
}
