#!/usr/bin/env bash
# CD4.7C: explicit additive counter-only installation, status, and manual reset.
set -Eeuo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
case "${1:-}" in
  --ssh-check)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/ssh_fleet.py" "$@"
    ;;
  --traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/traffic_fleet.py" "$@"
    ;;
  --audit)
    shift
    if [[ $EUID == 0 && "$(uname -s)" == Linux ]]; then
      exec /usr/bin/python3 -I -B "$HERE/tools/audit/deployment.py" "$@"
    fi
    exec python3 -I -B "$HERE/tools/audit/deployment.py" "$@"
    ;;
  --plan)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/plan.py" "$@"
    ;;
  --billing-cycle)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/billing_cycle.py" "$@"
    ;;
  --prepare-traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/prepare.py" "$@"
    ;;
  --install-traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_traffic.py" install "$@"
    ;;
  --traffic-status)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_traffic.py" status "$@"
    ;;
  --reset-traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_traffic.py" reset "$@"
    ;;
  --install-subscription-traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_subscription.py" install "$@"
    ;;
  --subscription-traffic-status)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_subscription.py" status "$@"
    ;;
  --publish-subscription-traffic)
    shift
    exec python3 -I -B "$HERE/tools/lifecycle/install_subscription.py" refresh "$@"
    ;;
  --help|-h|"")
    cat <<'HELP'
VPN Deployment Toolkit — CD4.8B unified traffic candidate
  bash vpn-toolkit.sh --ssh-check SSH_ALIAS [SSH_ALIAS ...]  # read-only live PQ check
  bash vpn-toolkit.sh --traffic {status|publication-status|publish|reset-check|reset|release} --target SSH_ALIAS:root|sudo
    Publish/reset/release require the corresponding --confirm-* flag; reset/release accept exactly one target.
    reset-check/release apply to CD4.5 only.
  sudo bash vpn-toolkit.sh --audit
  bash vpn-toolkit.sh --audit --target SSH_ALIAS:root --target SSH_ALIAS:sudo
  bash vpn-toolkit.sh --plan --audit-file CD4.7A-FLEET-AUDIT.json
  bash vpn-toolkit.sh --billing-cycle --quota-bytes BYTES --reset-day DAY --timezone IANA_ZONE
  bash vpn-toolkit.sh --prepare-traffic --fleet-policy FLEET-POLICY.json
  bash vpn-toolkit.sh --install-traffic --fleet-policy FLEET-POLICY.json --confirm-install
  bash vpn-toolkit.sh --traffic-status --fleet-policy FLEET-POLICY.json
  bash vpn-toolkit.sh --reset-traffic --fleet-policy FLEET-POLICY.json --target SSH_ALIAS --confirm-reset
  bash vpn-toolkit.sh --install-subscription-traffic --fleet-policy FLEET-POLICY.json --confirm-publish
  bash vpn-toolkit.sh --subscription-traffic-status --fleet-policy FLEET-POLICY.json
  bash vpn-toolkit.sh --publish-subscription-traffic --fleet-policy FLEET-POLICY.json --confirm-publish
Traffic installation is counter-only; subscription publication is a separate explicitly authorized action.
No core upgrade or new quota enforcement; explicit release uses existing CD4.5 policy.
Status samples current counters. Reset archives the local ledger and preserves the billing cycle.
HELP
    ;;
  *)
    printf '%s\n' 'STOP: unsupported CD4.7D action; see --help.' >&2
    exit 2
    ;;
esac
