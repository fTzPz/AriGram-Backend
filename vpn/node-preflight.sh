#!/bin/bash
# Read-only local diagnostics. No network requests, credentials, or changes.
set -u
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail=0
check() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then printf '%s=PASS\n' "$name"; else printf '%s=FAIL\n' "$name"; fail=1; fi
}
port() {
  local name="$1" proto="$2" number="$3" result
  if ! command -v ss >/dev/null || ! result=$(ss -H -l -n "$proto" "sport = :$number" 2>/dev/null); then
    printf '%s=UNKNOWN\n' "$name"; fail=1
  elif [ -n "$result" ]; then
    printf '%s=OCCUPIED\n' "$name"; fail=1
  else
    printf '%s=FREE\n' "$name"
  fi
}
service() {
  local state
  state=$(systemctl is-active "$2" 2>/dev/null) || true
  case "$state" in active|inactive|failed|activating|deactivating) ;; *) state=unknown;; esac
  printf '%s=%s\n' "$1" "$state"
}
route4() { local result; result=$(ip -4 route show default 2>/dev/null) && [ -n "$result" ]; }
printf 'ARIVPN_NODE_PREFLIGHT_V1\n'
check DEBIAN grep -qx 'ID=debian' /etc/os-release
check DEBIAN_12 grep -Eq '^VERSION_ID="?12"?$' /etc/os-release
check AMD64 test "$(uname -m)" = x86_64
check SYSTEMD test -d /run/systemd/system
check IPV4_DEFAULT_ROUTE route4
check PYTHON3 command -v python3
port XRAY_TCP_443 -t 443
port WIREGUARD_UDP_51820 -u 51820
service XRAY_SERVICE arivpn-xray.service
service WIREGUARD_ARI0_SERVICE wg-quick@ari0.service
printf 'UTC=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
if [ "$fail" -eq 0 ]; then printf 'LOCAL_CHECKS=PASS\n'; else printf 'LOCAL_CHECKS=REVIEW\n'; fi
printf 'LIVE_VPN=NOT_TESTED\nBACKEND=NOT_TESTED\n'
exit "$fail"
