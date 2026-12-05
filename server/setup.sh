#!/usr/bin/env bash
# SektoraConnect relay/ID server setup. Run on the server as root, from the folder that holds
# docker-compose.yml (e.g. /opt/sektoraconnect).
#
#   bash setup.sh install   check prerequisites, start containers, open the needed firewall ports
#   bash setup.sh status    containers, listening ports, firewall rules
#   bash setup.sh pubkey    print the server public key (it goes into the client build)
#   bash setup.sh remove    stop containers and close the firewall ports (keys in ./data are kept)
#
# Why ufw works here: the containers use host networking, so Docker publishes no ports and does not
# bypass ufw (unlike published ports, see Senkronom's DOCKER-USER rules). This script never enables or
# reconfigures ufw itself, so it cannot lock out SSH; it refuses to run if ufw is not already active.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

TCP_RANGE="21115:21117"   # NAT test, ID/hole punching, relay
UDP_PORT="21116"          # ID registration and heartbeat
PORT_RE=':2111[5-9]([^0-9]|$)'
RULE_COMMENT="sektoraconnect"

die() { echo "ERROR: $*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root"; }

check_prereq() {
  command -v docker >/dev/null || die "docker not found"
  docker compose version >/dev/null 2>&1 || die "docker compose plugin not found"
  command -v ufw >/dev/null || die "ufw not found"
  command -v ss >/dev/null || die "ss not found"
  local st
  st="$(ufw status verbose)"
  grep -q '^Status: active' <<<"$st" || die "ufw is not active; it must be active so 21118/21119 stay closed"
  grep -q 'deny (incoming)' <<<"$st" || die "ufw default incoming policy is not deny"
}

check_ports_free() {
  # Ports in use are fine only if our own containers hold them (re-run of install).
  if [ -z "$(docker compose ps -q 2>/dev/null)" ] && ss -lntuH | grep -E "$PORT_RE"; then
    die "ports 21115-21119 are already used by another program (listed above)"
  fi
}

wait_for_pubkey() {
  local i
  for i in $(seq 1 30); do
    if compgen -G "data/*.pub" >/dev/null; then return 0; fi
    sleep 1
  done
  die "server key was not generated within 30 s; check: docker compose logs hbbs"
}

show_status() {
  docker compose ps
  echo "--- listening"
  ss -lntuH | grep -E "$PORT_RE" || echo "nothing listening on 21115-21119"
  echo "--- firewall"
  ufw status | grep -E "2111[5-9]" || echo "no ufw rules for 21115-21119"
}

case "${1:-}" in
  install)
    need_root
    check_prereq
    check_ports_free
    docker compose pull
    docker compose up -d
    wait_for_pubkey
    chmod 700 data
    ufw allow "$TCP_RANGE/tcp" comment "$RULE_COMMENT"
    ufw allow "$UDP_PORT/udp" comment "$RULE_COMMENT"
    show_status
    echo "--- public key (put it into the client build):"
    cat data/*.pub; echo
    ;;
  status)
    need_root
    show_status
    ;;
  pubkey)
    compgen -G "data/*.pub" >/dev/null || die "no public key yet; run install first"
    cat data/*.pub; echo
    ;;
  remove)
    need_root
    docker compose down
    ufw delete allow "$TCP_RANGE/tcp" || true   # rule may already be gone
    ufw delete allow "$UDP_PORT/udp" || true
    echo "stopped; keys kept in $DIR/data"
    ;;
  *)
    sed -n '2,9p' "$0"
    exit 2
    ;;
esac
