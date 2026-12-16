#!/bin/bash
# Installs the n8n forwarding rule on a Security Onion 3.x manager.
#   sudo bash install-on-so.sh http://<n8n_host_IP>:9090/webhook/security-onion/alerts
# Asks for the webhook token with input hidden, so it never lands on screen or in shell history.
# On the VM console (no paste), run security-onion\send-token-to-SO-vm.cmd on the Windows host
# while this script waits at its token prompt.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run it with sudo.'; exit 1; }
URL="${1:-}"
[[ "$URL" =~ ^https?://[^/]+/webhook/ ]] || { echo 'Usage: sudo bash install-on-so.sh http://<n8n_host_IP>:9090/webhook/security-onion/alerts'; exit 1; }
DIR=/opt/so/rules/elastalert/custom          # -> /opt/elastalert/rules/custom inside so-elastalert
FILE="$DIR/n8n-forward-alerts.yaml"
SRC="$(dirname "$0")/n8n-forward-alerts.yaml"
[[ -f "$SRC" ]] || { echo "Missing $SRC"; exit 1; }

# Addresses for the self-traffic exclusion: the n8n host and port from the URL, and the address SO
# uses to reach it. Suricata sees the rule's POSTs to n8n; alerts about them must not be forwarded.
N8N_HOST="$(sed -E 's|^https?://([^/:]+).*|\1|' <<< "$URL")"
N8N_PORT="$(sed -nE 's|^https?://[^/:]+:([0-9]+).*|\1|p' <<< "$URL")"
if [[ -z "$N8N_PORT" ]]; then [[ "$URL" == https://* ]] && N8N_PORT=443 || N8N_PORT=80; fi
N8N_IP="$(getent ahostsv4 "$N8N_HOST" | awk 'NR==1 {print $1}' || true)"
SO_IP="$( { ip -4 route get "$N8N_IP" 2>/dev/null || true; } | sed -nE 's/.* src ([0-9.]+).*/\1/p')"
[[ -n "$N8N_IP" && -n "$SO_IP" ]] || { echo "Cannot work out the n8n and SO addresses for $URL; nothing changed."; exit 1; }

clear || true    # send-token-to-SO-vm.ps1 only types when this prompt is alone on the screen
read -rsp 'n8n X-SO-Token (input hidden): ' TOKEN; echo
[[ "$TOKEN" =~ ^[A-Za-z0-9._~-]{16,128}$ ]] || { echo 'That does not look like the webhook token; nothing changed.'; exit 1; }

install -d -o 933 -g 933 -m 750 "$DIR"
install -o 933 -g 933 -m 640 /dev/null "$FILE"    # owner and mode first, so the token is never world-readable
sed -e "s|^\(  X-SO-Token: \)__N8N_TOKEN__\$|\1$TOKEN|" -e "s|^http_post2_url: .*|http_post2_url: $URL|" \
    -e "s|__SO_IP__|$SO_IP|g" -e "s|__N8N_IP__|$N8N_IP|g" -e "s|__N8N_PORT__|$N8N_PORT|g" "$SRC" > "$FILE"
unset TOKEN
if grep -qE '__[A-Z0-9_]+__' "$FILE"; then echo "A placeholder was not filled in; check $FILE"; exit 1; fi
echo "Installed $FILE (n8n at $N8N_IP:$N8N_PORT, reached from $SO_IP)"

grep -E 'rules_folder|scan_subdirectories' /opt/so/conf/elastalert/elastalert_config.yaml || true
HOSTPORT="$(echo "$URL" | sed -E 's|^(https?://[^/]+).*|\1|')"
echo -n 'n8n reachable: '; curl -s -m 10 -o /dev/null -w '%{http_code}\n' "$HOSTPORT/healthz" || true
echo 'ElastAlert loads new rules within a few minutes. Check:'
echo '  grep -i n8n /opt/so/log/elastalert/elastalert.log | tail'
if [[ "$URL" == http://* ]]; then
  # Plain HTTP: Suricata on SO sees the X-SO-Token header and would store it in alerts and PCAP.
  echo 'Keep the token out of Suricata alerts and PCAP. In SOC: Administration > Configuration > bpf > suricata, add'
  echo "  not (host $SO_IP and host $N8N_IP and tcp port $N8N_PORT)"
fi
