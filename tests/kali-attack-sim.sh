#!/usr/bin/env bash
# Benign lab test for the SOC pipeline: makes Security Onion raise alerts from a Kali VM.
# Use it only against a Security Onion box you own. Nothing here exploits anything.
#   bash kali-attack-sim.sh <security-onion-host-or-ip>
set -u
SO=${1:?usage: bash kali-attack-sim.sh <security-onion-host-or-ip>}
step() { printf '\n== %s  %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
probe() { curl -s -m 10 -o /dev/null -w "HTTP %{http_code}  $1\n" -A "$2" "http://$SO$3"; }

step "1/6 ICMP echo"
ping -c 2 -W 2 "$SO" | tail -n 2

step "2/6 failed SSH logins with made-up users"
for u in kali-test-alice kali-test-bob kali-test-carol; do
  ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PasswordAuthentication=no \
      -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
      "$u@$SO" exit 2>&1 | tail -n 1
done

step "3/6 TCP connect scan of the 1000 most common ports"
nmap -sT -Pn -T4 --max-retries 1 --host-timeout 180s "$SO" | grep -E '^[0-9]+/tcp|Nmap done'

step "4/6 web requests with scanner user agents"
probe nmap-nse 'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)' /
probe nikto 'Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)' /
probe sqlmap 'sqlmap/1.8.2#stable (https://sqlmap.org)' '/index.php?id=1%27%20UNION%20SELECT%20NULL,NULL,NULL--'

step "5/6 Shellshock-style header (CVE-2014-6271 pattern)"
probe shellshock '() { :; }; echo; /bin/cat /etc/passwd' /cgi-bin/status

step "6/6 EICAR anti-virus test file on this endpoint (for Elastic Defend)"
echo 'WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=' | base64 -d > ~/eicar-test.com
sleep 3
ls -l ~/eicar-test.com 2>&1 || true

step "done"
