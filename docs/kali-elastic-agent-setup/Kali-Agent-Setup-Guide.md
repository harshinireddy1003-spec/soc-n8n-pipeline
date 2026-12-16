# Kali Elastic Agent Setup — Step by Step, with Screenshots

| | |
|---|---|
| **Result** | Kali's Elastic Agent is enrolled in Security Onion's Fleet and sends data to Elasticsearch. One item is still open: the Elastic Defend status (section 9). |
| **Platform** | Windows 11 PC · VirtualBox 7.2.22 · Kali VM `kali-linux-2026.3-virtualbox-amd64` · Security Onion 3.4.0 EVAL VM `SecurityOnion` (hostname `so-eval`) · Elastic Agent 9.4.9 |
| **Date** | 9 December 2026 |
| **Times** | UTC, as the logs record them. The clocks in the screenshots show local time, which is 5 hours behind UTC. |

> **Privacy:** No passwords or tokens appear in this guide. IP addresses and the enrollment token are hidden with black boxes in the screenshots, and written as `<placeholders>` in the text. The enrollment token is printed on screen during install. Hide or clear it before you take a screenshot.

**Contents**

1. What this guide covers
2. Words used in this guide
3. How the pieces connect
4. Part A: Repair the Security Onion black screen
5. Part B: Open the firewall for Kali
6. Part C: Install the Elastic Agent on Kali
7. Part D: Make Kali trust Security Onion's certificate
8. Part E: Check that it works
9. Open item: Elastic Defend status
10. Troubleshooting
11. Security notes
12. Command cheat sheet
13. Leftovers to tidy up

---

## 1. What this guide covers

This guide shows how the Kali virtual machine (VM) was connected to the Security Onion VM, and what was fixed along the way. Each step says what it does, what to type, and what you should see. The screenshots are in the `images` folder, numbered in reading order. Each address hidden in a screenshot is covered by a black box.

This guide continues the [Security Onion installation guide](../security-onion-install/Security-Onion-Install-Guide.md). Its section 11 points here.

**Results**

- The disk damage on Security Onion, caused by a Windows Update restart, was repaired. All 20 containers run.
- Kali's Elastic Agent is enrolled in Fleet, reports as connected, and sends data to Elasticsearch.
- One item is still open: the Elastic Defend status (section 9).

## 2. Words used in this guide

| Word | Plain meaning |
|---|---|
| **VM** (virtual machine) | A computer running inside your Windows PC, managed by VirtualBox. |
| **Security Onion (SO)** | A security monitoring system. It collects logs and alerts and stores them so you can search them. |
| **SOC** | Security Onion's web console. You log in to it in a browser. |
| **Elasticsearch** | The database where Security Onion stores logs. It listens on port **9200**. |
| **Fleet** | Security Onion's control panel for agents. It listens on port **8220**. |
| **Elastic Agent** | A small program on a computer (here, Kali) that sends its logs to Security Onion. |
| **Elastic Defend** | The endpoint-protection part of the agent. It runs as its own process. |
| **Enrollment token** | A secret code from Fleet that lets a new agent join. Treat it like a password. |
| **Certificate** | A digital ID that proves a server is who it says it is. |
| **CA** (certificate authority) | The signer of certificates. A computer that trusts a CA also trusts the certificates that CA signed. Security Onion has its own CA, which Kali does not trust by default. |
| **Firewall rule** | A rule that says which addresses may connect to which ports. |
| **NAT** | How VirtualBox lets a VM reach the network through your PC. Security Onion sees the Kali VM as your PC's address. |
| **Snapshot** | A saved copy of a VM that you can go back to. |

**Placeholders used in this guide**

| Placeholder | What it stands for |
|---|---|
| `<SO_IP>` | The IP address of the Security Onion VM |
| `<PC_IP>` | The Wi-Fi address of your Windows PC. The Kali VM appears to Security Onion as this address |

## 3. How the pieces connect

```
   KALI VM                                SECURITY ONION VM (so-eval)
 +------------------+   settings (8220)   +------------------------------+
 | Elastic Agent    | ------------------> | Fleet: agent control         |
 |                  |                     |                              |
 |                  |   logs (9200)       | Elasticsearch: log storage   |
 |                  | ------------------> |                              |
 +------------------+                     +------------------------------+
   Security Onion sees Kali as <PC_IP>
```

Three things must be true before Kali can send logs:

1. Kali can find Security Onion by name. The name `so-eval` must point to `<SO_IP>`.
2. Kali trusts Security Onion's certificate authority (CA).
3. Security Onion's firewall lets `<PC_IP>` reach ports 8220 and 9200.

Each part below makes one of these true.

---

## 4. Part A: Repair the Security Onion black screen

### What happened

Windows Update restarted the PC while the Security Onion VM was running. The VM was not shut down cleanly, and part of the disk's file-system structure was damaged. At the next start, Security Onion stopped in **emergency mode**, with a black screen and a rescue prompt.

### What we did

1. Took a VirtualBox snapshot named `before-xfs-repair`. This is a safety copy.
2. In the rescue shell, ran `xfs_repair`, the disk checker for the XFS file system.
3. Moved the files that the checker collected in `lost+found` back to their folders. They were SELinux policy files, container image metadata, and the Docker network database.
4. Restarted Security Onion and checked its containers.

![Security Onion stopped in emergency mode](images/agent-01-repair-emergency-shell.png)

*Figure 1. The VM stopped in emergency mode. The prompt `pre-mount:/#` is the rescue shell, where the repair was done.*

![All 20 containers running](images/agent-02-repair-services-running.png)

*Figure 2. After the repair, `so-status` lists 20 containers, and each one is `running`.*

> Keep the `before-xfs-repair` snapshot until Security Onion has run well for a while. Then delete it to free space (section 13).

---

## 5. Part B: Open the firewall for Kali

### Why

Security Onion's firewall lets an address reach a service only if that address is on the list for that service. Kali needs Fleet (port 8220) and Elasticsearch (port 9200). Kali appears to Security Onion as your PC's Wi-Fi address, `<PC_IP>`.

### What to do

Use the command line on the Security Onion console. In this lab, a change saved on the SOC settings page did not reach the firewall configuration. The command below did.

Log in to the console as `admin`, then run:

```bash
sudo so-firewall --apply includehost elasticsearch_rest <PC_IP>
```

Check the result straight after the command:

```bash
echo $?
```

`0` means success.

> Running `sudo so-firewall --apply` on its own changes nothing unless the address is already on a list. Add the address with `includehost` first.

![Firewall change applied](images/agent-03-firewall-rule-added.png)

*Figure 3. The output ends with `Successfully applied firewall changes`. The rules now allow your PC's address to reach ports 9200, 8220, 5055 and 8443. Each hidden address is marked "IP hidden".*

> **Warning:** This opens Elasticsearch to every VM behind your PC's NAT. Those VMs still need a login, but remove the address when you no longer need it:
>
> ```bash
> sudo so-firewall removehost <PC_IP>
> ```
>
> This removes the address from all lists, so the agent stops sending data until you add the address again.

---

## 6. Part C: Install the Elastic Agent on Kali

Work in Kali's terminal as `root`. The Elastic Agent 9.4.9 package is in `/home/kali/elastic-agent-9.4.9-linux-x86_64`.

### C1. Check that Fleet answers

```bash
curl -sk --max-time 10 https://<SO_IP>:8220/api/status
```

Expected output:

```
{"name":"fleet-server","status":"HEALTHY"}
```

`-k` skips certificate checks. Use it only for this quick test.

![Fleet status is HEALTHY](images/agent-04-fleet-status-healthy.png)

*Figure 4. Fleet answers with `"status":"HEALTHY"`.*

### C2. Give Security Onion a name on Kali

```bash
echo '<SO_IP> so-eval so-eval.localdomain' >> /etc/hosts
```

The agent sends its logs to `https://so-eval:9200`, so Kali must know the name `so-eval`.

### C3. Save Fleet's certificate for the installer

```bash
openssl s_client -connect <SO_IP>:8220 -showcerts </dev/null 2>/dev/null | sed -n '/BEGIN.CERTIFICATE/,/END.CERTIFICATE/p' > /root/so-fleet-chain.pem
```

> This saves the certificate the server shows on first contact, without checking it against a known authority. That is called "trust on first use". For a stricter check, compare the fingerprint with a value you trust.

### C4. Run the installer

```bash
cd /home/kali/elastic-agent-9.4.9-linux-x86_64
./elastic-agent install --url=https://<SO_IP>:8220 --certificate-authorities=/root/so-fleet-chain.pem
```

The installer asks three questions:

| Prompt | What to type |
|---|---|
| `Do you want to continue? [Y/n]` (install at /opt/Elastic/Agent) | `y` |
| `Do you want to enroll this Agent into Fleet? [Y/n]` | `y` |
| `Fleet enrollment token:` | The token from Fleet (see the note below) |

> Copy the enrollment token from Fleet in the SOC web console, on the **Add agent** screen. That screen is not captured in this guide. The token is printed on screen as you paste it. Treat it like a password.

![Install and enrollment succeeded](images/agent-05-install-success.png)

*Figure 5. The installer reports `Successfully enrolled the Elastic Agent`, and then `Elastic Agent has been successfully installed`. The token and the Fleet address are hidden.*

Right after installing, the agent may log certificate errors. Part D fixes them.

---

## 7. Part D: Make Kali trust Security Onion's certificate

### Why

Security Onion's Elasticsearch uses a certificate that Security Onion's own CA signed. Kali does not trust that CA by default, so the agent refuses to send logs and logs this error:

```
x509: certificate signed by unknown authority
```

![Agent log showing the x509 error](images/agent-06-x509-error-example.png)

*Figure 6. The error from the agent log, at 22:23 UTC. It appeared just before the agent restarted. Later checks found no error entries after 22:33 UTC.*

### Steps

**1. Copy Security Onion's CA certificate to Kali.** On the Security Onion console, print the certificate. The file can be read without root:

```bash
cat /etc/pki/ca.crt
```

Copy everything from `-----BEGIN CERTIFICATE-----` to `-----END CERTIFICATE-----` into a new file on Kali, `/root/so-ca.pem`. Use any copy method you trust.

**2. Check the fingerprint on Kali.** A fingerprint is a short code made from the certificate. The copy on Kali must have the same fingerprint as the original on Security Onion:

```bash
openssl x509 -in /root/so-ca.pem -noout -fingerprint -sha256
```

To print the original's fingerprint, run the same command on the Security Onion console with `/etc/pki/ca.crt` in place of `/root/so-ca.pem`. In this lab the value was:

```
sha256 Fingerprint=62:A0:FD:07:…:3C:16:CA:83
```

The middle is shortened here; figure 7 shows the full value. Your own Security Onion has a different one.

If the fingerprint differs, stop. You copied the wrong text, so start again from step 1.

**3. Install the CA and restart the agent:**

```bash
cp /root/so-ca.pem /usr/local/share/ca-certificates/so-eval-ca.crt
update-ca-certificates
systemctl restart elastic-agent
```

**4. Test the connection:**

```bash
curl -s -o /dev/null -w 'ES_TLS_HTTP=%{http_code}\n' https://so-eval:9200/
```

Expected: `ES_TLS_HTTP=401`.

A `401` is good news. It means the TLS connection works and Elasticsearch is asking for a login. Any other result means the trust is still broken.

![CA fingerprint matches and the TLS test returns 401](images/agent-07-ca-fingerprint-match.png)

*Figure 7. The fingerprint printed by the check matches the value above. `ES_TLS_HTTP=401` means the TLS connection works. `AGENT_RESTART=0` means the restart succeeded.*

---

## 8. Part E: Check that it works

### E1. Agent health

```bash
elastic-agent status --output full
```

What you should see:

| Line | Healthy value |
|---|---|
| `fleet` | `(HEALTHY) Connected` |
| `elastic-agent` | `(HEALTHY) Running` |
| `endpoint` | `(HEALTHY) Healthy: communicating with endpoint service` |
| Elastic Defend (`elastic-defend-1` policy) | Should also be HEALTHY. See section 9 |

![Agent status tree](images/agent-08-status-tree.png)

*Figure 8. The status at 22:29 UTC, before Elastic Defend was restarted. Fleet is connected. The Elastic Defend lines still show DEGRADED. Section 9 explains.*

### E2. Data is flowing

Show the agent's open connections to port 9200:

```bash
ss -tnp '( dport = :9200 )'
```

You should see `ESTAB` lines, with Elastic processes such as `elastic-endpoin` in the list.

To watch packets for 40 seconds, run this. Lines that end in `length` followed by a number above 0 carry data:

```bash
sudo timeout 40 tcpdump -nn -i any 'tcp dst port 9200'
```

![Data flowing to port 9200](images/agent-09-data-flowing.png)

*Figure 9. A 40-second capture checked at 22:43 UTC. Six source ports sent data to port 9200. The socket line shows the Elastic Defend process connected. The VM's NAT addresses are hidden.*

> **Not captured in this guide:** the SOC web console. To check there, search the logs for the Kali host name. This step has not been checked on screen.
>
> **Update, 10 December 2026:** Hunt in the SOC web console found Elastic Defend's alert from Kali with the query `event.dataset:endpoint.alerts`. The Alerts page did not list it (section 9).

---

## 9. Open item: Elastic Defend status

**What it is.** Elastic Defend is the endpoint-protection part of the agent. It runs as its own process and reports its own status line.

**What we saw.**

- Before it was restarted at 22:32 UTC, Elastic Defend showed **DEGRADED** (`Applied policy 'elastic-defend-1'`).
- Its own log showed connection failures to `so-eval:9200`, certificate errors from before the CA fix, and the messages `Initial Policy Application Failed`, `Could not check the quarantine directory` and `rtnetlink` errors.
- After the restart, the data check in Part E showed Elastic Defend connected to port 9200.
- The last full status view that includes the Elastic Defend lines is from 22:29 UTC. A fresh check is still needed.

![Elastic Defend log errors](images/agent-10-defend-log-errors.png)

*Figure 10. Elastic Defend's log at 22:31 UTC, before its restart. It shows connection failures and policy errors.*

> **Update, 10 December 2026.** Elastic Defend's malware protection worked in the pipeline's [end-to-end test](../END-TO-END-TEST.md): it detected the EICAR test file on Kali, removed it, and raised a *Malware Prevention Alert* (`event.dataset: endpoint.alerts`). Security Onion stored the alert. After a fix to the forwarding rule, Elastic Defend's alerts reached the n8n pipeline too ([finding 2](../END-TO-END-TEST.md#2-elastic-defend-alerts-are-not-forwarded)). The status line was not checked again, so the commands below still apply.

**What to do next.**

```bash
elastic-agent status --output full
grep -i error /opt/Elastic/Endpoint/state/log/endpoint-000000.log | tail -n 20
```

If the endpoint lines still say DEGRADED, the last 20 error lines show why. The cause is not confirmed yet.

---

## 10. Troubleshooting

| What you see | Likely cause | Fix |
|---|---|---|
| `x509: certificate signed by unknown authority` | Kali does not trust Security Onion's CA | Part D |
| `Could not connect to server` for `so-eval:9200` or `:8220` | The firewall blocks Kali, or the name is missing | Part B (firewall) and C2 (name) |
| Warning: `certificate is presented without its certificate chain` | Harmless. The output also checks the CA fingerprint, and trust comes from the CA installed in Part D | Nothing. Data still flows (figure 11) |
| The firewall command ran, but nothing changed | The address was not on a list yet | Use `includehost` first (Part B) |
| A change saved on the SOC settings page did not apply | In this lab, the save never reached the firewall configuration | Use the command line (Part B) |
| Black screen after a restart | Disk damage from an unclean shutdown | Part A |
| `curl` to Fleet returns nothing | Fleet is down, or the address is wrong | On Security Onion: `sudo so-status`. Check the address |
| Elastic Defend shows DEGRADED | Open item | Section 9 |

![Harmless warning in the agent log](images/agent-11-harmless-warning.png)

*Figure 11. A warning, not an error. It is expected in this setup, because the output also pins the CA fingerprint. Data still flowed (section 8).*

---

## 11. Security notes

- **The enrollment token is a secret.** It was printed on screen while this lab was set up. If it was pasted into any chat, document or ticket, treat it as exposed. Once the agent is enrolled, revoke that token in Fleet and create a new one only when you need it.
- **The firewall rule** exposes Security Onion's ports to `<PC_IP>`. Every VM behind your PC's NAT shares that address. Keep the rule only while you need it, and remove it with `sudo so-firewall removehost <PC_IP>`.
- **Never type passwords into a chat, ticket or document.** This includes the sudo password and the VM password.
- **The CA certificate is public.** What matters is the fingerprint check, not keeping the certificate secret.
- **`curl -k` and the unchecked `openssl s_client` test** are for quick checks only.

---

## 12. Command cheat sheet

| Task | Where | Command |
|---|---|---|
| Check Security Onion services | Security Onion console | `sudo so-status` |
| Allow an address to Elasticsearch | Security Onion console | `sudo so-firewall --apply includehost elasticsearch_rest <PC_IP>` |
| Remove an address from all firewall lists | Security Onion console | `sudo so-firewall removehost <PC_IP>` |
| Print Security Onion's CA certificate | Security Onion console | `cat /etc/pki/ca.crt` |
| Name Security Onion on Kali | Kali | `echo '<SO_IP> so-eval so-eval.localdomain' >> /etc/hosts` |
| Test Fleet | Kali | `curl -sk --max-time 10 https://<SO_IP>:8220/api/status` |
| Check a CA fingerprint | Kali | `openssl x509 -in /root/so-ca.pem -noout -fingerprint -sha256` |
| Trust Security Onion's CA | Kali | `cp /root/so-ca.pem /usr/local/share/ca-certificates/so-eval-ca.crt && update-ca-certificates` |
| Restart the agent | Kali | `systemctl restart elastic-agent` |
| Test Elasticsearch TLS | Kali | `curl -s -o /dev/null -w '%{http_code}\n' https://so-eval:9200/` (expect `401`) |
| Agent health | Kali | `elastic-agent status --output full` |
| Connections to port 9200 | Kali | `ss -tnp '( dport = :9200 )'` |

---

## 13. Leftovers to tidy up

- **Snapshot `before-xfs-repair`** still exists. Delete it when Security Onion has run well for a while.
- **Two files from the damage were not restored.** One is Java's certificate store, and nothing needs it, because Security Onion has no Java. The other is `/etc/sysconfig/ebtables-config`, and its service is disabled.
- **The temporary serial log port** on the Security Onion VM is set to disconnected. To remove it completely, shut that VM down, then run `VBoxManage modifyvm SecurityOnion --uart1 off`.
- **Drive G:** run `chkdsk G: /f` from an administrator terminal with both VMs off. Windows marked the drive as dirty.
- **Windows Update:** set active hours, or shut the VMs down before updates. A forced restart caused the damage.
