# Installation and setup guide

This guide takes you from an empty PC to the first AI triage report in Slack. You set up the parts in
the order they depend on each other, and each step ends with a check that tells you it worked. What
the pipeline does and how it works is in the [README](README.md).

1. [Before you start](#1-before-you-start)
2. [Get the code](#2-get-the-code)
3. [Create the secrets](#3-create-the-secrets)
4. [Start the Postgres buffer](#4-start-the-postgres-buffer)
5. [Install Ollama and the model](#5-install-ollama-and-the-model)
6. [Start n8n and create an API key](#6-start-n8n-and-create-an-api-key)
7. [Deploy the workflows](#7-deploy-the-workflows)
8. [Connect Slack](#8-connect-slack)
9. [Let Security Onion reach n8n](#9-let-security-onion-reach-n8n)
10. [Install the forwarding rule on Security Onion](#10-install-the-forwarding-rule-on-security-onion)
11. [Test it end to end](#11-test-it-end-to-end)
12. [Troubleshooting](#12-troubleshooting)
13. [Update or remove it](#13-update-or-remove-it)

## 1. Before you start

### What you need

| Part | Version | Notes |
|---|---|---|
| A PC or server for the pipeline | Windows 10/11, macOS or Linux | Tested on Windows 11. Keep about 8 GB of RAM free for the model. A supported GPU makes the analysis much faster but is not required. |
| Docker | Docker Desktop, or Docker Engine with the Compose plugin | Tested with Docker 29.10. |
| Node.js | 20 or later | Runs the setup, deploy and test scripts. Tested with 26.12. |
| Git | any | To clone this repository. |
| Ollama | current | Runs the local model. Tested with 0.40.21. |
| n8n | 2.0 or later, in Docker | [Step 6](#6-start-n8n-and-create-an-api-key) starts one. Tested with 3.5.5. |
| Slack | a workspace where you may add apps | Receives the reports. |
| Security Onion | 3.x manager | Sends the alerts. Tested with 3.4.0 (evaluation install). It must be able to reach the pipeline PC on TCP port 9090. |

No Security Onion yet? The lab this was tested in is documented step by step, with screenshots: the
[Security Onion install guide](docs/security-onion-install/Security-Onion-Install-Guide.md) (the VM had
12 GB of RAM and a 200 GB disk), then the
[Kali Elastic Agent guide](docs/kali-elastic-agent-setup/Kali-Agent-Setup-Guide.md) for a test endpoint.
The [end-to-end test](docs/END-TO-END-TEST.md) shows what a working run looks like.

### Names and ports in this guide

| What | Value | Where to change it |
|---|---|---|
| n8n (editor, API and webhooks) | `http://localhost:9090` on the pipeline PC (container port 5678) | `-p` in step 6; then `--url` for the scripts, and the URL you give the installer in step 10 |
| Postgres | container `soc-postgres`, database `soc`; `127.0.0.1:15432` from the PC only | `docker-compose.yml` |
| Docker network | `soc-pipeline`: n8n reaches Postgres there as `soc-postgres:5432` | `docker-compose.yml` |
| Ollama | port 11434 on the PC; n8n reaches it as `http://host.docker.internal:11434` | `ollamaUrl` in `n8n/deploy.mjs` |
| Alert webhook | `POST /webhook/security-onion/alerts` with header `X-SO-Token` | `ingestPath` in `n8n/deploy.mjs` |
| Time zone of the schedules | `America/New_York` | `timezone` in `n8n/deploy.mjs` |

`<SO_IP>` stands for the Security Onion manager's address, and `<n8n_host_IP>` for the pipeline PC's
LAN address, the one Security Onion uses to reach it.

## 2. Get the code

On this repository's GitHub page, choose **Code** and copy the HTTPS address. Then clone it and go
into the folder:

```powershell
git clone <repository address>
cd soc-n8n-pipeline
```

Run every later command on the PC from this folder.

## 3. Create the secrets

```powershell
node tools/init-secrets.mjs
```

It creates `secrets/` with four files:

| File | What it is |
|---|---|
| `pg_admin_password.txt` | Password of `soc_admin`, the Postgres owner |
| `pg_n8n_password.txt` | Password of `soc_n8n`, the login n8n uses |
| `webhook_token.txt` | The `X-SO-Token` value that Security Onion sends with every alert |
| `publish-denylist.txt` | Your private strings for the pre-publish check (comments only at first) |

The values are random letters and digits with no line break at the end. The script never prints a
value and never overwrites a file, so you can run it again safely. To use a webhook token of your
own, write it to `secrets/webhook_token.txt` before you run the script: 16 to 128 letters, digits,
`.`, `_`, `~` or `-`, with no line break at the end.

`secrets/` is git-ignored. Don't copy these values into other files: the scripts read them from here.

## 4. Start the Postgres buffer

```powershell
docker compose up -d
docker compose ps
```

Within a minute, `docker compose ps` shows `soc-postgres` as `Up … (healthy)` on
`127.0.0.1:15432->5432/tcp`. The first start creates the `soc` schema (tables, functions and views)
and the login `soc_n8n`. That login can read, insert and update, but it can't change the schema or
delete rows directly. Postgres listens on `127.0.0.1` only, so other machines can't reach it.

**Check:**

```powershell
docker exec soc-postgres psql -U soc_n8n -d soc -c "SELECT * FROM soc.v_queue;"
```

It prints an empty result, `(0 rows)`.

## 5. Install Ollama and the model

1. Install Ollama from [ollama.com/download](https://ollama.com/download) and start it.
2. Download the model (4.9 GB):
   ```powershell
   ollama pull hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M
   ```

**Check:** `ollama list` shows the model.

Ollama must be running whenever an analysis runs (every 10 minutes). On Windows it is a tray app, so
let it start when you sign in. If it isn't running, the batch fails, its alerts go back in the queue,
and the error is posted to Slack.

**Linux:** Docker doesn't define `host.docker.internal` there by itself. Add
`--add-host=host.docker.internal:host-gateway` to the `docker run` command in step 6. Also make Ollama
listen on an address the container can reach, for example with `OLLAMA_HOST=0.0.0.0:11434` in its
systemd service, and allow port 11434 only from Docker's networks. The tested setup is Windows with
Docker Desktop, where both already work.

## 6. Start n8n and create an API key

```powershell
docker run -d --name n8n --restart unless-stopped -p 9090:5678 -v n8n_data:/home/node/.n8n --network soc-pipeline n8nio/n8n:latest
```

This runs n8n on port 9090. Its workflows and encrypted credentials are kept in the volume
`n8n_data`, and the network `soc-pipeline` lets it reach `soc-postgres`.

Do you already run n8n in Docker? Then skip that command and connect your container to the network
instead. Use its name in place of `n8n` and its port in place of 9090 for the rest of this guide:

```powershell
docker network connect soc-pipeline <your n8n container>
```

Then:

1. Open `http://localhost:9090` and create the owner account. The account stays in your n8n.
2. Open **Settings → n8n API** and create an API key. Copy it.
3. Paste it into a new text file, `secrets/n8n_api_key.txt`, and save it. `secrets/` is git-ignored.

**Check** that n8n can reach Ollama and Postgres:

```powershell
docker exec n8n node -e "fetch('http://host.docker.internal:11434/api/version').then(r=>r.text()).then(console.log)"
docker exec n8n node -e "require('net').connect(5432,'soc-postgres').on('connect',()=>{console.log('soc-postgres reachable');process.exit()}).on('error',e=>{console.log(e.message);process.exit(1)})"
```

The first command prints Ollama's version, such as `{"version":"0.40.21"}`. The second prints
`soc-postgres reachable`.

## 7. Deploy the workflows

The schedules run in the time zone `America/New_York`. To use yours, change `timezone` near the top
of `n8n/deploy.mjs` first, for example to `Europe/London` or `Asia/Kolkata`.

```powershell
node n8n/deploy.mjs --key-file secrets/n8n_api_key.txt
```

Add `--url http://localhost:<port>` if n8n isn't on port 9090. The script:

* creates four credentials in n8n: *SOC Postgres buffer*, *SOC webhook token (X-SO-Token)* and
  *Ollama (local host)* get their values from `secrets/` and the settings above; *SOC Slack bot*
  gets a placeholder, which you replace in step 8;
* creates the workflows *SOC-00 · Error handler*, *SOC-01 · Security Onion ingest*,
  *SOC-02 · Batch AI triage → Slack* and *SOC-03 · Health & retention*, tagged *SOC pipeline*,
  with SOC-00 as the error workflow of the other three, and publishes them;
* writes the deployed workflows back to `workflows/*.json`, with every Slack channel blank. In a git
  clone, `git status` then shows them as changed, because your n8n gives them new IDs;
* prints the two webhook addresses.

On the first run it warns `no Slack channel yet` once for each of the four Slack nodes. That is
expected: you set the channels in step 8. A re-run is safe. It updates everything in place, keeps
the Slack channels you set in n8n, and never overwrites the Slack credential.

**Check:** n8n lists the four SOC workflows, and they are published.

## 8. Connect Slack

1. Go to [api.slack.com/apps](https://api.slack.com/apps), choose **Create New App → From scratch**,
   and pick a name and your workspace.
2. Open **OAuth & Permissions**. Under **Bot Token Scopes**, add `chat:write`. Add
   `chat:write.public` too if the bot should post to public channels without being invited. Install
   the app to the workspace, then copy the **Bot User OAuth Token** (`xoxb-…`).
3. Open **Basic Information → App Credentials** and copy the **Signing Secret**.
4. In n8n, open the credential **SOC Slack bot**. Paste the token and the signing secret, and save.
5. In Slack, create a channel, for example `#soc-alerts`, and invite the bot to it:
   `/invite @<your app name>`. Then copy the channel **ID**: open the channel's details, and the ID
   is at the bottom. It starts with a capital `C`.
6. In n8n, set the **Channel** of each Slack node to that ID, with **By ID** selected. Then save the
   workflow and publish it:

   | Workflow | Slack node |
   |---|---|
   | SOC-00 · Error handler | *Notify Slack* |
   | SOC-01 · Security Onion ingest | *Slack heads-up* |
   | SOC-02 · Batch AI triage → Slack | *Post report to Slack* |
   | SOC-03 · Health & retention | *Post health status* |

Paste the ID itself, not the `#name` and not an expression such as `{{ $json.channel }}`. The
repository keeps these fields blank on purpose, so no channel ID is ever committed. The *Slack setup*
sticky note beside each Slack node repeats these steps.

## 9. Let Security Onion reach n8n

Only Security Onion should reach TCP port 9090 on the PC: the n8n editor answers on the same port.

* **Windows Firewall.** Run this in PowerShell as Administrator:
  ```powershell
  New-NetFirewallRule -DisplayName 'n8n SOC webhook from Security Onion' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9090 -RemoteAddress <SO_IP> -Profile Any
  ```
* **Norton 360**, or another product that replaces Windows Firewall, ignores that rule. In Norton,
  open *Security → Advanced → Smart Firewall → Traffic Rules → Add*: Allow, inbound, TCP, local port
  9090, address `<SO_IP>`. Then drag the rule **above** Norton's built-in *Public Tcp/Udp In Block*.
  Rules apply top-down, and on a network that Norton treats as Public, that rule blocks all
  unsolicited inbound traffic. Don't switch the network to Private instead: that opens the PC to
  everyone on the network.
* **Linux.** Docker's published ports bypass `ufw` and `firewalld` rules. Limit port 9090 to
  `<SO_IP>` in iptables' `DOCKER-USER` chain (see Docker's documentation on packet filtering and
  firewalls).

**Check** from the Security Onion manager:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://<n8n_host_IP>:9090/healthz
```

It prints `200`. If your router assigns the PC's address by DHCP, reserve that address in the
router. The rule on Security Onion, the filter in step 10 and the firewall rule all contain it.

## 10. Install the forwarding rule on Security Onion

Copy the `security-onion` folder to the manager, then log in to it. Windows 10 and 11 include `scp`
and `ssh`:

```powershell
scp -r security-onion admin@<SO_IP>:
ssh admin@<SO_IP>
```

On the manager, run the installer with the webhook address:

```bash
sudo bash security-onion/install-on-so.sh http://<n8n_host_IP>:9090/webhook/security-onion/alerts
```

It asks for the token with the input hidden. Paste the content of `secrets/webhook_token.txt`. On
the PC, this command copies it without showing it:

```powershell
Get-Content -Raw secrets/webhook_token.txt | Set-Clipboard
```

If Windows clipboard history is on, delete the token from it afterwards (Windows key + V).

Working on the VM console instead of SSH? The console has no paste. While the installer waits at
`n8n X-SO-Token (input hidden):`, double-click `security-onion\send-token-to-SO-vm.cmd` on the
Windows host. It checks that the prompt is on screen, then VirtualBox types the token into the VM.
The VM must be named `SecurityOnion`, or change `$vm` in `send-token-to-SO-vm.ps1`.

The installer writes `/opt/so/rules/elastalert/custom/n8n-forward-alerts.yaml` (owner 933:933, mode
640, outside `rules/`, which SOC Detections manages). It fills in the address, the token and the
self-traffic exclusion, then prints `n8n reachable: 200` and the filter line for the next part.

ElastAlert loads the rule within a few minutes. **Check:**

```bash
grep -i n8n /opt/so/log/elastalert/elastalert.log | tail
```

The rule runs every minute. It looks back 5 minutes with a 30-second delay and posts each new alert:
documents tagged `alert` (Suricata, Sigma and Security Onion detections) and Elastic Defend alerts
(`event.dataset:endpoint.alerts`). It skips alerts about its own traffic to n8n, which would
otherwise loop forever, because each forward would raise a new alert.

**Then keep the token out of Security Onion's own records.** The webhook is plain HTTP, so Suricata
on Security Onion sees the `X-SO-Token` header in every POST. Without a filter it stores the request
with any alert about that traffic, and keeps the stream in its packet capture
([finding 1](docs/END-TO-END-TEST.md#1-the-webhook-token-is-visible-in-security-onion)). In the SOC
web console, open *Administration → Configuration*, search for `bpf`, open *bpf → suricata* and add
the line the installer printed:

```
not (host <SO_IP> and host <n8n_host_IP> and tcp port 9090)
```

Suricata restarts with the filter about a minute after you save. On Security Onion 3.4, Suricata also
writes the packet capture and the connection, HTTP and file metadata, so this one filter covers all
of them. If your grid uses Zeek for metadata, add the same line under *bpf → zeek*. The filter hides
only TCP port 9090 between those two hosts.

## 11. Test it end to end

### From the PC

```powershell
node tests/send-test-alerts.mjs --run-analysis
```

It posts a sample attack story of 10 alerts, with made-up addresses, the way ElastAlert does. Then it
posts a re-delivery, a malformed payload and a request with a wrong token, and starts an analysis.
Expect:

* `202` and `new=1` on each of the 10 alert lines;
* `dup=1` on the re-delivery;
* `rej=1` on the malformed payload, which is kept in `soc.dead_letter`;
* `403` for the wrong token;
* `202` for *start batch analysis*.

The report reaches Slack when SOC-02 finishes. In the test lab, on a CPU only, that took about 10
minutes. To follow it, open SOC-02 in n8n and go to *Executions*. The sample alerts stay in the
database like real ones until retention removes them after 30 days.

### Look inside the database

```powershell
docker exec -it soc-postgres psql -U soc_admin -d soc
```

```sql
SELECT * FROM soc.v_queue;            -- alert groups waiting for the LLM
SELECT * FROM soc.v_recent_batches;   -- reports, timings, Slack delivery
```

A database client such as TablePlus, DBeaver or pgAdmin works too:

| Setting | Value |
|---|---|
| Host | `127.0.0.1`. The name `soc-postgres` only works inside Docker. |
| Port | `15432` |
| Database | `soc` |
| User | `soc_n8n`, or `soc_admin` (the owner) |
| Password | the content of `secrets/pg_n8n_password.txt` or `secrets/pg_admin_password.txt` |

Open the schema **`soc`**. The tables, views and functions are there, not in `public`.

### A real alert from Security Onion

One failed SSH login with a made-up user raises Security Onion's *Grid Node Login Failure (SSH)*
alert. It reaches `soc.alert_events` about 4 minutes later. No password is sent:

```powershell
ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL n8n-pipeline-test@<SO_IP> exit
```

On Linux or macOS, use `UserKnownHostsFile=/dev/null`.

### A full attack simulation from Kali

On a Kali VM, run `bash tests/kali-attack-sim.sh <SO_IP>`. It sends a ping, failed SSH logins, an
nmap scan, requests with scanner user agents, a Shellshock header and the EICAR test file. Nothing is
exploited and no password is sent. The [end-to-end test](docs/END-TO-END-TEST.md) shows such a run,
with timings and screenshots.

Day-to-day use, such as running an analysis on demand, tuning, suppressing noise and rotating the
token, is described in the README under [Operating it](README.md#operating-it). Before you go live,
read the [security notes](README.md#security-notes).

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `docker compose up` fails because a secret file is missing | Run `node tools/init-secrets.mjs` first (step 3). |
| `soc_n8n` can't log in, or the `soc` schema is missing | The scripts in `db/init/` run only when the data volume is empty. If the volume `soc_pg_data` is left over from an earlier install, use the passwords from that install. Or start over with `docker compose down -v`, which **deletes all buffered data**, then `docker compose up -d`. |
| `deploy.mjs` fails with `HTTP 401` | The API key is wrong or expired. Create a new one (step 6). |
| `deploy.mjs` fails with `fetch failed` | n8n isn't answering at that URL. Check `docker ps`, or pass `--url`. |
| n8n: `getaddrinfo ENOTFOUND soc-postgres` | The n8n container isn't on the network: `docker network connect soc-pipeline n8n`. |
| SOC-02 fails and the error mentions port 11434, or says `fetch failed` | Ollama isn't running. On Linux, it may not be reachable from the container (step 5). Start it; the batch is retried. |
| SOC-02 fails: the model is not found | Pull the exact model name from step 5. |
| SOC-02 fails with an empty or invalid model answer | The model's hidden reasoning used up the output budget. Raise `numPredict` on the node *Ollama · Foundation-Sec-8B*, and keep the prompt plus `numPredict` under `numCtx` (README, [Operating it](README.md#operating-it)). |
| Slack: `channel_not_found` | The bot isn't in the channel, or a `#name` was used instead of the ID (step 8). |
| Slack: `invalid_auth` or `not_authed` | The *SOC Slack bot* credential still holds the placeholder token (step 8). |
| The webhook answers `403` | The `X-SO-Token` that Security Onion sends doesn't match the n8n credential. Re-run the installer on Security Onion with the value from `secrets/webhook_token.txt`. |
| `curl …/healthz` from Security Onion times out | The PC's firewall blocks it (step 9; with Norton, check the rule order), the address is wrong, or n8n isn't running. |
| ElastAlert's log never mentions the rule | Wait a few minutes. Then check that the file exists with owner 933 and mode 640: `sudo ls -l /opt/so/rules/elastalert/custom/`. |
| Many alerts about Security Onion's traffic to n8n | The self-traffic exclusion doesn't match. Re-run the installer with the address Security Onion really uses for the PC. |
| A report failed to post to Slack | n8n's *Retry* can't resend it. The report is kept in `soc.analysis_batches`; fix Slack, and later batches post normally. |

## 13. Update or remove it

**Update:**

```powershell
git pull
node n8n/deploy.mjs --key-file secrets/n8n_api_key.txt
```

`deploy.mjs` keeps your Slack channels and the Slack credential. A change to
`db/init/10-schema.sql` doesn't reach an existing database by itself: the scripts in `db/init/` run
only when the data volume is empty.

**Remove:**

1. On Security Onion: `sudo rm /opt/so/rules/elastalert/custom/n8n-forward-alerts.yaml`, and delete
   the filter line under *bpf → suricata*.
2. On the PC, if you created n8n in step 6: `docker rm -f n8n`. Then `docker volume rm n8n_data`
   deletes its workflows and credentials.
3. `docker compose down -v` removes Postgres and **deletes the buffered alerts and reports**.
4. As Administrator: `Remove-NetFirewallRule -DisplayName 'n8n SOC webhook from Security Onion'`.
5. `ollama rm hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M` frees 4.9 GB.
6. Delete the Slack app at [api.slack.com/apps](https://api.slack.com/apps).
