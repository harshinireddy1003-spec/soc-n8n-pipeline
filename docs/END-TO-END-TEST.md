# End-to-end test: Kali → Security Onion → n8n → local LLM → Slack

**Date:** 2026-12-10 · **Result: passed.** Every alert Security Onion forwarded was accepted,
deduplicated, analysed by the local LLM and reported to Slack. The test also turned up one security
issue and one coverage gap, described under [Findings](#findings). Both were fixed the same day and
checked with a second run. That run found one more problem: the model ran out of output tokens, and
n8n turned its empty answer into a made-up report. It was fixed too. See
[Re-test after the fixes](#re-test-after-the-fixes).

All times are UTC. Security Onion and n8n show local time (UTC−5) in the screenshots. Lab addresses
are masked in the screenshots and written as placeholders such as `<SO_IP>` in the text.

## Lab

| Role | What ran |
|---|---|
| Attacker | Kali Linux 2026.3 VM (VirtualBox, NAT adapter), with Elastic Defend (Elastic Agent enrolled in Security Onion; [setup guide](kali-elastic-agent-setup/Kali-Agent-Setup-Guide.md)) |
| Sensor | Security Onion 3.4.0 eval VM `so-eval` ([install guide](security-onion-install/Security-Onion-Install-Guide.md)): Suricata, Sigma detections, ElastAlert 2 with `security-onion/n8n-forward-alerts.yaml` |
| Pipeline | Windows 11 host, Docker Desktop: n8n 3.5.5, PostgreSQL 17.12, Ollama 0.40.21 with Foundation-Sec-8B-Reasoning (Q4_K_M), CPU only |
| Output | Slack test workspace, private channel, the pipeline's bot |

## The test script

[`tests/kali-attack-sim.sh`](../tests/kali-attack-sim.sh) makes Security Onion raise alerts without
exploiting anything. It sends no passwords, and every "attack" is a harmless probe that carries a
well-known signature. Run it only against a Security Onion box you own.

```bash
bash kali-attack-sim.sh <so-host>      # uses ping, ssh, nmap and curl, all present on Kali
```

| Step | What it does | Expected alert | Result |
|---|---|---|---|
| 1 | 2 ICMP echo requests | Suricata *GPL ICMP PING \*NIX* | 2 alerts |
| 2 | SSH logins as `kali-test-alice`, `kali-test-bob` and `kali-test-carol` with every auth method off, so no password is sent | SO Sigma rule *Grid Node Login Failure (SSH)* | 3 alerts |
| 3 | `nmap -sT` connect scan of the 1000 most common ports | Suricata *ET SCAN* port rules | 23 alerts: MSSQL, Oracle, PostgreSQL and MySQL ×5 each, SSH ×2, VNC ×1 |
| 4 | HTTP requests with the Nmap NSE, Nikto and sqlmap user agents, the last with a `UNION SELECT` query string | *ET SCAN* user-agent rules | 3 alerts: 2 for Nmap, 1 for sqlmap. Nikto raised none |
| 5 | HTTP request with a Shellshock header | *ET WEB_SERVER Possible CVE-2014-6271 Attempt* | 1 alert |
| 6 | Writes the EICAR anti-virus test file on Kali | Elastic Defend malware alert | Detected, and Elastic Defend removed the file, but the alert was not forwarded ([finding 2](#2-elastic-defend-alerts-are-not-forwarded), fixed: the re-test forwarded it) |

Steps 1–5 produced **32 alerts**, and all 32 were forwarded to n8n.

![Kali terminal running the test script](images/01-kali-attack-sim.png)

## Timeline

| UTC | What happened |
|---|---|
| 16:29:17 | The script starts on Kali |
| 16:29:19 – 16:29:27 | The 32 detected events happen (event time) |
| 16:31:44 – 16:31:53 | ElastAlert forwards the 29 Suricata alerts; SOC-01 accepts each one (HTTP 202) |
| 16:33:49 | ElastAlert forwards the 3 Sigma alerts. Security Onion runs Sigma rules on its own schedule, so they came 2 minutes later |
| 16:41:33 | SOC-02's scheduled run claims the 15 new alert groups (32 events) |
| 16:50:42 | The local LLM finishes after 549 s; the report is saved in `soc.analysis_batches` |
| 16:50:43 | The report is posted to Slack |

The Slack report came about 21.5 minutes after the first probe:

* **About 2.5 minutes** for Security Onion to detect the events and for ElastAlert to forward the
  alerts. ElastAlert polls every minute with a 30-second delay.
* **About 8 minutes** waiting in the queue. The 16:31:33 run started 11 seconds before the first
  alert arrived, and it was still analysing an older batch.
* **About 9 minutes** of LLM inference on the CPU.

The critical fast path did not fire: it sends an immediate Slack heads-up and starts analysis for
severity 4 or risk ≥ 90, and the highest group here was severity 3, risk 70. You can get reports
sooner by:

* running SOC-02 more often (its *Every 10 minutes* trigger);
* giving Ollama a GPU;
* lowering the thresholds in SOC-01's *Critical only* node.

## Evidence

### 1. Security Onion raised the alerts

For the test window, the Alerts page shows 33 alerts in 14 groups. 32 of them were forwarded. The
33rd, *ET WEB_SERVER Possible SQL Injection UNION SELECT in HTTP Request Body*, is Suricata
flagging ElastAlert's own POST to n8n: the forwarded sqlmap alert contains the text `UNION SELECT`.
The rule skips alerts about its own traffic, so this alert was not forwarded and no feedback loop
started. [Finding 1](#1-the-webhook-token-is-visible-in-security-onion) explains what else this
alert stored.

![Security Onion Alerts for the test window, grouped by rule](images/02-so-alerts.png)

### 2. ElastAlert forwarded them

This is the ElastAlert log on the Security Onion manager
(`grep -h 'elastalert Ran n8n SOC' /opt/so/log/elastalert/elastalert.log | tail -n 10`):

* 16:31:53: 29 alerts sent.
* The next run found the same 29 alerts and sent nothing, because it had already seen them.
* 16:33:49: 3 more alerts sent.

![ElastAlert log on Security Onion](images/03-so-elastalert-forwarding.png)

### 3. n8n accepted and buffered them (SOC-01)

![SOC-01 workflow: webhook, normalization, Postgres buffer, critical fast path](images/04-n8n-soc01-ingest.png)

SOC-01 doesn't keep successful executions, by design. The ingest record in `soc.ingest_requests`
is the evidence instead:

| Requests | Alerts received | Accepted | Duplicates | Suppressed | Rejected | First | Last |
|---|---|---|---|---|---|---|---|
| 32 | 32 | 32 | 0 | 0 | 0 | 16:31:44 | 16:33:49 |

Deduplication folded the 32 events into 15 alert groups in `soc.alert_groups`:

| Rule | Source | Events | Severity | Risk | ATT&CK tactic |
|---|---|---|---|---|---|
| ET WEB_SERVER Possible CVE-2014-6271 Attempt | suricata | 1 | 3 | 70 | Initial Access |
| Security Onion - Grid Node Login Failure (SSH), user `kali-test-alice` | sigma | 1 | 3 | 65 | Credential Access |
| same rule, user `kali-test-bob` | sigma | 1 | 3 | 65 | Credential Access |
| same rule, user `kali-test-carol` | sigma | 1 | 3 | 65 | Credential Access |
| ET SCAN Nmap Scripting Engine User-Agent Detected | suricata | 1 | 3 | 60 | Reconnaissance |
| ET SCAN Possible Nmap User-Agent Observed | suricata | 1 | 3 | 60 | Reconnaissance |
| ET SCAN Sqlmap SQL Injection Scan | suricata | 1 | 2 | 45 | Reconnaissance, Initial Access |
| ET SCAN Suspicious inbound to MSSQL port 1433 | suricata | 5 | 2 | 35 | Reconnaissance |
| ET SCAN Suspicious inbound to Oracle SQL port 1521 | suricata | 5 | 2 | 35 | Reconnaissance |
| ET SCAN Suspicious inbound to PostgreSQL port 5432 | suricata | 5 | 2 | 35 | Reconnaissance |
| ET SCAN Suspicious inbound to mySQL port 3306 | suricata | 5 | 2 | 35 | Reconnaissance |
| ET SCAN Potential SSH Scan | suricata | 1 | 2 | 35 | Reconnaissance |
| ET SCAN Potential SSH Scan OUTBOUND | suricata | 1 | 2 | 35 | Reconnaissance |
| ET SCAN Potential VNC Scan 5800-5820 | suricata | 1 | 2 | 35 | Reconnaissance |
| GPL ICMP PING \*NIX | suricata | 2 | 1 | 15 | – |

Security Onion shows the three SSH failures as one group. The pipeline made one group per user
name.

### 4. The local LLM analysed them (SOC-02)

![SOC-02 execution of the test batch](images/05-n8n-soc02-execution.png)

The green path runs: claim the batch → correlate and build the LLM context → *SOC analyst (local
LLM)* → save the report → build the Block Kit message → post to Slack → record the delivery. The
execution list also shows three failed runs from before the test, explained in
[finding 3](#3-ollama-was-not-running-before-the-test).

| Batch | Groups | Events | Model | LLM time | Overall risk | Slack |
|---|---|---|---|---|---|---|
| `f43b391b` | 15 | 32 | Foundation-Sec-8B-Reasoning Q4_K_M (Ollama, CPU) | 549 s | high, confidence high | posted 16:50:43 |

### 5. The report reached Slack

![Slack report for the test batch, lab address masked](images/06-slack-report.png)

What the model reported:

* **Overall risk high, confidence high:** active reconnaissance and credential-access attempts
  against `so-eval` from one actor.
* **Key findings:**
  1. The Shellshock attempt together with the SSH login failures, rated *likely malicious*
     (T1110, T1078).
  2. A multi-service reconnaissance scan, rated *needs investigation* (T1046, T1018).
* **Correlated incident:** "Active Reconnaissance and Credential Access on so-eval", with the
  events in the right order.
* **Recommendations:**
  * P1: contain the actor at the perimeter.
  * P2: investigate the SSH failures.
  * P3: hunt for lateral movement.
* **Tuning candidate:** the ICMP ping group, correctly marked as likely noise.
* **IOC:** the actor's address.

The verdict matches what the script did, but some details are wrong. This is why every report ends
with "verify in SOC before acting":

* It calls the Shellshock probe privilege escalation. It is an initial-access attempt (T1190).
* T1078 (Valid Accounts) doesn't fit, because every login failed.
* It lists "Nmap" among the scanned services. Nmap was the scanner.

## Findings

### 1. The webhook token is visible in Security Onion

**Type:** credential exposure. **Status:** fixed on 2026-12-10 and verified in the
[re-test](#re-test-after-the-fixes).

ElastAlert posts to n8n over plain HTTP, and Security Onion's own Suricata sensor sees that
traffic. When the forwarded sqlmap alert triggered *ET WEB_SERVER Possible SQL Injection UNION
SELECT in HTTP Request Body* (see [Evidence 1](#1-security-onion-raised-the-alerts)), Suricata
stored the full HTTP request with the alert, including the `X-SO-Token` header. The stream's packet
capture probably held it too. Suricata also logged every webhook request as connection, HTTP and
file records (it extracts the request and response bodies as files): Hunt found 371 such records
for the SO ↔ n8n flow in the two hours before the fix.

Anyone who could open that alert in Security Onion could read the token. With it, they could post
fake alerts to the webhook or start analysis runs. The firewall rule that lets only Security Onion
reach port 9090 limited who could use it, but the token had to be treated as exposed. No token is
in this repository, the screenshots or this document.

What was done:

1. **Rotated the token.** A new random value went into `secrets/webhook_token.txt` and the n8n
   credential *SOC webhook token (X-SO-Token)*. A hash comparison confirmed that both hold the
   same value. Then `install-on-so.sh` was re-run on Security Onion. The token stored in the old
   alert no longer works.
2. **Stopped Security Onion from recording the webhook traffic.** In SOC, *Administration →
   Configuration → bpf → suricata* now holds
   `not (host <SO_IP> and host <n8n_host_IP> and tcp port 9090)`. Suricata restarted with it about a
   minute after it was saved. On this Security Onion, Suricata also writes the packet capture
   (`global → pcapengine` is `SURICATA`) and the connection, HTTP and file metadata, so this one
   filter covers all of them. `install-on-so.sh` now prints this line, with the addresses filled
   in, after it installs the rule.

Still worth doing:

* **Move the webhook to HTTPS.** Put a TLS reverse proxy in front of n8n and point `http_post2_url`
  at it. If the proxy's certificate is self-signed, trust it on Security Onion with
  `http_post2_ca_certs`. This also protects the alert contents on the wire.
* The old alert, and probably its packet capture, still hold the old token, which no longer works.
  Delete them if your policy requires it.

### 2. Elastic Defend alerts are not forwarded

**Status:** fixed on 2026-12-10 and verified in the [re-test](#re-test-after-the-fixes).

The ElastAlert rule forwarded documents tagged `alert`. Elastic Defend's alert for the EICAR file
(`event.dataset: endpoint.alerts`, 16:29:24, file `eicar-test.com`) is tagged `alerts`, so the rule
skipped it. Security Onion's Alerts page doesn't list it either. In Hunt,
`event.dataset:endpoint.alerts` finds it, and `event.dataset:endpoint.alerts AND tags:alert` finds
nothing.

The fix widened the query in `security-onion/n8n-forward-alerts.yaml` to

```
(tags:alert OR event.dataset:endpoint.alerts) AND NOT (<the self-traffic exclusion, unchanged>)
```

and the rule was reinstalled with `install-on-so.sh`.

The re-test then showed how SOC-01 handled this alert: it stored it with an empty rule name and the
ATT&CK tactic *Command and Control*. Elastic Defend malware alerts have no `rule.name`; their title
is in `message` (*Malware Prevention Alert*). And the keyword hint "malware → Command and Control",
meant for Suricata's *ET MALWARE* rules, matched that title. `n8n/code/ingest-normalize.js` now
names an endpoint alert without a rule name by its message, and applies the malware hint only to
network alerts. `tests/run-code-nodes.mjs` covers this alert shape. After the updated SOC-01 was
deployed, a second EICAR alert was stored as *Malware Prevention Alert* with no tactic.

### 3. Ollama was not running before the test

Three scheduled SOC-02 runs failed with `fetch failed` (16:01, 16:11 and 16:21, before the test)
because the Ollama app had stopped. The pipeline handled it as designed:

* Each failed batch was re-queued.
* SOC-00 logged the error in `soc.pipeline_errors` and posted an error notice to Slack.
* Groups that failed 3 times were marked `failed`. These were 5 groups from earlier tests; they stay
  in `soc.alert_groups` for review.

After Ollama was started again, the 16:31:33 run analysed the remaining re-queued groups (batch
`56154ae0`: 5 groups, 541 s, posted to Slack). Ollama on Windows runs as a tray app, not a service,
so make sure it starts when you sign in.

### 4. A made-up report reached Slack

**Type:** wrong output. **Status:** found in the re-test, fixed on 2026-12-10, and verified by
analysing the same alerts again.

SOC-02's 17:31:33 run sent the re-test's 14 alert groups to the model. After 606 s the model
returned an empty answer. The Ollama log shows that it had generated its full limit of 2,048 tokens
(`numPredict`), and none of them reached n8n. Foundation-Sec-8B-Reasoning reasons before it
answers, even though the n8n node sets `think: false`. Ollama returns that reasoning in a separate
field, which n8n's Ollama node doesn't read, but the reasoning still counts against the limit.
Replaying the batch's prompt confirmed it: with thinking off, the first 120 tokens all went into the
reasoning field.

The empty answer failed the Structured Output Parser, and the parser's auto-fix asked the model to
repair it. The repair prompt holds the format instructions, the empty answer and the error, but none
of the alerts. The model invented a critical phishing campaign against a finance department,
attributed to FIN7. That answer passed the schema, which required only `overall_risk` and
`executive_summary`, and SOC-02 posted it to Slack at 17:43:07.

What changed in SOC-02, deployed at 17:49 (in `n8n/deploy.mjs`, `n8n/prompts/report-schema.json`
and `workflows/`):

* **Larger output limit:** the analysis model may generate 4,096 tokens instead of 2,048. A
  4,000-token prompt plus 4,096 still fits the 12k context.
* **No auto-fix:** the repair model is removed. An answer that doesn't parse now fails the chain:
  n8n retries once, then the batch is re-queued and SOC-00 reports the error. A bad answer can no
  longer become a report.
* **Stricter schema:** `confidence`, `key_findings` and `recommendations` are now required too.

Batch `c725cc9f` was marked `failed` in `soc.analysis_batches`, with the reason, and its 14 groups
were re-queued. The 18:01:33 run analysed them again (see the
[re-test results](#re-test-after-the-fixes)). In that run the first model call used up the new
limit as well and returned nothing. n8n's retry answered 524 s later. If this happens often, raise
`numPredict` further. Keep the prompt plus `numPredict` under `numCtx` (12,288), and leave room for
two full-length tries within SOC-02's `stale_minutes` (45): on this CPU, 4,096 tokens take about
18 minutes.

### 5. Smaller notes

* **Nikto:** the Nikto user agent raised no Suricata alert with the current ruleset. The Nmap NSE
  and sqlmap user agents did.
* **NAT:** Kali uses VirtualBox NAT, so Security Onion and the report name the Windows host's LAN
  address as the actor. Use a bridged or host-only adapter to see the VM's own address.

## Re-test after the fixes

The test script ran again at 17:27:35, with the fixes for findings 1 and 2 in place. After the
SOC-01 fix from finding 2, step 6 (EICAR) ran once more at 17:38:11.

### Timeline of the re-test

| UTC | What happened |
|---|---|
| 17:14:25 | The BPF filter is saved in SOC, and Suricata restarts with it |
| 17:23:19 | `install-on-so.sh` installs the rule with the new token and the `endpoint.alerts` query |
| 17:26:15 | The new token goes into the n8n credential |
| 17:27:35 – 17:27:45 | The test script runs on Kali |
| 17:29:22 – 17:31:29 | ElastAlert forwards 31 alerts: the Elastic Defend alert, then 27 Suricata and 3 Sigma alerts |
| 17:31:33 | SOC-02 claims the 14 new alert groups (batch `c725cc9f`) |
| 17:37:22 | SOC-01 with the normalizer fix is deployed |
| 17:38:11 | Step 6 runs again; its alert arrives at 17:39:50 |
| 17:43:07 | The made-up report is posted ([finding 4](#4-a-made-up-report-reached-slack)) |
| 17:49:00 | The SOC-02 fix is deployed |
| 17:51:33 – 17:53:38 | Batch `505c8653`, the second EICAR alert, is analysed and posted |
| 17:57:51 | Batch `c725cc9f` is marked `failed` and its 14 groups are re-queued |
| 18:01:33 – 18:30:25 | Batch `0dbbe344`, the same 14 groups, is analysed and posted |

### Results

| Check | First run | Re-test |
|---|---|---|
| Alerts forwarded and accepted | 32 of 32 | 31 of 31: 27 Suricata, 3 Sigma, 1 Elastic Defend |
| Rejected requests | 0 | 0 |
| Elastic Defend EICAR alert | not forwarded | forwarded |
| Suricata alert on ElastAlert's own POST (*UNION SELECT*) | 1, holding the token | none |
| Suricata records of SO ↔ n8n traffic on port 9090 | 371 in the 2 hours before the fix | none, while n8n accepted 35 POSTs from Security Onion (17:15–17:40) |

Suricata raised 27 alerts instead of 29 because the two *ET SCAN Potential SSH Scan* rules didn't
fire. They are threshold rules: they need 5 new SSH connections from one source within 120 seconds.

![Security Onion Hunt: no SO ↔ n8n records in the 30 minutes after the BPF filter went live](images/07-so-bpf-no-webhook-records.png)

This Hunt searched the last 30 minutes (17:10–17:40) for SO ↔ n8n traffic on port 9090, grouped by
dataset, and found nothing. The query is shown with placeholders.

### Analysis

| Batch | Groups | LLM time | Result |
|---|---|---|---|
| `c725cc9f` | 14 (31 events) | 694 s | empty answer, then the made-up report; marked `failed` |
| `505c8653` | 1 (the second EICAR alert) | 125 s | high, confidence high; posted 17:53:38 |
| `0dbbe344` | the same 14 | 1,731 s, including 1,202 s for a first call that ran out of tokens | critical, confidence high; posted 18:30:25 |

For `0dbbe344` the report described the test:

* **Key findings:** a multi-stage attack on `so-eval` (SSH logins as the three test users, Nmap
  scans, the sqlmap probe, the database-port probes) and a repeat actor: the Windows host's
  address, because Kali is behind NAT.
* **Correlated incident:** the three SSH login attempts.
* **Recommendations:** contain `so-eval` and hunt the actor (P1), investigate the Kali host (P2),
  tune false positives (P3, listed twice).
* **False-positive candidates:** 7 groups, including the scans and the SSH failures.

Every finding traces back to an alert in the batch, but the rating is too high. The evidence is
probes, scans and failed logins, and nothing shows that any of them worked, so "active compromise"
and *critical* overstate it. The report also contradicts itself: it lists the scans and SSH
failures as false-positive candidates and still rates them critical. The first run rated the same
activity *high*. The EICAR report rated that alert high and recommended containing the Kali host,
though it did say `eicar-test.com` is a known test file. A local 8B model's verdict is a starting
point for an analyst, which is why every report says to verify in SOC before acting.

### After the re-test

The pipeline kept analysing the lab's background traffic: STUN binding requests and responses, DNS
lookups of `.to` domains, an external IP lookup and Microsoft's connection test. Between 18:51 and
20:19 it rated four batches low or medium and posted them.

At 20:31:33 one run failed. During it the Windows host changed power source twice (Windows event
log, 20:35), and Ollama's prompt processing slowed from about 27 to under 2 tokens/s. After 973 s
the call ended with `fetch failed`, and the retry failed the same way 10 s later. The pipeline
handled it as designed: the 17 groups were re-queued and SOC-00 posted the error. The 20:51:33 run
analysed them again in 501 s, rated them low and posted the report at 20:59.

## Run the test yourself

1. Set up the pipeline with the [installation guide](../INSTALL.md), including the BPF filter from
   step 10, with Ollama running.
2. Copy `tests/kali-attack-sim.sh` to the Kali VM and run `bash kali-attack-sim.sh <so-host>`.
3. Follow the alerts through the pipeline:
   * **Security Onion:** *Alerts* for the last 15 minutes. For the forwarding log, run this on the
     SO manager:
     `grep -h 'elastalert Ran n8n SOC' /opt/so/log/elastalert/elastalert.log | tail -n 5`
   * **Postgres:** connect with `docker exec -it soc-postgres psql -U soc_admin -d soc`, then run:
     ```sql
     SELECT received_at, accepted_count, duplicate_count, rejected_count
       FROM soc.ingest_requests ORDER BY received_at DESC LIMIT 40;
     SELECT * FROM soc.v_queue;            -- groups waiting for the LLM
     SELECT * FROM soc.v_recent_batches;   -- reports, timings, Slack delivery
     ```
   * **n8n:** open SOC-02 → *Executions*, or start a run at once with *Run manually*.
   * **Slack:** the report arrives when SOC-02 finishes, about 10 minutes after it starts on a CPU.
