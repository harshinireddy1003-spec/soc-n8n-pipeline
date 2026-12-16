# SOC pipeline: Security Onion → n8n → Postgres buffer → local LLM → Slack

Every Security Onion alert is pushed to an n8n webhook, normalized and deduplicated, buffered in
Postgres, and analysed in batches by a local LLM (Ollama, Foundation-Sec-8B). The resulting triage
report — findings, correlated incidents, prioritized recommendations, tuning candidates and IOCs —
is posted to Slack.

Tested end to end with a Kali VM attacking Security Onion: the run, its screenshots and the findings
are in [docs/END-TO-END-TEST.md](docs/END-TO-END-TEST.md). How that lab was built, step by step with
screenshots: the [Security Onion install guide](docs/security-onion-install/Security-Onion-Install-Guide.md)
and the [Kali Elastic Agent setup guide](docs/kali-elastic-agent-setup/Kali-Agent-Setup-Guide.md).

**To install it, follow [INSTALL.md](INSTALL.md)**: step by step from an empty PC to the first report
in Slack, with a check after each step and a troubleshooting table.

![A triage report posted by the pipeline (lab address masked)](docs/images/06-slack-report.png)

```mermaid
flowchart LR
  SO[Security Onion<br/>ElastAlert rule<br/>tags:alert, endpoint.alerts] -- "POST + X-SO-Token" --> W
  subgraph n8n
    W[SOC-01 Webhook] --> N[Code: normalize,<br/>enrich, pre-dedup]
    N --> P[(Postgres<br/>soc.ingest_alerts)]
    P --> R[202 Accepted]
    R --> F{critical?}
    F -- yes, rate limited --> SH[Slack heads-up]
    SH --> K[start analysis now]
    S[SOC-02 every 10 min] --> C[(soc.claim_batch)]
    K -.-> C
    C --> X[Code: correlate<br/>build LLM context]
    X --> L[Basic LLM Chain<br/>+ Ollama + Structured Output Parser]
    L --> D[(soc.complete_batch)]
    D --> B[Code: Slack Block Kit] --> SL[Slack report]
    H[SOC-03 hourly health<br/>daily retention] --> P
    E[SOC-00 error handler] --> P
  end
  L <--> O[Ollama on the host<br/>Foundation-Sec-8B]
```

## What each stage does

| Stage | Where | Techniques |
|---|---|---|
| Collect | `SOC-01` Webhook (`POST /webhook/security-onion/alerts`) | Header-token auth (`X-SO-Token`); accepts one alert, arrays, `{alerts: []}`, Elasticsearch `hits`, or NDJSON |
| Normalize | `n8n/code/ingest-normalize.js` | ECS / Suricata / Sigma / Elastic Defend / Zeek / YARA → one schema (SO detection alerts: addresses, user, host and message come from the nested triggering event, `event_data`); validation and size limits; secret redaction (passwords, tokens, API keys, `Authorization`, URL credentials) in every stored field |
| Enrich | same | Severity on one 1–4 scale (SO priorities, 1–5 Sigma, 0–100 scores, labels); MITRE ATT&CK tactics from tags or rule-name hints; internal/external IPs and traffic direction; risk score 0–100 (exploit/C2/host evidence up, ET INFO/POLICY noise down) |
| Deduplicate | Code node + `soc.ingest_alerts()` | Exact: `event_uid` (Elasticsearch `_id` or a content fingerprint) so re-deliveries are dropped. Semantic: `dedup_key` (rule + parties + port, ports collapsed for scans) folds repeats into one *alert group* with a count |
| Buffer | Postgres 17 (`soc` schema) | Durable queue (`pending → processing → analyzed / retry / failed`); one open group per key (partial unique index); suppressions; dead-letter table; full audit trail |
| Correlate | `n8n/code/batch-correlate.js` | Entity clusters (host name ⇄ host IP aliasing joins network and endpoint evidence), kill-chain progression, repeat actors, 24 h history; top 40 signals in detail, the rest summarised |
| Analyse | Basic LLM Chain + Ollama Chat Model + Structured Output Parser (built-in n8n AI nodes) | JSON mode, temperature 0.1, 12k context, up to 4096 output tokens (the model's hidden reasoning counts against them); JSON-schema validated output, no auto-fix; prompt-injection guard (alert text is treated as untrusted data) |
| Report | `n8n/code/slack-report.js` + Slack node | Block Kit report; all model/alert text escaped so it cannot create mentions or links; `@here` only for high/critical |
| Operate | `SOC-03`, `SOC-00` | Hourly health check (silence, backlog, queue age, failures, dead letters, workflow errors) with change-only notifications; daily retention; error workflow logs to `soc.pipeline_errors` |

Delivery is at-least-once (ElastAlert retries when n8n answers non-2xx) and effectively exactly-once
in the buffer (`event_uid` is unique). Batch analysis is single-flight: the local LLM handles one
prompt at a time; a lost batch is reclaimed after 45 minutes and its groups are retried up to 3 times.
A model answer that doesn't fit the report schema is never posted: n8n retries the call once, then
the batch's groups go back in the queue and SOC-00 reports the error.

## Repository layout

```
INSTALL.md                  installation and setup guide, step by step
docker-compose.yml          Postgres 17 buffer (soc-postgres) on network soc-pipeline
db/init/00-roles.sh         least-privilege login soc_n8n (no DDL, no direct DELETE)
db/init/10-schema.sql       tables, functions, views, grants
db/tests/smoke-test.sql     SQL-level test of the buffer functions
n8n/deploy.mjs              creates/updates credentials + 4 workflows through the n8n API
n8n/slack-setup.mjs         Slack channel helpers and setup notes (used by deploy.mjs)
n8n/code/*.js               the three Code nodes
n8n/prompts/                LLM system prompt and report JSON schema
workflows/*.json            exported workflows (import-ready backup)
security-onion/             ElastAlert forwarding rule, its installer, VM-console token helper
tests/                      offline Code-node tests, end-to-end sender, Kali attack simulation, sample attack story
docs/                       end-to-end test report and its screenshots
  security-onion-install/   lab build, part 1: Security Onion 3.4.0 install guide, with screenshots
  kali-elastic-agent-setup/ lab build, part 2: Elastic Agent and Elastic Defend on Kali, with screenshots
tools/                      secrets generator, pre-publish secret scan and GitHub packaging
secrets/                    generated passwords and the webhook token (git-ignored)
```

## Setup

The full walk-through, with a check after each step and a troubleshooting table, is in
**[INSTALL.md](INSTALL.md)**. In short:

1. `node tools/init-secrets.mjs` writes the two database passwords and the webhook token to
   `secrets/` (git-ignored). It never prints them.
2. `docker compose up -d` starts the Postgres buffer and creates the schema and the `soc_n8n` login.
3. Ollama runs on the host with `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M`, and
   n8n 2.0 or later runs in Docker on port 9090, attached to the `soc-pipeline` network.
4. `node n8n/deploy.mjs --key-file secrets/n8n_api_key.txt` creates the credentials and the four
   workflows, and publishes them. Re-running it is safe: it updates in place, keeps the Slack
   channels already set in n8n, and never overwrites the Slack credential.
5. Slack: the bot token goes in the *SOC Slack bot* credential, and the channel ID on the four Slack
   nodes. The repo keeps those fields blank, with a *Slack setup* sticky note beside each node.
6. Firewall: only Security Onion may reach TCP 9090 on the n8n host.
7. Security Onion: `sudo bash security-onion/install-on-so.sh http://<n8n_host_IP>:9090/webhook/security-onion/alerts`,
   then the BPF filter line it prints, which keeps the token out of Suricata's records.

## Operating it

* **Run an analysis now**: `POST http://<n8n>:9090/webhook/soc/analysis/run` with header `X-SO-Token`,
  or *Run manually* in workflow SOC-02.
* **Tune**: the *Config* node in SOC-02 (batch size, signals shown to the LLM, minimum risk to post,
  `@here`), the Ollama node options, thresholds in SOC-03's SQL call. If batches often fail with an
  empty model answer, raise `numPredict` on the *Ollama · Foundation-Sec-8B* node: the model's
  hidden reasoning counts against it. Keep the prompt plus `numPredict` under `numCtx`.
* **Suppress noise** (keeps the evidence, skips grouping and the LLM):
  ```sql
  INSERT INTO soc.suppressions (rule_name_pattern, src_cidr, reason, created_by, expires_at)
  VALUES ('ET INFO Observed DNS Query to .cloud TLD', '10.0.0.0/24', 'benign CDN lookups', 'analyst', now() + interval '30 days');
  ```
* **Look at things**
  ```sql
  SELECT * FROM soc.v_queue;                 -- what is waiting
  SELECT * FROM soc.v_recent_batches;        -- reports, timings, Slack delivery
  SELECT * FROM soc.v_entity_activity_24h;   -- busiest assets
  SELECT report FROM soc.analysis_batches ORDER BY claimed_at DESC LIMIT 1;
  ```
  (`docker exec -it soc-postgres psql -U soc_admin -d soc`)
* **Retention**: raw events 30 days, analysed groups 90 days, reports 365 days (SOC-03, 03:15 daily).
* **Rotate the webhook token**: write a new value (16–128 letters, digits, `.`, `_`, `~` or `-`) to
  `secrets/webhook_token.txt` with no trailing newline. Put it in the n8n credential *SOC webhook
  token (X-SO-Token)*: re-run `node n8n/deploy.mjs`, which updates the credential, or paste it into
  the credential in the n8n UI. Then re-run `install-on-so.sh` on Security Onion. Requests that fail
  in between are retried by ElastAlert.
* **Change one Code node without an API key**: `docker exec n8n n8n export:workflow --id=<id> --output=/tmp/wf.json`
  (the first `n8n` is the container's name), replace that node's `jsCode`, then
  `n8n import:workflow --input=/tmp/wf.json` (this deactivates the workflow) and right away
  `n8n publish:workflow --id=<id>`. ElastAlert retries alerts that hit
  the short gap.

## Testing

```powershell
node tests/run-code-nodes.mjs          # offline: normalization, dedup, correlation, Slack escaping
node tests/slack-channels.mjs          # offline: Slack channel setup in the exported workflows
docker exec soc-postgres psql -U soc_n8n -d soc -f /tmp/smoke-test.sql   # after docker cp of db/tests/smoke-test.sql
node tests/send-test-alerts.mjs --run-analysis   # live: posts a 10-alert attack story to the webhook
```

Live from Security Onion: one failed SSH login with a made-up user raises SO's *Grid Node Login
Failure (SSH)* alert, which reaches `soc.alert_events` about 4 minutes later.

```powershell
ssh -o BatchMode=yes -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL n8n-pipeline-test@<SO_IP> exit
```

Full live test from a Kali VM. It runs a ping, failed SSH logins, an nmap scan, requests with
scanner user agents, a Shellshock header and the EICAR file. Nothing is exploited and no password
is sent:

```bash
bash tests/kali-attack-sim.sh <SO_IP>      # on the Kali VM
```

Results, timings and screenshots of a run: [docs/END-TO-END-TEST.md](docs/END-TO-END-TEST.md).

## Security notes

* The webhook rejects requests without the right `X-SO-Token` (HTTP 403). Keep port 9090 reachable
  only from Security Onion ([INSTALL.md, step 9](INSTALL.md#9-let-security-onion-reach-n8n)).
* On SO the token sits only in the installed rule file (mode 640, owner 933, the ElastAlert user).
* n8n uses the `soc_n8n` login: no DDL, no direct `DELETE` (only the `run_retention()` function can
  delete). Postgres listens on `127.0.0.1:15432` on the host only.
* Alert content never reaches Slack unescaped, and the LLM is told that alert data is untrusted.
* Secrets live in `secrets/` (git-ignored) and in n8n's encrypted credential store; nothing prints them.
* An n8n container without a volume for `/home/node/.n8n`, like the test lab's, keeps its workflows
  and credentials in the container layer: re-run `n8n/deploy.mjs` after recreating it. The container
  from INSTALL.md keeps them in the volume `n8n_data`.
* The webhook is plain HTTP, so Security Onion's own Suricata sees the `X-SO-Token` header. Keep the
  BPF filter from [INSTALL.md, step 10](INSTALL.md#10-install-the-forwarding-rule-on-security-onion)
  in place, or put n8n behind HTTPS. If the token was ever recorded, or
  anyone else has seen it, rotate it
  ([finding 1](docs/END-TO-END-TEST.md#1-the-webhook-token-is-visible-in-security-onion)).

## Publishing to GitHub

`secrets/` and `dist/` are git-ignored. Before you push or share a copy, run:

```powershell
node tools/publish-check.mjs         # scans the repo; exits 1 on any finding
node tools/package-for-github.mjs    # copies the repo without secrets/ to dist/, scans the copy, zips it
```

`publish-check` looks for:

* the values stored in `secrets/`;
* Slack tokens and channel or user IDs, JWTs (n8n API keys), private keys and AWS keys;
* e-mail addresses, MAC addresses and Windows profile paths;
* each line of `secrets/publish-denylist.txt`, ignoring case. `tools/init-secrets.mjs` creates it
  with comments only. Put your own private strings there, such as your lab subnet, host names and
  user name: one per line, `#` starts a comment.

It prints the file, line and rule, never the value. It doesn't read images: look at every
screenshot yourself and mask addresses, names and tokens before you publish it.
