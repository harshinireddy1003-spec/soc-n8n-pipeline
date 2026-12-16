-- =============================================================================
-- SOC pipeline schema: Security Onion -> n8n -> Postgres buffer -> local LLM -> Slack
-- Runs once, on the first start of the soc-postgres container (after 00-roles.sh).
--
--   ingest_requests   one row per webhook call (audit + health)
--   alert_events      every unique alert received (exact duplicates dropped by event_uid)
--   alert_groups      THE BUFFER: alerts with the same dedup_key collapse into one open group
--                     (count, first/last seen) until a batch claims it for the LLM
--   analysis_batches  each LLM run: what it saw, what it said, Slack delivery
--   suppressions      analyst-managed noise filters (optional expiry)
--   dead_letter       payloads the normalizer rejected
--   pipeline_errors   failures reported by the n8n error workflow
--   health_state      remembers the last health warning so Slack is not spammed
-- =============================================================================
\set ON_ERROR_STOP on
SET client_min_messages = warning;

CREATE SCHEMA IF NOT EXISTS soc AUTHORIZATION soc_admin;
COMMENT ON SCHEMA soc IS 'Security Onion alert pipeline: ingest audit, deduplicated alert buffer, LLM batch reports';

-- -----------------------------------------------------------------------------
-- Helpers
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.try_inet(p text) RETURNS inet
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
  IF p IS NULL OR btrim(p) = '' THEN RETURN NULL; END IF;
  RETURN btrim(p)::inet;
EXCEPTION WHEN others THEN
  RETURN NULL;
END $$;

CREATE FUNCTION soc.try_timestamptz(p text) RETURNS timestamptz
LANGUAGE plpgsql STABLE PARALLEL SAFE AS $$
BEGIN
  IF p IS NULL OR btrim(p) = '' THEN RETURN NULL; END IF;
  RETURN btrim(p)::timestamptz;
EXCEPTION WHEN others THEN
  RETURN NULL;
END $$;

-- JSON array -> text[] (non-arrays become an empty array; values are capped at 200 chars, 50 items)
CREATE FUNCTION soc.text_array(p jsonb) RETURNS text[]
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE WHEN jsonb_typeof(p) = 'array'
              THEN ARRAY(SELECT left(x, 200) FROM jsonb_array_elements_text(p) AS x
                          WHERE x IS NOT NULL AND x <> '' LIMIT 50)
              ELSE '{}'::text[] END
$$;

CREATE FUNCTION soc.severity_label(p integer) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE p WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'unknown' END
$$;

-- -----------------------------------------------------------------------------
-- Tables
-- -----------------------------------------------------------------------------
CREATE TABLE soc.ingest_requests (
  request_id        uuid        PRIMARY KEY,
  received_at       timestamptz NOT NULL DEFAULT now(),
  source            text        NOT NULL DEFAULT 'security-onion',
  received_count    integer     NOT NULL DEFAULT 0,
  accepted_count    integer     NOT NULL DEFAULT 0,
  duplicate_count   integer     NOT NULL DEFAULT 0,
  suppressed_count  integer     NOT NULL DEFAULT 0,
  rejected_count    integer     NOT NULL DEFAULT 0,
  meta              jsonb       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX ingest_requests_received_idx ON soc.ingest_requests (received_at DESC);

CREATE TABLE soc.suppressions (
  id                 bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  enabled            boolean     NOT NULL DEFAULT true,
  rule_id            text,                 -- exact match, e.g. Suricata SID '2210045'
  rule_name_pattern  text,                 -- ILIKE pattern, e.g. 'ET INFO %'
  src_cidr           cidr,
  dst_cidr           cidr,
  reason             text        NOT NULL,
  created_by         text        NOT NULL DEFAULT current_user,
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz,          -- NULL = never expires
  hit_count          bigint      NOT NULL DEFAULT 0,
  last_hit_at        timestamptz,
  CONSTRAINT suppressions_needs_a_match CHECK (
    rule_id IS NOT NULL OR rule_name_pattern IS NOT NULL OR src_cidr IS NOT NULL OR dst_cidr IS NOT NULL)
);

CREATE TABLE soc.alert_groups (
  id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dedup_key         text        NOT NULL,
  status            text        NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'processing', 'retry', 'analyzed', 'failed')),
  first_seen        timestamptz NOT NULL,
  last_seen         timestamptz NOT NULL,
  event_count       integer     NOT NULL DEFAULT 0,
  source_type       text        NOT NULL,
  event_module      text,
  event_dataset     text,
  rule_name         text,
  rule_id           text,
  rule_category     text,
  ruleset           text,
  severity          smallint    NOT NULL DEFAULT 2 CHECK (severity BETWEEN 1 AND 4),
  risk_score        smallint    NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  src_ip            inet,
  src_port          integer,
  dst_ip            inet,
  dst_port          integer,
  protocol          text,
  direction         text,
  host_name         text,
  host_ip           inet,                  -- the host's own address (host-based alerts), joins network and host evidence
  user_name         text,
  process_name      text,
  file_name         text,
  file_hash         text,
  domain            text,
  url               text,
  observer          text,
  community_id      text,
  entity_key        text,                  -- the internal asset involved (host:<name> or ip:<addr>)
  actor_key         text,                  -- the other side (attacker, C2 server, internal source)
  mitre_tactics     text[]      NOT NULL DEFAULT '{}',
  mitre_techniques  text[]      NOT NULL DEFAULT '{}',
  tags              text[]      NOT NULL DEFAULT '{}',
  sample_message    text,
  batch_id          uuid,
  claimed_at        timestamptz,
  analyzed_at       timestamptz,
  attempts          smallint    NOT NULL DEFAULT 0,
  last_error        text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
-- Deduplication: only ONE open (pending) group per key. Once a batch claims it, new alerts open a fresh group.
CREATE UNIQUE INDEX alert_groups_open_key_uq ON soc.alert_groups (dedup_key) WHERE status = 'pending';
CREATE INDEX alert_groups_queue_idx  ON soc.alert_groups (risk_score DESC, first_seen) WHERE status IN ('pending', 'retry');
CREATE INDEX alert_groups_proc_idx   ON soc.alert_groups (claimed_at) WHERE status = 'processing';
CREATE INDEX alert_groups_batch_idx  ON soc.alert_groups (batch_id);
CREATE INDEX alert_groups_entity_idx ON soc.alert_groups (entity_key, last_seen DESC);
CREATE INDEX alert_groups_seen_idx   ON soc.alert_groups (last_seen DESC);

CREATE TABLE soc.alert_events (
  id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_uid         text        NOT NULL,
  request_id        uuid,
  group_id          bigint      REFERENCES soc.alert_groups (id) ON DELETE SET NULL,
  suppression_id    bigint      REFERENCES soc.suppressions (id) ON DELETE SET NULL,
  received_at       timestamptz NOT NULL DEFAULT now(),
  event_time        timestamptz NOT NULL,
  dedup_key         text        NOT NULL,
  source_type       text        NOT NULL,
  event_module      text,
  event_dataset     text,
  rule_name         text,
  rule_id           text,
  rule_category     text,
  ruleset           text,
  severity          smallint    NOT NULL DEFAULT 2 CHECK (severity BETWEEN 1 AND 4),
  risk_score        smallint    NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  src_ip            inet,
  src_port          integer,
  dst_ip            inet,
  dst_port          integer,
  protocol          text,
  direction         text,
  host_name         text,
  host_ip           inet,                  -- the host's own address (host-based alerts), joins network and host evidence
  user_name         text,
  process_name      text,
  file_name         text,
  file_hash         text,
  domain            text,
  url               text,
  observer          text,
  community_id      text,
  entity_key        text,
  actor_key         text,
  mitre_tactics     text[]      NOT NULL DEFAULT '{}',
  mitre_techniques  text[]      NOT NULL DEFAULT '{}',
  tags              text[]      NOT NULL DEFAULT '{}',
  message           text,
  raw               jsonb,
  CONSTRAINT alert_events_uid_uq UNIQUE (event_uid)
);
CREATE INDEX alert_events_time_idx    ON soc.alert_events (event_time DESC);
CREATE INDEX alert_events_recv_idx    ON soc.alert_events (received_at);
CREATE INDEX alert_events_request_idx ON soc.alert_events (request_id);
CREATE INDEX alert_events_group_idx   ON soc.alert_events (group_id);

CREATE TABLE soc.analysis_batches (
  batch_id          uuid        PRIMARY KEY,
  status            text        NOT NULL DEFAULT 'processing'
                    CHECK (status IN ('processing', 'completed', 'failed')),
  claimed_at        timestamptz NOT NULL DEFAULT now(),
  completed_at      timestamptz,
  group_count       integer     NOT NULL DEFAULT 0,
  event_count       bigint      NOT NULL DEFAULT 0,
  window_start      timestamptz,
  window_end        timestamptz,
  max_severity      smallint,
  model             text,
  llm_seconds       numeric(8, 1),
  overall_risk      text,
  report            jsonb,                 -- the LLM's structured report
  context           jsonb,                 -- exactly what the LLM was shown (audit / replay)
  slack_channel     text,
  slack_ts          text,
  slack_posted_at   timestamptz,
  error             text
);
CREATE INDEX analysis_batches_claimed_idx ON soc.analysis_batches (claimed_at DESC);

CREATE TABLE soc.dead_letter (
  id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  received_at       timestamptz NOT NULL DEFAULT now(),
  request_id        uuid,
  reason            text        NOT NULL,
  payload           jsonb
);
CREATE INDEX dead_letter_received_idx ON soc.dead_letter (received_at DESC);

CREATE TABLE soc.pipeline_errors (
  id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at       timestamptz NOT NULL DEFAULT now(),
  workflow_id       text,
  workflow_name     text,
  execution_id      text,
  execution_url     text,
  mode              text,
  last_node         text,
  error_message     text,
  error_stack       text
);
CREATE INDEX pipeline_errors_occurred_idx ON soc.pipeline_errors (occurred_at DESC);

CREATE TABLE soc.health_state (
  id                smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  last_codes        text[]      NOT NULL DEFAULT '{}',
  last_notified_at  timestamptz
);
INSERT INTO soc.health_state (id) VALUES (1);

-- Rate limit for push notifications (the critical fast path), see soc.notify_gate().
CREATE TABLE soc.notify_gates (
  gate_key          text        PRIMARY KEY,
  last_sent_at      timestamptz,
  suppressed        integer     NOT NULL DEFAULT 0
);

-- -----------------------------------------------------------------------------
-- ingest_alerts: one call per webhook request (atomic).
--   p_alerts  JSON array of normalized alerts from the n8n "Normalize" Code node
--   p_rejects JSON array of {reason, payload} the normalizer refused
-- Returns counts plus the groups this call opened (for the critical fast path).
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.ingest_alerts(
  p_alerts   jsonb,
  p_rejects  jsonb   DEFAULT '[]'::jsonb,
  p_received integer DEFAULT NULL,
  p_source   text    DEFAULT 'security-onion',
  p_meta     jsonb   DEFAULT '{}'::jsonb
) RETURNS jsonb
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
DECLARE
  v_request_id uuid  := gen_random_uuid();
  v_alerts     jsonb := CASE WHEN jsonb_typeof(p_alerts)  = 'array' THEN p_alerts  ELSE '[]'::jsonb END;
  v_rejects    jsonb := CASE WHEN jsonb_typeof(p_rejects) = 'array' THEN p_rejects ELSE '[]'::jsonb END;
  v_valid      integer;
  v_rejected   integer;
  v_new        integer := 0;
  v_suppressed integer := 0;
  v_created    integer := 0;
  v_merged     integer := 0;
  v_new_groups jsonb   := '[]'::jsonb;
BEGIN
  v_valid    := jsonb_array_length(v_alerts);
  v_rejected := jsonb_array_length(v_rejects);

  INSERT INTO ingest_requests (request_id, source, received_count, rejected_count, meta)
  VALUES (v_request_id, coalesce(nullif(p_source, ''), 'security-onion'),
          coalesce(p_received, v_valid + v_rejected), v_rejected, coalesce(p_meta, '{}'::jsonb));

  IF v_rejected > 0 THEN
    INSERT INTO dead_letter (request_id, reason, payload)
    SELECT v_request_id, left(coalesce(r ->> 'reason', 'unknown'), 200), r -> 'payload'
      FROM jsonb_array_elements(v_rejects) AS r;
  END IF;

  -- 1) Store each event once. A re-delivery of the same event_uid is skipped (exact deduplication).
  INSERT INTO alert_events (
         event_uid, request_id, suppression_id, event_time, dedup_key, source_type, event_module, event_dataset,
         rule_name, rule_id, rule_category, ruleset, severity, risk_score,
         src_ip, src_port, dst_ip, dst_port, protocol, direction,
         host_name, host_ip, user_name, process_name, file_name, file_hash, domain, url, observer, community_id,
         entity_key, actor_key, mitre_tactics, mitre_techniques, tags, message, raw)
  SELECT a.event_uid, v_request_id, sup.id,
         coalesce(try_timestamptz(a.event_time), now()), a.dedup_key, coalesce(a.source_type, 'other'),
         a.event_module, a.event_dataset, a.rule_name, a.rule_id, a.rule_category, a.ruleset,
         least(greatest(coalesce(a.severity, 2), 1), 4), least(greatest(coalesce(a.risk_score, 0), 0), 100),
         try_inet(a.src_ip), a.src_port, try_inet(a.dst_ip), a.dst_port, a.protocol, a.direction,
         a.host_name, try_inet(a.host_ip), a.user_name, a.process_name, a.file_name, a.file_hash, a.domain, a.url, a.observer, a.community_id,
         a.entity_key, a.actor_key, text_array(a.mitre_tactics), text_array(a.mitre_techniques), text_array(a.tags),
         a.message, a.raw
    FROM jsonb_to_recordset(v_alerts) AS a(
           event_uid text, event_time text, dedup_key text, source_type text, event_module text, event_dataset text,
           rule_name text, rule_id text, rule_category text, ruleset text, severity integer, risk_score integer,
           src_ip text, src_port integer, dst_ip text, dst_port integer, protocol text, direction text,
           host_name text, host_ip text, user_name text, process_name text, file_name text, file_hash text, domain text, url text,
           observer text, community_id text, entity_key text, actor_key text,
           mitre_tactics jsonb, mitre_techniques jsonb, tags jsonb, message text, raw jsonb)
    LEFT JOIN LATERAL (
           SELECT s.id
             FROM suppressions s
            WHERE s.enabled
              AND (s.expires_at IS NULL OR s.expires_at > now())
              AND (s.rule_id IS NULL OR s.rule_id = a.rule_id)
              AND (s.rule_name_pattern IS NULL OR a.rule_name ILIKE s.rule_name_pattern)
              AND (s.src_cidr IS NULL OR try_inet(a.src_ip) <<= s.src_cidr)
              AND (s.dst_cidr IS NULL OR try_inet(a.dst_ip) <<= s.dst_cidr)
            ORDER BY s.id
            LIMIT 1) AS sup ON true
   WHERE a.event_uid IS NOT NULL AND a.dedup_key IS NOT NULL
  ON CONFLICT (event_uid) DO NOTHING;
  GET DIAGNOSTICS v_new = ROW_COUNT;

  IF v_new > 0 THEN
    SELECT count(*) INTO v_suppressed
      FROM alert_events e WHERE e.request_id = v_request_id AND e.suppression_id IS NOT NULL;

    -- 2) Merge the new, unsuppressed events into the open group for their dedup_key (semantic deduplication).
    WITH fresh AS (
      SELECT * FROM alert_events e WHERE e.request_id = v_request_id AND e.suppression_id IS NULL
    ), agg AS (
      SELECT f.dedup_key, min(f.event_time) AS first_seen, max(f.event_time) AS last_seen,
             count(*)::integer AS n, max(f.severity) AS severity, max(f.risk_score) AS risk_score
        FROM fresh f GROUP BY f.dedup_key
    ), rep AS (
      SELECT DISTINCT ON (f.dedup_key) f.*
        FROM fresh f ORDER BY f.dedup_key, f.risk_score DESC, f.event_time
    ), up AS (
      INSERT INTO alert_groups AS g (
             dedup_key, status, first_seen, last_seen, event_count, source_type, event_module, event_dataset,
             rule_name, rule_id, rule_category, ruleset, severity, risk_score,
             src_ip, src_port, dst_ip, dst_port, protocol, direction,
             host_name, host_ip, user_name, process_name, file_name, file_hash, domain, url, observer, community_id,
             entity_key, actor_key, mitre_tactics, mitre_techniques, tags, sample_message)
      SELECT a.dedup_key, 'pending', a.first_seen, a.last_seen, a.n, r.source_type, r.event_module, r.event_dataset,
             r.rule_name, r.rule_id, r.rule_category, r.ruleset, a.severity, a.risk_score,
             r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.protocol, r.direction,
             r.host_name, r.host_ip, r.user_name, r.process_name, r.file_name, r.file_hash, r.domain, r.url, r.observer, r.community_id,
             r.entity_key, r.actor_key, r.mitre_tactics, r.mitre_techniques, r.tags, left(r.message, 500)
        FROM agg a JOIN rep r USING (dedup_key)
      ON CONFLICT (dedup_key) WHERE status = 'pending'
      DO UPDATE SET event_count = g.event_count + EXCLUDED.event_count,
                    first_seen  = least(g.first_seen, EXCLUDED.first_seen),
                    last_seen   = greatest(g.last_seen, EXCLUDED.last_seen),
                    severity    = greatest(g.severity, EXCLUDED.severity),
                    risk_score  = greatest(g.risk_score, EXCLUDED.risk_score),
                    updated_at  = now()
      RETURNING g.id, g.dedup_key, (g.xmax = 0) AS inserted, g.severity, g.risk_score, g.rule_name, g.source_type,
                g.src_ip, g.dst_ip, g.dst_port, g.host_name, g.entity_key, g.event_count
    ), linked AS (
      UPDATE alert_events e SET group_id = up.id
        FROM up
       WHERE e.request_id = v_request_id AND e.suppression_id IS NULL AND e.dedup_key = up.dedup_key
      RETURNING e.id
    )
    SELECT (SELECT count(*) FROM up WHERE up.inserted),
           (SELECT count(*) FROM up WHERE NOT up.inserted),
           coalesce((SELECT jsonb_agg(x.obj ORDER BY x.risk_score DESC)
                       FROM (SELECT jsonb_strip_nulls(jsonb_build_object(
                                      'group_id', up.id, 'rule_name', up.rule_name, 'source_type', up.source_type,
                                      'severity', up.severity, 'severity_label', severity_label(up.severity),
                                      'risk_score', up.risk_score, 'src_ip', host(up.src_ip), 'dst_ip', host(up.dst_ip),
                                      'dst_port', up.dst_port, 'host_name', up.host_name, 'entity_key', up.entity_key,
                                      'event_count', up.event_count)) AS obj,
                                    up.risk_score
                               FROM up WHERE up.inserted
                              ORDER BY up.risk_score DESC
                              LIMIT 25) AS x), '[]'::jsonb)
      INTO v_created, v_merged, v_new_groups;
    -- (the "linked" CTE runs even though it is not read: Postgres always executes data-modifying CTEs)

    -- 3) Count suppression hits so analysts can see which filters are still useful.
    IF v_suppressed > 0 THEN
      UPDATE suppressions s
         SET hit_count = s.hit_count + x.n, last_hit_at = now()
        FROM (SELECT e.suppression_id, count(*) AS n
                FROM alert_events e
               WHERE e.request_id = v_request_id AND e.suppression_id IS NOT NULL
               GROUP BY e.suppression_id) AS x
       WHERE s.id = x.suppression_id;
    END IF;
  END IF;

  UPDATE ingest_requests
     SET accepted_count   = v_new - v_suppressed,
         duplicate_count  = v_valid - v_new,
         suppressed_count = v_suppressed
   WHERE request_id = v_request_id;

  RETURN jsonb_build_object(
    'request_id',     v_request_id,
    'received',       coalesce(p_received, v_valid + v_rejected),
    'valid',          v_valid,
    'new_events',     v_new,
    'duplicates',     v_valid - v_new,
    'suppressed',     v_suppressed,
    'groups_created', v_created,
    'groups_merged',  v_merged,
    'rejected',       v_rejected,
    'new_groups',     v_new_groups);
END
$fn$;

-- -----------------------------------------------------------------------------
-- claim_batch: atomically take the next batch of buffered groups for the LLM.
-- Always returns exactly one row; status is 'claimed', 'empty' or 'busy'.
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.claim_batch(
  p_max_groups    integer DEFAULT 300,
  p_stale_minutes integer DEFAULT 45,
  p_max_attempts  integer DEFAULT 3,
  p_history_hours integer DEFAULT 24
) RETURNS TABLE (
  batch_id      uuid,
  status        text,
  group_count   integer,
  event_count   bigint,
  window_start  timestamptz,
  window_end    timestamptz,
  backlog       integer,
  groups_json   jsonb,
  history_json  jsonb)
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
#variable_conflict use_column
DECLARE
  v_batch   uuid     := gen_random_uuid();
  v_stale   interval := make_interval(mins => greatest(p_stale_minutes, 5));
  v_claimed integer;
BEGIN
  -- Serialise claims so two runs can never take overlapping work.
  PERFORM pg_advisory_xact_lock(hashtext('soc.claim_batch'));

  -- A batch with no result after the stale window is treated as lost: fail it and requeue its groups.
  UPDATE analysis_batches b
     SET status = 'failed', completed_at = now(),
         error = coalesce(b.error, 'no result within ' || p_stale_minutes || ' minutes')
   WHERE b.status = 'processing' AND b.claimed_at <= now() - v_stale;

  UPDATE alert_groups g
     SET status = CASE WHEN g.attempts >= p_max_attempts THEN 'failed' ELSE 'retry' END,
         last_error = coalesce(g.last_error, 'analysis timed out'), updated_at = now()
   WHERE g.status = 'processing' AND g.claimed_at <= now() - v_stale;

  UPDATE alert_groups g
     SET status = 'failed', updated_at = now()
   WHERE g.status = 'retry' AND g.attempts >= p_max_attempts;

  -- Single flight: the local LLM handles one prompt at a time, so only one batch runs at once.
  IF EXISTS (SELECT 1 FROM analysis_batches b WHERE b.status = 'processing') THEN
    RETURN QUERY SELECT NULL::uuid, 'busy'::text, 0, 0::bigint, NULL::timestamptz, NULL::timestamptz,
                        (SELECT count(*)::integer FROM alert_groups x WHERE x.status IN ('pending', 'retry')),
                        '[]'::jsonb, '[]'::jsonb;
    RETURN;
  END IF;

  WITH c AS (
    SELECT g.id
      FROM alert_groups g
     WHERE g.status IN ('pending', 'retry')
     ORDER BY g.risk_score DESC, g.first_seen
     LIMIT greatest(p_max_groups, 1)
     FOR UPDATE SKIP LOCKED)
  UPDATE alert_groups g
     SET status = 'processing', batch_id = v_batch, claimed_at = now(),
         attempts = g.attempts + 1, updated_at = now()
    FROM c
   WHERE g.id = c.id;
  GET DIAGNOSTICS v_claimed = ROW_COUNT;

  IF v_claimed = 0 THEN
    RETURN QUERY SELECT NULL::uuid, 'empty'::text, 0, 0::bigint, NULL::timestamptz, NULL::timestamptz, 0,
                        '[]'::jsonb, '[]'::jsonb;
    RETURN;
  END IF;

  INSERT INTO analysis_batches (batch_id, status, group_count, event_count, window_start, window_end, max_severity)
  SELECT v_batch, 'processing', count(*), coalesce(sum(g.event_count), 0), min(g.first_seen), max(g.last_seen), max(g.severity)
    FROM alert_groups g
   WHERE g.batch_id = v_batch;

  RETURN QUERY
  WITH b AS (
    SELECT * FROM alert_groups g WHERE g.batch_id = v_batch
  ), hist AS (
    -- What each entity in this batch did earlier (correlation context for the LLM).
    SELECT h.entity_key,
           count(*)::integer                                                       AS prior_signals,
           sum(h.event_count)::bigint                                              AS prior_events,
           max(h.severity)::integer                                                AS prior_max_severity,
           (array_agg(DISTINCT h.rule_name) FILTER (WHERE h.rule_name IS NOT NULL))[1:5] AS prior_rules
      FROM alert_groups h
     WHERE h.entity_key IN (SELECT DISTINCT b.entity_key FROM b WHERE b.entity_key IS NOT NULL)
       AND h.batch_id IS DISTINCT FROM v_batch
       AND h.last_seen > now() - make_interval(hours => greatest(p_history_hours, 1))
     GROUP BY h.entity_key)
  SELECT v_batch, 'claimed'::text,
         (SELECT count(*)::integer FROM b),
         (SELECT coalesce(sum(b.event_count), 0)::bigint FROM b),
         (SELECT min(b.first_seen) FROM b),
         (SELECT max(b.last_seen) FROM b),
         (SELECT count(*)::integer FROM alert_groups x WHERE x.status IN ('pending', 'retry')),
         (SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                   'id', b.id, 'source_type', b.source_type, 'module', b.event_module, 'dataset', b.event_dataset,
                   'rule', b.rule_name, 'rule_id', b.rule_id, 'category', b.rule_category, 'ruleset', b.ruleset,
                   'severity', b.severity, 'risk', b.risk_score, 'count', b.event_count,
                   'first_seen', b.first_seen, 'last_seen', b.last_seen,
                   'src', host(b.src_ip), 'src_port', b.src_port, 'dst', host(b.dst_ip), 'dst_port', b.dst_port,
                   'proto', b.protocol, 'direction', b.direction, 'host', b.host_name, 'host_ip', host(b.host_ip), 'user', b.user_name,
                   'process', b.process_name, 'file', b.file_name, 'hash', b.file_hash, 'domain', b.domain,
                   'url', b.url, 'sensor', b.observer, 'community_id', b.community_id,
                   'entity', b.entity_key, 'actor', b.actor_key,
                   'tactics', to_jsonb(b.mitre_tactics), 'techniques', to_jsonb(b.mitre_techniques),
                   'message', b.sample_message, 'attempt', b.attempts))
                 ORDER BY b.risk_score DESC, b.first_seen)
            FROM b),
         coalesce((SELECT jsonb_agg(to_jsonb(hist)) FROM hist), '[]'::jsonb);
END
$fn$;

-- -----------------------------------------------------------------------------
-- complete_batch / fail_batch / record_slack_delivery
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.complete_batch(
  p_batch_id uuid,
  p_report   jsonb,
  p_context  jsonb DEFAULT NULL,
  p_model    text  DEFAULT NULL
) RETURNS TABLE (
  batch_id      uuid,
  group_count   integer,
  event_count   bigint,
  window_start  timestamptz,
  window_end    timestamptz,
  llm_seconds   numeric,
  overall_risk  text)
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
#variable_conflict use_column
BEGIN
  UPDATE alert_groups g
     SET status = 'analyzed', analyzed_at = now(), last_error = NULL, updated_at = now()
   WHERE g.batch_id = p_batch_id AND g.status = 'processing';

  RETURN QUERY
  UPDATE analysis_batches b
     SET status       = 'completed',
         completed_at = now(),
         report       = p_report,
         context      = p_context,
         model        = p_model,
         overall_risk = lower(nullif(p_report ->> 'overall_risk', '')),
         llm_seconds  = round(extract(epoch FROM now() - b.claimed_at)::numeric, 1),
         error        = NULL
   WHERE b.batch_id = p_batch_id
  RETURNING b.batch_id, b.group_count, b.event_count, b.window_start, b.window_end, b.llm_seconds, b.overall_risk;
END
$fn$;

CREATE FUNCTION soc.fail_batch(
  p_batch_id     uuid,
  p_error        text,
  p_max_attempts integer DEFAULT 3
) RETURNS jsonb
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
DECLARE
  v_retry  integer;
  v_failed integer;
BEGIN
  UPDATE alert_groups g
     SET status = CASE WHEN g.attempts >= p_max_attempts THEN 'failed' ELSE 'retry' END,
         last_error = left(coalesce(p_error, 'unknown error'), 2000), updated_at = now()
   WHERE g.batch_id = p_batch_id AND g.status = 'processing';

  SELECT count(*) FILTER (WHERE g.status = 'retry'), count(*) FILTER (WHERE g.status = 'failed')
    INTO v_retry, v_failed
    FROM alert_groups g WHERE g.batch_id = p_batch_id;

  UPDATE analysis_batches b
     SET status = 'failed', completed_at = now(), error = left(coalesce(p_error, 'unknown error'), 4000)
   WHERE b.batch_id = p_batch_id;

  RETURN jsonb_build_object('batch_id', p_batch_id, 'requeued', v_retry, 'gave_up', v_failed);
END
$fn$;

CREATE FUNCTION soc.record_slack_delivery(p_batch_id uuid, p_channel text, p_ts text)
RETURNS void
LANGUAGE sql
SET search_path = soc, pg_catalog, pg_temp
AS $$
  UPDATE analysis_batches
     SET slack_channel = p_channel, slack_ts = p_ts, slack_posted_at = now()
   WHERE batch_id = p_batch_id;
$$;

-- -----------------------------------------------------------------------------
-- notify_gate: at most one notification per key and interval, safe under concurrent
-- webhook executions (row lock). Denied calls are counted so the next message can say
-- how many signals were folded into it.
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.notify_gate(
  p_key                  text,
  p_min_interval_seconds integer DEFAULT 300,
  p_count                integer DEFAULT 1
) RETURNS jsonb
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
DECLARE
  v_gate soc.notify_gates%ROWTYPE;
BEGIN
  INSERT INTO notify_gates (gate_key) VALUES (p_key) ON CONFLICT (gate_key) DO NOTHING;
  SELECT * INTO v_gate FROM notify_gates WHERE gate_key = p_key FOR UPDATE;

  IF v_gate.last_sent_at IS NULL
     OR v_gate.last_sent_at < now() - make_interval(secs => greatest(p_min_interval_seconds, 0)) THEN
    UPDATE notify_gates SET last_sent_at = now(), suppressed = 0 WHERE gate_key = p_key;
    RETURN jsonb_build_object('allowed', true, 'suppressed_since_last', v_gate.suppressed);
  END IF;

  UPDATE notify_gates SET suppressed = suppressed + greatest(coalesce(p_count, 1), 1) WHERE gate_key = p_key;
  RETURN jsonb_build_object('allowed', false,
                            'suppressed_since_last', v_gate.suppressed + greatest(coalesce(p_count, 1), 1),
                            'next_allowed_at', v_gate.last_sent_at + make_interval(secs => greatest(p_min_interval_seconds, 0)));
END
$fn$;

-- -----------------------------------------------------------------------------
-- health_check: pipeline metrics + issues. notify=true only when the set of issues
-- changed, or the same issues are still open after p_renotify_hours.
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.health_check(
  p_silence_hours     integer DEFAULT 12,
  p_backlog_limit     integer DEFAULT 1000,
  p_queue_age_minutes integer DEFAULT 90,
  p_renotify_hours    integer DEFAULT 6
) RETURNS TABLE (ok boolean, notify boolean, issues jsonb, metrics jsonb)
LANGUAGE plpgsql
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
#variable_conflict use_column
DECLARE
  v_issues      jsonb := '[]'::jsonb;
  v_codes       text[];
  v_state       soc.health_state%ROWTYPE;
  v_notify      boolean := false;
  v_last_ingest timestamptz;
  v_pending     integer;
  v_retry       integer;
  v_processing  integer;
  v_oldest_min  numeric;
  v_failed_grp  integer;
  v_failed_bat  integer;
  v_done_bat    integer;
  v_avg_llm     numeric;
  v_dead        integer;
  v_errors      integer;
  v_events_1h   bigint;
  v_events_24h  bigint;
BEGIN
  SELECT max(r.received_at) INTO v_last_ingest FROM ingest_requests r;

  SELECT count(*) FILTER (WHERE g.status = 'pending'),
         count(*) FILTER (WHERE g.status = 'retry'),
         count(*) FILTER (WHERE g.status = 'processing'),
         round((extract(epoch FROM now() - min(g.created_at) FILTER (WHERE g.status IN ('pending', 'retry'))) / 60.0)::numeric, 1)
    INTO v_pending, v_retry, v_processing, v_oldest_min
    FROM alert_groups g
   WHERE g.status IN ('pending', 'retry', 'processing');

  SELECT count(*) INTO v_failed_grp
    FROM alert_groups g WHERE g.status = 'failed' AND g.updated_at > now() - interval '24 hours';

  SELECT count(*) FILTER (WHERE b.status = 'failed'),
         count(*) FILTER (WHERE b.status = 'completed'),
         round(avg(b.llm_seconds) FILTER (WHERE b.status = 'completed'), 1)
    INTO v_failed_bat, v_done_bat, v_avg_llm
    FROM analysis_batches b WHERE b.claimed_at > now() - interval '24 hours';

  SELECT count(*) INTO v_dead   FROM dead_letter d     WHERE d.received_at > now() - interval '24 hours';
  SELECT count(*) INTO v_errors FROM pipeline_errors e WHERE e.occurred_at > now() - interval '24 hours';

  SELECT coalesce(sum(r.accepted_count + r.duplicate_count + r.suppressed_count)
                    FILTER (WHERE r.received_at > now() - interval '1 hour'), 0),
         coalesce(sum(r.accepted_count + r.duplicate_count + r.suppressed_count), 0)
    INTO v_events_1h, v_events_24h
    FROM ingest_requests r WHERE r.received_at > now() - interval '24 hours';

  IF v_last_ingest IS NULL THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'no_data',
      'message', 'No alerts have reached the pipeline yet. Check the Security Onion ElastAlert rule and the network path to n8n.'));
  ELSIF v_last_ingest < now() - make_interval(hours => p_silence_hours) THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'silence',
      'message', format('No alerts received for %s hours (last at %s UTC). Security Onion may have stopped forwarding.',
                        round((extract(epoch FROM now() - v_last_ingest) / 3600.0)::numeric, 1),
                        to_char(v_last_ingest AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'))));
  END IF;
  IF v_pending + v_retry > p_backlog_limit THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'backlog',
      'message', format('%s alert groups are waiting for analysis (limit %s). The LLM is not keeping up.', v_pending + v_retry, p_backlog_limit)));
  END IF;
  IF v_oldest_min > p_queue_age_minutes THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'queue_age',
      'message', format('The oldest waiting alert group is %s minutes old (limit %s).', v_oldest_min, p_queue_age_minutes)));
  END IF;
  IF v_failed_grp > 0 THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'failed_groups',
      'message', format('%s alert groups gave up after repeated LLM failures in the last 24 h.', v_failed_grp)));
  END IF;
  IF v_failed_bat > 0 THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'failed_batches',
      'message', format('%s LLM batches failed in the last 24 h (%s completed).', v_failed_bat, v_done_bat)));
  END IF;
  IF v_dead > 0 THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'dead_letter',
      'message', format('%s payloads were rejected by the normalizer in the last 24 h (see soc.dead_letter).', v_dead)));
  END IF;
  IF v_errors > 0 THEN
    v_issues := v_issues || jsonb_build_array(jsonb_build_object('code', 'workflow_errors',
      'message', format('%s n8n workflow errors in the last 24 h (see soc.pipeline_errors).', v_errors)));
  END IF;

  SELECT coalesce(array_agg(x ->> 'code' ORDER BY x ->> 'code'), '{}') INTO v_codes
    FROM jsonb_array_elements(v_issues) AS x;
  SELECT * INTO v_state FROM health_state WHERE id = 1 FOR UPDATE;

  IF cardinality(v_codes) > 0
     AND (v_codes IS DISTINCT FROM v_state.last_codes
          OR v_state.last_notified_at IS NULL
          OR v_state.last_notified_at < now() - make_interval(hours => p_renotify_hours)) THEN
    v_notify := true;
    UPDATE health_state SET last_codes = v_codes, last_notified_at = now() WHERE id = 1;
  ELSIF cardinality(v_codes) = 0 AND cardinality(v_state.last_codes) > 0 THEN
    v_notify := true;                                                                   -- all clear: say so once
    UPDATE health_state SET last_codes = '{}', last_notified_at = NULL WHERE id = 1;
  END IF;

  RETURN QUERY SELECT cardinality(v_codes) = 0, v_notify, v_issues, jsonb_build_object(
    'last_ingest_utc',      v_last_ingest,
    'events_last_hour',     v_events_1h,
    'events_last_24h',      v_events_24h,
    'queue_pending',        v_pending,
    'queue_retry',          v_retry,
    'queue_processing',     v_processing,
    'oldest_waiting_min',   v_oldest_min,
    'batches_ok_24h',       v_done_bat,
    'batches_failed_24h',   v_failed_bat,
    'avg_llm_seconds_24h',  v_avg_llm,
    'groups_failed_24h',    v_failed_grp,
    'dead_letter_24h',      v_dead,
    'workflow_errors_24h',  v_errors);
END
$fn$;

-- -----------------------------------------------------------------------------
-- run_retention: the only way the n8n login can delete data (SECURITY DEFINER).
-- -----------------------------------------------------------------------------
CREATE FUNCTION soc.run_retention(
  p_event_days integer DEFAULT 30,
  p_group_days integer DEFAULT 90,
  p_batch_days integer DEFAULT 365
) RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = soc, pg_catalog, pg_temp
AS $fn$
DECLARE
  v_ev  interval := make_interval(days => greatest(p_event_days, 1));
  v_gr  interval := make_interval(days => greatest(p_group_days, 7));
  v_ba  interval := make_interval(days => greatest(p_batch_days, 30));
  n_events bigint; n_groups bigint; n_batches bigint; n_requests bigint; n_dead bigint; n_errors bigint; n_supp bigint;
BEGIN
  DELETE FROM alert_events    WHERE received_at < now() - v_ev;                                  GET DIAGNOSTICS n_events   = ROW_COUNT;
  DELETE FROM alert_groups    WHERE status IN ('analyzed', 'failed') AND last_seen < now() - v_gr; GET DIAGNOSTICS n_groups   = ROW_COUNT;
  DELETE FROM analysis_batches WHERE status <> 'processing' AND claimed_at < now() - v_ba;       GET DIAGNOSTICS n_batches  = ROW_COUNT;
  DELETE FROM ingest_requests WHERE received_at < now() - v_ev;                                  GET DIAGNOSTICS n_requests = ROW_COUNT;
  DELETE FROM dead_letter     WHERE received_at < now() - v_ev;                                  GET DIAGNOSTICS n_dead     = ROW_COUNT;
  DELETE FROM pipeline_errors WHERE occurred_at < now() - v_gr;                                  GET DIAGNOSTICS n_errors   = ROW_COUNT;
  UPDATE suppressions SET enabled = false WHERE enabled AND expires_at < now();                  GET DIAGNOSTICS n_supp     = ROW_COUNT;
  RETURN jsonb_build_object('events', n_events, 'groups', n_groups, 'batches', n_batches, 'requests', n_requests,
                            'dead_letter', n_dead, 'pipeline_errors', n_errors, 'suppressions_expired', n_supp,
                            'ran_at', now());
END
$fn$;

-- -----------------------------------------------------------------------------
-- Analyst views
-- -----------------------------------------------------------------------------
CREATE VIEW soc.v_queue AS
SELECT g.status, count(*) AS groups, sum(g.event_count) AS events,
       min(g.created_at) AS oldest_queued, max(g.risk_score) AS max_risk
  FROM soc.alert_groups g
 WHERE g.status IN ('pending', 'retry', 'processing')
 GROUP BY g.status;

CREATE VIEW soc.v_recent_batches AS
SELECT b.batch_id, b.status, b.claimed_at, b.completed_at, b.group_count, b.event_count, b.overall_risk,
       b.llm_seconds, b.model, b.slack_channel, b.slack_ts, left(b.error, 300) AS error,
       b.report ->> 'executive_summary' AS summary
  FROM soc.analysis_batches b
 ORDER BY b.claimed_at DESC
 LIMIT 100;

CREATE VIEW soc.v_entity_activity_24h AS
SELECT g.entity_key, count(*) AS signals, sum(g.event_count) AS events,
       soc.severity_label(max(g.severity)) AS max_severity, max(g.risk_score) AS max_risk,
       array_agg(DISTINCT g.rule_name) FILTER (WHERE g.rule_name IS NOT NULL) AS rules,
       min(g.first_seen) AS first_seen, max(g.last_seen) AS last_seen
  FROM soc.alert_groups g
 WHERE g.last_seen > now() - interval '24 hours' AND g.entity_key IS NOT NULL
 GROUP BY g.entity_key
 ORDER BY max(g.risk_score) DESC, sum(g.event_count) DESC;

-- -----------------------------------------------------------------------------
-- Privileges: n8n may read/insert/update and call the functions; no DDL, no direct DELETE.
-- -----------------------------------------------------------------------------
GRANT USAGE ON SCHEMA soc TO soc_n8n;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA soc TO soc_n8n;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA soc TO soc_n8n;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA soc FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA soc TO soc_n8n;
