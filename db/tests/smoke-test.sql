-- Smoke test for the buffer functions. Run as the n8n login, then clean up as admin.
\set ON_ERROR_STOP on
\pset pager off
\echo '== 1. ingest two events with the same dedup key + one reject'
SELECT jsonb_pretty(soc.ingest_alerts(
  '[{"event_uid":"t1","dedup_key":"k1","event_time":"2026-12-09T23:00:00Z","source_type":"suricata","rule_name":"ET SCAN test","severity":3,"risk_score":60,"src_ip":"203.0.113.5","dst_ip":"10.10.0.10","dst_port":22,"mitre_tactics":["Reconnaissance"],"entity_key":"ip:10.10.0.10","actor_key":"ip:203.0.113.5"},
    {"event_uid":"t2","dedup_key":"k1","event_time":"2026-12-09T23:01:00Z","source_type":"suricata","rule_name":"ET SCAN test","severity":3,"risk_score":62,"src_ip":"203.0.113.5","dst_ip":"10.10.0.10","dst_port":22,"src_ip_bad":"x"},
    {"event_uid":"t3","dedup_key":"k2","event_time":"not-a-date","source_type":"sigma","rule_name":"Critical sigma","severity":4,"risk_score":90,"host_name":"ws01","src_ip":"999.1.1.1","entity_key":"host:ws01"}]'::jsonb,
  '[{"reason":"missing_required_fields","payload":{"x":1}}]'::jsonb, 4, 'smoke-test', '{"ua":"psql"}'::jsonb));

\echo '== 2. re-deliver t1 (exact duplicate) -> duplicates=1, nothing new'
SELECT soc.ingest_alerts('[{"event_uid":"t1","dedup_key":"k1","event_time":"2026-12-09T23:00:00Z","source_type":"suricata"}]'::jsonb) ->> 'duplicates' AS duplicates;

\echo '== 3. groups in the buffer'
SELECT id, dedup_key, status, event_count, severity, risk_score, host(src_ip) AS src, host(dst_ip) AS dst, mitre_tactics FROM soc.alert_groups ORDER BY id;

\echo '== 4. claim a batch'
SELECT batch_id IS NOT NULL AS has_batch, status, group_count, event_count, backlog, jsonb_array_length(groups_json) AS groups, history_json FROM soc.claim_batch(10, 45, 3, 24);

\echo '== 5. second claim while the first is processing -> busy'
SELECT status, group_count FROM soc.claim_batch(10, 45, 3, 24);

\echo '== 6. new alert for k1 while k1 is processing -> opens a NEW pending group'
SELECT soc.ingest_alerts('[{"event_uid":"t4","dedup_key":"k1","event_time":"2026-12-09T23:05:00Z","source_type":"suricata","rule_name":"ET SCAN test","severity":3,"risk_score":60}]'::jsonb) ->> 'groups_created' AS groups_created;

\echo '== 7. complete the batch'
SELECT batch_id IS NOT NULL AS ok, group_count, event_count, overall_risk, llm_seconds IS NOT NULL AS timed
  FROM soc.complete_batch((SELECT b.batch_id FROM soc.analysis_batches b ORDER BY b.claimed_at DESC LIMIT 1),
                          '{"overall_risk":"High","executive_summary":"smoke test"}'::jsonb, '{"note":"ctx"}'::jsonb, 'smoke-model');

\echo '== 8. claim again -> gets the new k1 group, then fail it -> retry'
SELECT status, group_count FROM soc.claim_batch(10, 45, 3, 24);
SELECT soc.fail_batch((SELECT b.batch_id FROM soc.analysis_batches b WHERE b.status = 'processing' LIMIT 1), 'simulated LLM timeout', 3);
SELECT status, attempts, last_error FROM soc.alert_groups WHERE status = 'retry';

\echo '== 9. health check + views'
SELECT ok, notify, jsonb_array_length(issues) AS issue_count, metrics ->> 'queue_retry' AS retry FROM soc.health_check();
SELECT * FROM soc.v_queue;
SELECT entity_key, signals, events, max_severity FROM soc.v_entity_activity_24h;

\echo '== 10. retention (nothing old yet)'
SELECT soc.run_retention();

\echo '== 10b. notify gate: first call allowed, second within 300 s denied and counted'
SELECT soc.notify_gate('smoke', 300, 2) AS first_call;
SELECT soc.notify_gate('smoke', 300, 3) AS second_call;

\echo '== 11. n8n login must NOT be able to delete directly'
DO $$ BEGIN
  DELETE FROM soc.alert_events;
  RAISE EXCEPTION 'unexpected: delete was allowed';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'OK: direct DELETE denied for %', current_user;
END $$;
