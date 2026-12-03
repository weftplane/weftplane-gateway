-- D-gw-08 (ratified): Postgres-durable Idempotency-Key dedup for the
-- non-streaming completion endpoint (§5.1/§5.2). Mirrors iam.idempotency_keys
-- (core 0001_iam.sql) and its claim/settle discipline: the key is claimed
-- in-flight (response_status = 0), settled by a conditional UPDATE, replayed
-- on matching request_hash, refused on mismatch, and an expired claim is
-- reclaimed atomically by the claim's guarded upsert. The gateway's key is
-- additionally scoped to the resolved lease, so one caller's key can never
-- replay another's result. Unlike core (its responses are always its own
-- problem JSON), the stored body is bytea, not jsonb: the gateway replays
-- provider response bodies verbatim, and a jsonb column would re-serialize
-- them (and reject non-JSON bodies at settle time).
create table if not exists gateway.idempotency_keys (
  key_hash bytea not null primary key,
  request_hash bytea not null,
  response_status int not null,
  response_body bytea not null,
  response_content_type text not null default '',
  lease_id text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
