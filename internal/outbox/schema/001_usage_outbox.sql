-- usage_outbox: the write-behind metering boundary (§5.5); flushed to
-- the Lens ingest API. Design DDL note: the composite PK (id,
-- emitted_at) is the executable form — a bare `primary key (id)` cannot
-- exist on a range-partitioned table (the partition key must be in every
-- unique constraint). Monthly partitions are code-managed
-- (Store.EnsurePartitions): inserts fail without one.
create table if not exists gateway.usage_outbox (
	id uuid not null,
	emitted_at timestamptz not null default now(),
	flushed_at timestamptz,
	payload jsonb not null,                      -- usage.v1 record; schema_version inside
	primary key (id, emitted_at)
) partition by range (emitted_at);

create index if not exists usage_outbox_unflushed
	on gateway.usage_outbox (flushed_at) where flushed_at is null;
