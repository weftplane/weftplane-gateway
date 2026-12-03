-- Rider (M4a): the hourly Purge deletes `flushed_at < cutoff`, which no
-- index in 001 serves (that one is partial on the unflushed side) — every
-- sweep was a sequential scan over all partitions. This partial index
-- covers the retention predicate; the planner uses it once flushed rows
-- dominate and the unflushed index keeps the fetch path unchanged.
create index if not exists usage_outbox_flushed_idx
  on gateway.usage_outbox (flushed_at) where flushed_at is not null;
