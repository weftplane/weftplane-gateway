-- budget_counters: durable budget state (§4.1, §5.4). Monthly range
-- partitions on window_start are code-managed (Store.EnsurePartitions);
-- the DEFAULT partition holds run-window rows (epoch start, never rolled)
-- and any timestamp without a monthly partition.
create table if not exists gateway.budget_counters (
	scope text not null,
	"window" text not null,
	window_start timestamptz not null,
	tokens_in bigint not null default 0,
	tokens_out bigint not null default 0,
	cost_micros bigint not null default 0,
	reservations bigint not null default 0,
	reserved_at timestamptz not null default now(),
	updated_at timestamptz not null default now(),
	primary key (scope, "window", window_start)
) partition by range (window_start);

create table if not exists gateway.budget_counters_default
	partition of gateway.budget_counters default;
