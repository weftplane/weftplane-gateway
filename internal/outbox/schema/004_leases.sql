-- leases: the lease registry (§4.1, §5.8). Rows are created lazily on
-- the first authenticated Refresh (9443) and revoked when the backing
-- AgentRelease is deleted or observed terminal. token_hash is the
-- sha256 of the current credential — a lease has at most one live
-- token; each refresh rebinds it (the old token dies at the write).
-- expires_at null = release-lifetime (the row dies with the release,
-- not on a clock). status is active|expired|revoked.
create table if not exists gateway.leases (
	id uuid primary key,
	release_ref text not null,
	release_digest text not null,
	workspace_id uuid not null,
	project_id uuid,
	audience text not null,
	token_hash bytea not null unique,
	status text not null default 'active'
		check (status in ('active', 'expired', 'revoked')),
	created_at timestamptz not null default now(),
	expires_at timestamptz,
	revoked_at timestamptz
);

-- Find-or-create identity is (release_ref, release_digest): a new
-- digest is a new lease generation. The leading release_ref column also
-- serves the informer's revoke sweep.
create unique index if not exists leases_ref_digest
	on gateway.leases (release_ref, release_digest);

create index if not exists leases_active
	on gateway.leases (release_ref) where status = 'active';
