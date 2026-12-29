-- BUG-2462: listing packs by primary key also walked rows left by
-- historical compaction. At 3,000 packs per second, each pass scanned
-- about 180,000 replaced rows during the grace period. Index only listed
-- rows in the order pack::Packs::refresh_in reads them.
--
-- The listing reads this index alone once it exists, so it must hold every
-- listed row: it is built online (BUG-2482), on PostgreSQL and on
-- YugabyteDB, while other servers list packs.
-- veil: online indexes (outside the transaction, `db::ONLINE_INDEXES`: on a table servers already write)
CREATE INDEX CONCURRENTLY IF NOT EXISTS packs_listed ON packs (project_id, created_at, name) INCLUDE (size, objects) WHERE state = 1;
