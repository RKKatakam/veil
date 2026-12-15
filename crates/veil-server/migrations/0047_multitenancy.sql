-- First-class multitenancy: tenant organizations, membership/roles,
-- project-to-tenant ownership, per-tenant quotas, and per-project storage
-- usage accounting. Compatible with both PostgreSQL and YugabyteDB (no
-- cross-table foreign keys on hot write paths, per migration 0043).

CREATE TABLE IF NOT EXISTS tenants (
    id                  BIGSERIAL PRIMARY KEY,
    slug                TEXT NOT NULL UNIQUE,
    created_by          BIGINT,
    created_at          BIGINT NOT NULL,
    max_projects        BIGINT,
    max_storage_bytes   BIGINT,
    max_rate_per_second INTEGER
);

-- Built-in default tenant (id = 0, never collides with BIGSERIAL >= 1) with
-- unlimited quotas so all existing deployments and projects work unchanged.
INSERT INTO tenants (id, slug, created_at)
VALUES (0, 'default', 0)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS tenant_members (
    tenant_id   BIGINT NOT NULL,
    person_id   BIGINT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'member',
    added_at    BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, person_id)
);

CREATE INDEX IF NOT EXISTS tenant_members_by_person
    ON tenant_members (person_id, tenant_id);

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS project_usage (
    project_id      BIGINT PRIMARY KEY,
    stored_bytes    BIGINT NOT NULL DEFAULT 0,
    object_count    BIGINT NOT NULL DEFAULT 0,
    updated_at      BIGINT NOT NULL DEFAULT 0
);

-- veil: online indexes
CREATE INDEX CONCURRENTLY IF NOT EXISTS projects_by_tenant
    ON projects (tenant_id, id);
