//! First-class multitenancy integration tests: tenant creation, zero-oracle
//! visibility isolation, per-tenant project/storage/rate quotas, and usage
//! accounting.

use serde_json::json;

use crate::support::*;

#[test]
fn tenant_isolation_and_quotas_enforce_limits_without_leaking_existence() {
    let hub = TestHub::start();
    let api = hub.api();
    let owner = hub.person("towner");
    let outsider = hub.person("toutsider");
    let member = hub.person("tmember");
    let slug = unique("acme");

    // Create a tenant with max_projects = 1 and tight storage quota.
    let created = api.post_json(
        Some(&owner.token()),
        "/v1/tenants",
        &json!({
            "slug": slug,
            "max_projects": 1,
            "max_storage_bytes": 128,
            "max_rate_per_second": 2
        }),
    );
    assert_eq!(created.status, 200, "create tenant: {}", String::from_utf8_lossy(&created.body));
    let info: serde_json::Value = serde_json::from_slice(&created.body).unwrap();
    assert_eq!(info["slug"], slug);
    assert_eq!(info["quotas"]["max_projects"], 1);

    // Non-members get 404 (no existence oracle) on get, usage, quotas, and creating projects under it.
    let r = api.get(Some(&outsider.token()), &format!("/v1/tenants/{slug}"));
    assert_eq!(r.status, 404);
    let r = api.get(Some(&outsider.token()), &format!("/v1/tenants/{slug}/usage"));
    assert_eq!(r.status, 404);
    let r = api.post(Some(&outsider.token()), &format!("/v1/projects/{}?tenant={slug}", unique("p")), b"", false);
    assert_eq!(r.status, 404);

    // Add a regular member: can view tenant & usage, cannot change quotas.
    let added = api.post_json(
        Some(&owner.token()),
        &format!("/v1/tenants/{slug}/members"),
        &json!({ "person": member.name, "role": "member" }),
    );
    assert_eq!(added.status, 200, "add member: {}", String::from_utf8_lossy(&added.body));
    assert_eq!(api.get(Some(&member.token()), &format!("/v1/tenants/{slug}")).status, 200);
    assert_eq!(
        api.put_json(Some(&member.token()), &format!("/v1/tenants/{slug}/quotas"), &json!({ "max_projects": 10 })).status,
        403
    );

    // First project in tenant succeeds; second hits max_projects = 1 (403 quota_exceeded).
    let p1 = unique("tp1");
    let r1 = api.post(Some(&owner.token()), &format!("/v1/projects/{p1}?tenant={slug}"), b"", false);
    assert_eq!(r1.status, 200, "first project: {}", String::from_utf8_lossy(&r1.body));

    let p2 = unique("tp2");
    let r2 = api.post(Some(&owner.token()), &format!("/v1/projects/{p2}?tenant={slug}"), b"", false);
    assert_eq!(r2.status, 403, "second project should hit quota: {}", String::from_utf8_lossy(&r2.body));
    assert!(String::from_utf8_lossy(&r2.body).contains("quota_exceeded"));

    // Upload exceeding max_storage_bytes = 128 is rejected with 413 quota_exceeded.
    let big = vec![0u8; 512];
    let up_denied = api.post(Some(&owner.token()), &format!("/v1/projects/{p1}/objects"), &big, false);
    assert_eq!(up_denied.status, 413, "storage quota should reject: {}", String::from_utf8_lossy(&up_denied.body));
    assert!(String::from_utf8_lossy(&up_denied.body).contains("quota_exceeded"));

    // Tenant admin raises quotas; now second project succeeds and usage reflects both.
    let raised = api.put_json(
        Some(&owner.token()),
        &format!("/v1/tenants/{slug}/quotas"),
        &json!({ "max_projects": 2, "max_storage_bytes": 1048576, "max_rate_per_second": 500 }),
    );
    assert_eq!(raised.status, 200, "raise quotas: {}", String::from_utf8_lossy(&raised.body));
    let r2_ok = api.post(Some(&owner.token()), &format!("/v1/projects/{p2}?tenant={slug}"), b"", false);
    assert_eq!(r2_ok.status, 200, "second project after raise: {}", String::from_utf8_lossy(&r2_ok.body));

    let usage = api.get(Some(&owner.token()), &format!("/v1/tenants/{slug}/usage"));
    assert_eq!(usage.status, 200, "usage: {}", String::from_utf8_lossy(&usage.body));
    let u: serde_json::Value = serde_json::from_slice(&usage.body).unwrap();
    assert_eq!(u["projects"], 2);
}
