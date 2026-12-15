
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

    let r = api.get(Some(&outsider.token()), &format!("/v1/tenants/{slug}"));
    assert_eq!(r.status, 404);
    let r = api.get(Some(&outsider.token()), &format!("/v1/tenants/{slug}/usage"));
    assert_eq!(r.status, 404);
    let r = api.post(Some(&outsider.token()), &format!("/v1/projects/{}?tenant={slug}", unique("p")), b"", false);
    assert_eq!(r.status, 404);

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
    // Sole tenant admin cannot demote themselves and strand the tenant with zero admins.
    assert_eq!(
        api.post_json(
            Some(&owner.token()),
            &format!("/v1/tenants/{slug}/members"),
            &json!({ "person": owner.name, "role": "member" }),
        )
        .status,
        400
    );

    let p1 = unique("tp1");
    let r1 = api.post(Some(&owner.token()), &format!("/v1/projects/{p1}?tenant={slug}"), b"", false);
    assert_eq!(r1.status, 200, "first project: {}", String::from_utf8_lossy(&r1.body));

    let p2 = unique("tp2");
    let r2 = api.post(Some(&owner.token()), &format!("/v1/projects/{p2}?tenant={slug}"), b"", false);
    assert_eq!(r2.status, 403, "second project should hit quota: {}", String::from_utf8_lossy(&r2.body));
    assert!(String::from_utf8_lossy(&r2.body).contains("quota_exceeded"));

    // Upload a valid framed incompressible blob (>128 bytes) to verify exact post-decode storage quota enforcement.
    let payload: Vec<u8> = (0..512u32).map(|i| ((i.wrapping_mul(2654435761) >> 24) as u8) ^ (i as u8)).collect();
    let blob_raw = veil_core::object::Object::Blob(payload).encode();
    let blob_id = veil_core::ObjectId::hash(&blob_raw);
    let up_denied = api.upload(&owner.token(), &p1, &[(blob_id, blob_raw.clone())]);
    assert_eq!(up_denied.status, 413, "storage quota should reject: {}", String::from_utf8_lossy(&up_denied.body));
    assert!(String::from_utf8_lossy(&up_denied.body).contains("quota_exceeded"));

    // Verify per-tenant rate limit (max_rate_per_second = 2) triggers 429 under burst.
    let mut saw_429 = false;
    for _ in 0..25 {
        if api.get(Some(&owner.token()), &format!("/v1/projects/{p1}/tips")).status == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "tenant rate limit (2 rps) should trigger 429");

    let raised = api.put_json(
        Some(&owner.token()),
        &format!("/v1/tenants/{slug}/quotas"),
        &json!({ "max_projects": 2, "max_storage_bytes": 1048576, "max_rate_per_second": 500 }),
    );
    assert_eq!(raised.status, 200, "raise quotas: {}", String::from_utf8_lossy(&raised.body));
    let r2_ok = api.post(Some(&owner.token()), &format!("/v1/projects/{p2}?tenant={slug}"), b"", false);
    assert_eq!(r2_ok.status, 200, "second project after raise: {}", String::from_utf8_lossy(&r2_ok.body));

    // Uploading duplicate frames in one request deduplicates storage accounting to 1 object.
    let up_ok = api.upload(&owner.token(), &p1, &[(blob_id, blob_raw.clone()), (blob_id, blob_raw)]);
    assert_eq!(up_ok.status, 200, "upload after raise: {}", String::from_utf8_lossy(&up_ok.body));

    let usage = api.get(Some(&owner.token()), &format!("/v1/tenants/{slug}/usage"));
    assert_eq!(usage.status, 200, "usage: {}", String::from_utf8_lossy(&usage.body));
    let u: serde_json::Value = serde_json::from_slice(&usage.body).unwrap();
    assert_eq!(u["projects"], 2);
    assert_eq!(u["object_count"], 1);
    assert!(u["stored_bytes"].as_i64().unwrap_or(0) >= 512);
}
