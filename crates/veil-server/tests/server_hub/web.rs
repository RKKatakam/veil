
use std::collections::BTreeMap;

use serde_json::{json, Value};
use veil_core::{
    crypto::Envelope,
    hub::web::WEB_TOKEN_PREFIX,
    object::{EntryKind, Object, Snapshot, Tree, TreeEntry, Visibility},
    ObjectId,
};

use crate::support::*;

struct WebReply {
    status: u16,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl WebReply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn set_cookies(&self) -> &[String] {
        self.headers.get("set-cookie").map(Vec::as_slice).unwrap_or(&[])
    }

    fn title(&self) -> String {
        let t = self.text();
        let Some((_, rest)) = t.split_once("<title>") else {
            return String::new();
        };
        rest.split_once("</title>").map(|(s, _)| s.to_string()).unwrap_or_default()
    }
}

struct WebClient {
    transport: WebTransport,
    origin: String,
    #[allow(dead_code)]
    authority: String,
    cookie: Option<String>,
    csrf: Option<String>,
}

impl WebClient {
    fn new(hub: &TestHub) -> Self {
        Self::at(&hub.authority(), &hub.cert_pem)
    }

    fn at(authority: &str, cert_pem: &str) -> Self {
        Self::over(WebTransport::new(authority, cert_pem), authority)
    }

    fn over(transport: WebTransport, authority: &str) -> Self {
        let origin = format!("https://{authority}");
        Self {
            transport,
            origin,
            authority: authority.to_string(),
            cookie: None,
            csrf: None,
        }
    }

    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> WebReply {
        let cookie = self.cookie.as_ref().map(|c| format!("__Host-veil_session={c}"));
        let mut all = headers.to_vec();
        if let Some(c) = &cookie {
            all.push(("cookie", c));
        }
        let a = self.transport.send(method, path, &all, body);
        WebReply { status: a.status, headers: a.headers, body: a.body }
    }

    fn capture_cookie(&mut self, r: &WebReply) {
        for sc in r.set_cookies() {
            if let Some(rest) = sc.strip_prefix("__Host-veil_session=") {
                let val = rest.split(';').next().unwrap_or("");
                if val.is_empty() || sc.contains("Max-Age=0") {
                    self.cookie = None;
                } else {
                    self.cookie = Some(val.to_string());
                }
            }
        }
    }

    fn get(&self, path: &str) -> WebReply {
        self.send("GET", path, &[("sec-fetch-dest", "document"), ("sec-fetch-mode", "navigate"), ("sec-fetch-site", "same-origin")], None)
    }

    fn get_with(&self, path: &str, extra: &[(&str, &str)]) -> WebReply {
        self.send("GET", path, extra, None)
    }

    fn post_form(&self, path: &str, fields: &[(&str, &str)], include_csrf: bool, origin: Option<&str>, fetch_site: Option<&str>) -> WebReply {
        let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
        if let Some(o) = origin {
            headers.push(("origin", o));
        }
        if let Some(fs) = fetch_site {
            headers.push(("sec-fetch-site", fs));
        }
        let mut pairs: Vec<String> = fields.iter().map(|(k, v)| format!("{}={}", url_enc(k), url_enc(v))).collect();
        if include_csrf {
            if let Some(csrf) = &self.csrf {
                pairs.push(format!("_csrf={}", url_enc(csrf)));
            }
        }
        self.send("POST", path, &headers, Some(pairs.join("&").as_bytes()))
    }

    fn post_json_web(&self, path: &str, body: &Value, csrf: Option<&str>, origin: Option<&str>, fetch_site: Option<&str>) -> WebReply {
        let mut headers = vec![("content-type", "application/json"), ("accept", "application/json")];
        if let Some(o) = origin {
            headers.push(("origin", o));
        }
        if let Some(fs) = fetch_site {
            headers.push(("sec-fetch-site", fs));
        }
        if let Some(tok) = csrf {
            headers.push(("x-veil-csrf", tok));
        }
        self.send("POST", path, &headers, Some(&serde_json::to_vec(body).unwrap()))
    }

    fn sign_in_derived(&mut self, hub: &TestHub, person: &Person) -> Value {
        let api = hub.api();
        let r = api.post_json(Some(&person.token()), "/v1/sessions/web", &json!({ "seconds": 3600 }));
        assert_eq!(r.status, 200, "mint web session failed: {}", String::from_utf8_lossy(&r.body));
        let ws = r.json();
        let web_tok = ws["token"].as_str().expect("web token");
        assert!(web_tok.starts_with(WEB_TOKEN_PREFIX));
        let csrf = ws["csrf"].as_str().expect("csrf").to_string();

        let adopt = self.post_json_web(
            "/web/session",
            &json!({ "token": web_tok }),
            None,
            Some(&self.origin.clone()),
            Some("same-origin"),
        );
        assert_eq!(adopt.status, 200, "adopt web session failed: {}", adopt.text());
        assert_strict_session_cookie(&adopt);
        self.capture_cookie(&adopt);
        self.csrf = Some(csrf);
        ws
    }
}

fn url_enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn assert_strict_session_cookie(r: &WebReply) {
    let cookies = r.set_cookies();
    let sc = cookies
        .iter()
        .find(|c| c.starts_with("__Host-veil_session="))
        .unwrap_or_else(|| panic!("missing __Host-veil_session Set-Cookie: {cookies:?}"));
    let low = sc.to_ascii_lowercase();
    assert!(low.contains("httponly"), "cookie missing HttpOnly: {sc}");
    assert!(low.contains("secure"), "cookie missing Secure: {sc}");
    assert!(low.contains("samesite=strict"), "cookie missing SameSite=Strict: {sc}");
    assert!(low.contains("path=/"), "cookie missing Path=/: {sc}");
}

fn assert_strict_csp_and_headers(r: &WebReply, ctx: &str) {
    let csp = r.header("content-security-policy").unwrap_or_else(|| panic!("missing CSP on {ctx}"));
    assert!(csp.contains("default-src 'none'"), "CSP missing default-src 'none' on {ctx}: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP missing frame-ancestors 'none' on {ctx}: {csp}");
    assert!(csp.contains("base-uri 'none'"), "CSP missing base-uri 'none' on {ctx}: {csp}");
    assert!(csp.contains("form-action 'self'"), "CSP missing form-action 'self' on {ctx}: {csp}");
    assert!(csp.contains("require-trusted-types-for 'script'"), "CSP missing Trusted Types on {ctx}: {csp}");
    assert!(!csp.contains("'unsafe-inline'"), "CSP allows unsafe-inline on {ctx}: {csp}");
    assert!(!csp.contains("'unsafe-eval'"), "CSP allows unsafe-eval on {ctx}: {csp}");
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"), "missing nosniff on {ctx}");
    assert_eq!(r.header("x-frame-options"), Some("DENY"), "missing X-Frame-Options on {ctx}");
    assert_eq!(r.header("referrer-policy"), Some("no-referrer"), "missing Referrer-Policy on {ctx}");
}

fn assert_absent(haystack: &str, forbidden: &[&str], where_: &str) {
    for m in forbidden {
        assert!(!haystack.contains(m), "forbidden marker {m:?} appeared in {where_}:\n{haystack}");
    }
}

fn iso_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn catch_up(hub: &TestHub, project: &str) {
    let h = hub.hub();
    let pid: i64 = hub
        .rt
        .block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(project).fetch_one(&h.db))
        .unwrap();
    hub.rt.block_on(veil_server::derive::catch_up_project(&h, pid)).unwrap();
    hub.rt.block_on(veil_server::search::index::catch_up_project(&h, pid)).unwrap();
}

#[test]
fn guarantee_1_web_shows_exact_api_view_and_hides_private_embargoed_and_other_projects() {
    const PUB_MARK: &str = "PUBLIC_README_MARKER_1001";
    const FIN_MARK: &str = "BILLING_FINANCE_MARKER_2002";
    const OPS_MARK: &str = "OPS_ADMIN_ONLY_MARKER_3003";
    const EMB_MARK: &str = "EMBARGO_VULN_PATCH_MARKER_4004";
    const EMB_MSG: &str = "EMBARGO_COMMIT_TITLE_5005";
    const OTHER_MARK: &str = "OTHER_PROJECT_TOP_SECRET_6006";

    let hub = TestHub::start();
    let alice = hub.person("alice");
    let bob = hub.person("bob");
    let sec = hub.person("sec");
    let mallory = hub.person("mallory");

    let other_proj = unique("secretproj");
    let mdir = mallory.dir("m");
    std::fs::create_dir_all(&mdir).unwrap();
    mallory.ok(&mdir, &["init"]);
    write_files(&mdir, &[("vault.txt", OTHER_MARK)]);
    mallory.ok(&mdir, &["remote", "add", "origin", &hub.url(&other_proj)]);
    mallory.commit_main(&mdir, "mallory vault");
    mallory.ok(&mdir, &["push"]);

    let proj = unique("acmeweb");
    let adir = alice.dir("a");
    std::fs::create_dir_all(&adir).unwrap();
    alice.ok(&adir, &["init"]);
    alice.ok(&adir, &["remote", "add", "origin", &hub.url(&proj)]);
    write_files(&adir, &[("public/readme.md", &format!("# Hello\n{PUB_MARK}\n"))]);
    alice.commit_main(&adir, "initial public");
    alice.ok(&adir, &["push"]);

    alice.ok(&adir, &["group", "create", "finance"]);
    alice.ok(&adir, &["group", "add", "finance", &bob.name, "--confirm", &bob.fingerprint()]);
    alice.ok(&adir, &["group", "create", "security"]);
    alice.ok(&adir, &["group", "add", "security", &sec.name, "--confirm", &sec.fingerprint()]);
    alice.ok(&adir, &["group", "create", "ops_grp"]);

    alice.ok(&adir, &["access", "public/", "public", "security"]);
    alice.ok(&adir, &["access", "billing/", "finance"]);
    write_files(
        &adir,
        &[
            ("billing/invoice.txt", &format!("invoice: {FIN_MARK}\n")),
            ("ops/runbook.txt", &format!("runbook: {OPS_MARK}\n")),
        ],
    );
    alice.commit_main(&adir, "add policy, billing, and ops");
    alice.ok(&adir, &["push"]);

    let fp = alice.project_fingerprint(&adir);
    bob.trust_project(&hub, &proj, &fp);
    sec.trust_project(&hub, &proj, &fp);

    let api = hub.api();
    let main_tip = api.tips(Some(&alice.token()), &proj).unwrap().branches["main"];
    let pub_chg = api.post_json(
        Some(&alice.token()),
        &format!("/v1/projects/{proj}/changes"),
        &json!({
            "base": main_tip,
            "description": "public improvement",
            "edits": [{ "path": "public/feature.txt", "put": { "text": "PUB_PR_CONTENT\n" } }]
        }),
    );
    assert_eq!(pub_chg.status, 200, "{}", String::from_utf8_lossy(&pub_chg.body));
    let pub_snap = pub_chg.json()["snapshot"].as_str().unwrap().to_string();
    let pub_pr_res = api.post_json(
        Some(&alice.token()),
        &format!("/v1/projects/{proj}/prs"),
        &json!({ "head": pub_snap, "onto": "main", "title": "Public feature PR", "body": "Visible to public" }),
    );
    assert_eq!(pub_pr_res.status, 200, "{}", String::from_utf8_lossy(&pub_pr_res.body));
    let pub_pr_id = pub_pr_res.json()["id"].as_str().unwrap().to_string();

    let fin_chg = api.post_json(
        Some(&alice.token()),
        &format!("/v1/projects/{proj}/changes"),
        &json!({
            "base": main_tip,
            "description": "billing adjustment",
            "edits": [{ "path": "billing/q4.txt", "put": { "text": "FIN_PR_ONLY_777\n" } }]
        }),
    );
    assert_eq!(fin_chg.status, 200, "{}", String::from_utf8_lossy(&fin_chg.body));
    let fin_snap = fin_chg.json()["snapshot"].as_str().unwrap().to_string();
    let fin_pr_res = api.post_json(
        Some(&alice.token()),
        &format!("/v1/projects/{proj}/prs"),
        &json!({ "head": fin_snap, "onto": "main", "title": "Confidential Q4 Billing PR", "body": "Finance eyes only" }),
    );
    assert_eq!(fin_pr_res.status, 200, "{}", String::from_utf8_lossy(&fin_pr_res.body));
    let fin_pr_id = fin_pr_res.json()["id"].as_str().unwrap().to_string();

    let sdir = sec.dir("s");
    sec.clone_trusting(&hub.url(&proj), &sdir, &fp);
    write_files(&sdir, &[("public/embargo_patch.rs", &format!("pub const E: &str = \"{EMB_MARK}\";\n"))]);
    sec.ok(&sdir, &["commit", "--no-advance", "-m", EMB_MSG]);
    let until = iso_utc(veil_core::now_millis() + 3_600_000);
    sec.ok(&sdir, &["merge", "@-", "--into", "main", "--embargo-for", "security", "--until", &until, "-m", EMB_MSG]);
    sec.ok(&sdir, &["push"]);

    catch_up(&hub, &proj);

    let anon = WebClient::new(&hub);
    let home = anon.get("/");
    assert_eq!(home.status, 200, "{}", home.text());
    assert_strict_csp_and_headers(&home, "GET /");
    assert_absent(&home.text(), &[&proj, &other_proj, OTHER_MARK, FIN_MARK, OPS_MARK, EMB_MARK], "GET /");

    let about = anon.get("/about");
    assert_eq!(about.status, 200, "{}", about.text());
    assert!(
        about.text().contains("Thanks to okpom, who helped with the idea for Veil."),
        "About page missing okpom credit: {}",
        about.text()
    );

    let anon_overview = anon.get(&format!("/p/{proj}"));
    assert_eq!(anon_overview.status, 200, "{}", anon_overview.text());
    assert!(anon_overview.text().contains("public"));
    assert_absent(
        &anon_overview.text(),
        &["billing", "ops", FIN_MARK, OPS_MARK, EMB_MARK, EMB_MSG, "Confidential Q4 Billing PR", &other_proj],
        "anon overview",
    );

    let anon_file = anon.get(&format!("/p/{proj}/file/public/readme.md"));
    assert_eq!(anon_file.status, 200);
    assert!(anon_file.text().contains(PUB_MARK));

    let anon_blame = anon.get(&format!("/p/{proj}/blame/public/readme.md"));
    assert_eq!(anon_blame.status, 200, "{}", anon_blame.text());
    assert!(anon_blame.text().contains(&alice.name));

    let anon_hist = anon.get(&format!("/p/{proj}/history/public/readme.md"));
    assert_eq!(anon_hist.status, 200);
    assert!(anon_hist.text().contains("initial public"));

    let anon_search = anon.get(&format!("/p/{proj}/search?q={PUB_MARK}"));
    assert_eq!(anon_search.status, 200);
    assert!(anon_search.text().contains("public/readme.md"));
    let anon_secret_search = anon.get(&format!("/p/{proj}/search?q=FINANCE_MARKER"));
    assert_eq!(anon_secret_search.status, 200);
    assert_absent(&anon_secret_search.text(), &["billing", FIN_MARK], "anon search hidden");

    let anon_prs = anon.get(&format!("/p/{proj}/prs"));
    assert_eq!(anon_prs.status, 200);
    assert!(anon_prs.text().contains("Public feature PR"));
    assert_absent(&anon_prs.text(), &["Confidential Q4 Billing PR", &fin_pr_id, "FIN_PR_ONLY_777"], "anon PR list");

    for (bad_url, leak_tokens) in [
        (format!("/p/{proj}/file/billing/invoice.txt"), vec!["billing", "invoice.txt", FIN_MARK]),
        (format!("/p/{proj}/tree/billing"), vec!["billing", "invoice.txt", FIN_MARK]),
        (format!("/p/{proj}/blame/billing/invoice.txt"), vec!["billing", "invoice.txt", FIN_MARK]),
        (format!("/p/{proj}/history/billing/invoice.txt"), vec!["billing", "invoice.txt", FIN_MARK]),
        (format!("/p/{proj}/file/public/embargo_patch.rs"), vec!["embargo_patch", EMB_MARK, EMB_MSG]),
        (format!("/p/{proj}/prs/{fin_pr_id}"), vec![fin_pr_id.as_str(), "Confidential Q4 Billing PR", "FIN_PR_ONLY_777"]),
        (format!("/p/{other_proj}"), vec![other_proj.as_str(), OTHER_MARK]),
        (format!("/p/{other_proj}/file/vault.txt"), vec![other_proj.as_str(), "vault.txt", OTHER_MARK]),
    ] {
        let r = anon.get(&bad_url);
        assert_eq!(r.status, 404, "expected 404 for {bad_url}, got {}: {}", r.status, r.text());
        assert_eq!(r.title(), "Not found — Veil", "error title leaked on {bad_url}");
        assert_strict_csp_and_headers(&r, &bad_url);
        assert_absent(&r.text(), &leak_tokens, &bad_url);
    }

    let mut bob_web = WebClient::new(&hub);
    bob_web.sign_in_derived(&hub, &bob);

    let bob_fin = bob_web.get(&format!("/p/{proj}/file/billing/invoice.txt"));
    assert_eq!(bob_fin.status, 200, "{}", bob_fin.text());
    assert!(bob_fin.text().contains(FIN_MARK));

    let bob_prs = bob_web.get(&format!("/p/{proj}/prs"));
    assert_eq!(bob_prs.status, 200);
    assert!(bob_prs.text().contains("Public feature PR"));
    assert!(bob_prs.text().contains("Confidential Q4 Billing PR"));

    let bob_fin_pr = bob_web.get(&format!("/p/{proj}/prs/{fin_pr_id}"));
    assert_eq!(bob_fin_pr.status, 200);
    assert!(bob_fin_pr.text().contains("FIN_PR_ONLY_777"));

    let bob_admin_page = bob_web.get(&format!("/p/{proj}/admin"));
    assert_eq!(bob_admin_page.status, 200);
    assert!(bob_admin_page.text().contains("finance"));
    assert_absent(&bob_admin_page.text(), &["ops_grp", "security"], "bob groups page");

    for (bad_url, leaks) in [
        (format!("/p/{proj}/file/ops/runbook.txt"), vec!["ops/runbook.txt", OPS_MARK]),
        (format!("/p/{proj}/file/public/embargo_patch.rs"), vec!["embargo_patch", EMB_MARK, EMB_MSG]),
        (format!("/p/{other_proj}"), vec![other_proj.as_str(), OTHER_MARK]),
    ] {
        let r = bob_web.get(&bad_url);
        assert_eq!(r.status, 404, "bob should get 404 on {bad_url}");
        assert_absent(&r.text(), &leaks, &bad_url);
    }

    let hub_b = TestHub::beside(&hub);
    let mut bob_on_b = WebClient::new(&hub_b);
    bob_on_b.cookie = bob_web.cookie.clone();
    bob_on_b.csrf = bob_web.csrf.clone();

    let warm = bob_on_b.get(&format!("/p/{proj}/file/billing/invoice.txt"));
    assert_eq!(warm.status, 200);
    assert!(warm.text().contains(FIN_MARK));

    let mut alice_web = WebClient::new(&hub);
    alice_web.sign_in_derived(&hub, &alice);
    let alice_ops = alice_web.get(&format!("/p/{proj}/file/ops/runbook.txt"));
    assert_eq!(alice_ops.status, 200);
    assert!(alice_ops.text().contains(OPS_MARK));
    let alice_other = alice_web.get(&format!("/p/{other_proj}"));
    assert_eq!(alice_other.status, 404);
    assert_absent(&alice_other.text(), &[&other_proj, OTHER_MARK], "alice on mallory project");

    let origin_a = alice_web.origin.clone();
    let rev = alice_web.post_form(
        &format!("/p/{proj}/admin/groups/finance/members"),
        &[("op", "remove"), ("person", &bob.name)],
        true,
        Some(&origin_a),
        Some("same-origin"),
    );
    assert_eq!(rev.status, 303, "remove member via web failed: {}", rev.text());

    let after_rev = bob_on_b.get(&format!("/p/{proj}/file/billing/invoice.txt"));
    assert_eq!(after_rev.status, 404, "revoked member still read billing on server B: {}", after_rev.text());
    assert_absent(&after_rev.text(), &[FIN_MARK, "invoice.txt"], "bob after revocation on server B");
    let _ = pub_pr_id;
}

#[test]
fn guarantee_2_secrets_never_reach_browser_on_any_route() {
    const SEC_ALPHA: &str = "SECRET_CANARY_ALPHA_991122";
    const SEC_BETA: &str = "SECRET_CANARY_BETA_334455";
    const FORGED_SEC: &str = "FORGED_PUBLIC_SEALED_CANARY_778899";

    let hub = TestHub::start();
    let alice = hub.person("alice");
    let proj = unique("nosecrets");
    let dir = alice.dir("s");
    std::fs::create_dir_all(&dir).unwrap();
    alice.ok(&dir, &["init"]);
    alice.ok(&dir, &["remote", "add", "origin", &hub.url(&proj)]);
    write_files(&dir, &[("public/open.txt", "PLAIN_PUBLIC_OK\n")]);
    alice.commit_main(&dir, "initial open");
    alice.ok(&dir, &["push"]);

    alice.ok(&dir, &["access", "public/", "public"]);
    write_files(
        &dir,
        &[
            ("public/secrets/.env", &format!("API_KEY={SEC_BETA}\n")),
            ("private_sec/.env", &format!("DB_PASS={SEC_ALPHA}\n")),
        ],
    );
    alice.commit_main(&dir, "commit sealed secrets");
    alice.ok(&dir, &["push"]);

    write_files(&dir, &[("public/secrets/.env", &format!("API_KEY={SEC_BETA}_V2\n"))]);
    alice.ok(&dir, &["commit", "--no-advance", "-m", "rotate sealed secret"]);
    alice.ok(&dir, &["tag", "set", "sec-branch", "-r", "@-"]);
    alice.ok(&dir, &["push"]);

    let api = hub.api();
    let main_tip = api.tips(Some(&alice.token()), &proj).unwrap().branches["main"];

    let pr_res = api.post_json(
        Some(&alice.token()),
        &format!("/v1/projects/{proj}/prs"),
        &json!({ "head": "sec-branch", "onto": "main", "title": "PR with sealed object", "body": "check diff" }),
    );
    assert_eq!(pr_res.status, 200, "{}", String::from_utf8_lossy(&pr_res.body));
    let pr_id = pr_res.json()["id"].as_str().unwrap().to_string();

    let env = Envelope::seal_deterministic(&[42u8; 32], "forged#0102030405060708", FORGED_SEC.as_bytes()).unwrap();
    let raw_sealed = Object::Sealed(env).encode();
    let sealed_id = ObjectId::hash(&raw_sealed);
    let cipher_marker = hex::encode(&raw_sealed[raw_sealed.len().saturating_sub(16)..]);

    let local_repo = veil_core::Repo::open(std::sync::Arc::new(veil_core::DiskBackend::new(&dir)), None, "test").unwrap();
    let local_main = local_repo.view().tags["main"].target;
    let tip_snap = local_repo.snapshot(&local_main).unwrap();
    let root_tree = local_repo.store().tree(&tip_snap.tree).unwrap();
    let pub_entry = root_tree.entries.iter().find(|e| e.name == "public").unwrap().clone();
    let mut pub_tree = (*local_repo.store().tree(&pub_entry.id).unwrap()).clone();
    pub_tree.entries.push(TreeEntry {
        name: "forged.txt".into(),
        kind: EntryKind::File,
        id: sealed_id,
        size: FORGED_SEC.len() as u64,
        executable: false,
        visibility: Visibility::Public,
    });
    pub_tree.entries.sort_by(|a, b| a.name.cmp(&b.name));
    let raw_pub_tree = Object::Tree(pub_tree).encode();
    let new_pub_id = ObjectId::hash(&raw_pub_tree);

    let mut new_root_entries = root_tree.entries.clone();
    for e in &mut new_root_entries {
        if e.name == "public" {
            e.id = new_pub_id;
        }
    }
    let raw_root_tree = Object::Tree(Tree { entries: new_root_entries }).encode();
    let new_root_id = ObjectId::hash(&raw_root_tree);

    let mut forged_snap = Snapshot::root(new_root_id);
    forged_snap.parents = vec![main_tip];
    forged_snap.author = alice.name.clone();
    forged_snap.description = veil_core::object::Text::Plain("forged public entry to sealed blob".into());
    forged_snap.timestamp = veil_core::now_millis();
    forged_snap.sign(&hub.hub().identity);
    let raw_forged_snap = Object::Snapshot(forged_snap).encode();
    let forged_snap_id = ObjectId::hash(&raw_forged_snap);

    let h = hub.hub();
    hub.rt.block_on(async {
        let pid: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE name = $1")
            .bind(&proj)
            .fetch_one(&h.db)
            .await
            .unwrap();
        let aid: i64 = sqlx::query_scalar("SELECT id FROM people WHERE name = $1")
            .bind(&alice.name)
            .fetch_one(&h.db)
            .await
            .unwrap();
        for (oid, raw) in [
            (sealed_id, raw_sealed.clone()),
            (new_pub_id, raw_pub_tree),
            (new_root_id, raw_root_tree),
            (forged_snap_id, raw_forged_snap),
        ] {
            h.objects.put(pid, &oid, bytes::Bytes::from(raw)).await.unwrap();
        }
        sqlx::query("INSERT INTO snapshots (project_id, id, author) VALUES ($1, $2, $3)")
            .bind(pid)
            .bind(forged_snap_id.hex())
            .bind(aid)
            .execute(&h.db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO branches (project_id, name, target) VALUES ($1, 'forged-branch', $2)")
            .bind(pid)
            .bind(forged_snap_id.hex())
            .execute(&h.db)
            .await
            .unwrap();
    });

    catch_up(&hub, &proj);

    let cli_q = api.get(Some(&alice.token()), &format!("/v1/projects/{proj}/q/file?path=private_sec/.env"));
    assert_eq!(cli_q.status, 200);

    let mut web = WebClient::new(&hub);
    let ws = web.sign_in_derived(&hub, &alice);
    let web_tok = ws["token"].as_str().unwrap().to_string();

    let forbidden = [SEC_ALPHA, SEC_BETA, FORGED_SEC, "veil:seal", "veil:siv2", &cipher_marker];
    let check_no_bytes = |r: &WebReply, label: &str| {
        assert_absent(&r.text(), &forbidden, label);
        for vals in r.headers.values() {
            for v in vals {
                assert_absent(v, &forbidden, &format!("{label} header"));
            }
        }
        assert!(
            !r.body.windows(10).any(|w| w == b"veil:seal\n" || w == b"veil:siv2\n"),
            "raw sealed header leaked on {label}"
        );
    };

    for tree_path in [format!("/p/{proj}/tree/private_sec"), format!("/p/{proj}/tree/public/secrets")] {
        let r = web.get(&tree_path);
        assert_eq!(r.status, 200, "{}", r.text());
        assert!(r.text().contains(".env"));
        assert!(r.text().to_ascii_lowercase().contains("sealed"), "missing sealed badge on {tree_path}: {}", r.text());
        check_no_bytes(&r, &tree_path);
    }

    for file_url in [
        format!("/p/{proj}/file/private_sec/.env"),
        format!("/p/{proj}/file/public/secrets/.env"),
        format!("/p/{proj}/file/public/forged.txt?rev=forged-branch"),
    ] {
        let r = web.get(&file_url);
        assert_eq!(r.status, 200, "{}", r.text());
        assert!(r.text().contains("open with vl"), "missing 'open with vl' on {file_url}: {}", r.text());
        check_no_bytes(&r, &file_url);
    }

    for q_path in [
        format!("/v1/projects/{proj}/q/file?path=private_sec/.env"),
        format!("/v1/projects/{proj}/q/file?path=public/secrets/.env"),
        format!("/v1/projects/{proj}/q/file?path=public/forged.txt&rev=forged-branch"),
    ] {
        let r_cookie = web.get(&q_path);
        assert_eq!(r_cookie.status, 403, "cookie q/file must refuse {q_path}: {}", r_cookie.text());
        assert_eq!(r_cookie.json()["code"], "sealed_file");
        check_no_bytes(&r_cookie, &q_path);

        let r_bearer = api.get(Some(&web_tok), &q_path);
        assert_eq!(r_bearer.status, 403);
        assert_eq!(r_bearer.json()["code"], "sealed_file");

        let dev_auth = format!("Bearer {}", alice.token());
        let r_browser_hdr = api.get_with(&q_path, &[("authorization", &dev_auth), ("sec-fetch-dest", "empty")]);
        assert_eq!(r_browser_hdr.status, 403);
        assert_eq!(r_browser_hdr.json()["code"], "sealed_file");
    }

    let plain_q = web.get(&format!("/v1/projects/{proj}/q/file?path=public/open.txt"));
    assert_eq!(plain_q.status, 200);
    assert_eq!(plain_q.text(), "PLAIN_PUBLIC_OK\n");

    let commit_page = web.get(&format!("/p/{proj}/commit/forged-branch"));
    assert_eq!(commit_page.status, 200);
    check_no_bytes(&commit_page, "commit page");

    let pr_page = web.get(&format!("/p/{proj}/prs/{pr_id}"));
    assert_eq!(pr_page.status, 200);
    check_no_bytes(&pr_page, "PR page");

    let blame_sec = web.get(&format!("/p/{proj}/blame/private_sec/.env"));
    assert_eq!(blame_sec.status, 400);
    check_no_bytes(&blame_sec, "blame sealed");

    for mode in ["search", "grep"] {
        let s = web.get(&format!("/p/{proj}/search?mode={mode}&q=SECRET_CANARY"));
        assert_eq!(s.status, 200);
        check_no_bytes(&s, &format!("search {mode}"));
    }

    let web_tips = web.get(&format!("/v1/projects/{proj}/tips"));
    assert_eq!(web_tips.status, 200);
    assert!(
        web_tips.json()["grants"].as_object().is_none_or(|m| m.is_empty()),
        "web tips must omit read grants: {}",
        web_tips.text()
    );

    for get_secret_route in [
        format!("/v1/projects/{proj}/rings"),
        format!("/v1/projects/{proj}/rings/priv_sec"),
        format!("/v1/projects/{proj}/keys/pending"),
        format!("/v1/projects/{proj}/shares"),
    ] {
        let r1 = web.get(&get_secret_route);
        assert_eq!(r1.status, 403, "{get_secret_route} must refuse cookie web session");
        assert_eq!(r1.json()["code"], "web_session");

        let r2 = api.get(Some(&web_tok), &get_secret_route);
        assert_eq!(r2.status, 403, "{get_secret_route} must refuse Bearer web- token");
        assert_eq!(r2.json()["code"], "web_session");
    }

    let csrf = web.csrf.clone().unwrap();
    let orig = web.origin.clone();
    for (post_secret_route, payload) in [
        (format!("/v1/projects/{proj}/fetch"), json!({ "snapshot": main_tip.hex(), "objects": [] })),
        (format!("/v1/projects/{proj}/history"), json!({ "tips": [main_tip.hex()], "stop": [] })),
    ] {
        let r1 = web.post_json_web(&post_secret_route, &payload, Some(&csrf), Some(&orig), Some("same-origin"));
        assert_eq!(r1.status, 403, "{post_secret_route} must refuse web session");
        assert_eq!(r1.json()["code"], "web_session");

        let r2 = api.post_json(Some(&web_tok), &post_secret_route, &payload);
        assert_eq!(r2.status, 403, "{post_secret_route} must refuse Bearer web- token");
        assert_eq!(r2.json()["code"], "web_session");
    }

    let cli_tips = api.get(Some(&alice.token()), &format!("/v1/projects/{proj}/tips")).json();
    let stolen_grant = cli_tips["grants"]["forged-branch"].as_str().unwrap_or("");
    let obj_get = web.get_with(
        &format!("/v1/objects/{proj}/{}", sealed_id.hex()),
        &[("veil-grant", stolen_grant), ("sec-fetch-mode", "cors")],
    );
    assert_eq!(obj_get.status, 403, "browser request to /v1/objects must be refused: {}", obj_get.text());
    assert_eq!(obj_get.json()["code"], "web_session");

    let obj_batch = web.post_json_web(
        &format!("/v1/objects/{proj}:batch"),
        &json!({ "grant": stolen_grant, "wants": [], "skip": [] }),
        None,
        Some(&orig),
        Some("same-origin"),
    );
    assert_eq!(obj_batch.status, 403);
    assert_eq!(obj_batch.json()["code"], "web_session");
}
