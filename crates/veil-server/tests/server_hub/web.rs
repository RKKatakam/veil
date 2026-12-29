
use serde_json::{json, Value};
use veil_core::{
    crypto::Envelope,
    hub::web::WEB_TOKEN_PREFIX,
    object::{EntryKind, Object, Snapshot, Tree, TreeEntry, Visibility},
    ObjectId,
};

use crate::{embargo::{iso_utc, update_indexes}, support::*};

impl WebAnswer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("web JSON response")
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
    cookie: Option<String>,
    csrf: Option<String>,
}

impl WebClient {
    fn new(hub: &TestHub) -> Self {
        let authority = hub.authority();
        Self {
            transport: WebTransport::new(&authority, &hub.cert_pem),
            origin: format!("https://{authority}"),
            cookie: None,
            csrf: None,
        }
    }

    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> WebAnswer {
        let cookie = self.cookie.as_ref().map(|c| format!("__Host-veil_session={c}"));
        let mut all = headers.to_vec();
        if let Some(c) = &cookie {
            all.push(("cookie", c));
        }
        self.transport.send(method, path, &all, body)
    }

    fn capture_cookie(&mut self, r: &WebAnswer) {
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

    fn get(&self, path: &str) -> WebAnswer {
        self.send("GET", path, &[("sec-fetch-dest", "document"), ("sec-fetch-mode", "navigate"), ("sec-fetch-site", "same-origin")], None)
    }

    fn get_with(&self, path: &str, extra: &[(&str, &str)]) -> WebAnswer {
        self.send("GET", path, extra, None)
    }

    fn post_form(&self, path: &str, fields: &[(&str, &str)]) -> WebAnswer {
        let headers = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", self.origin.as_str()),
            ("sec-fetch-site", "same-origin"),
        ];
        let mut pairs: Vec<String> = fields.iter().map(|(k, v)| format!("{}={}", url_enc(k), url_enc(v))).collect();
        pairs.push(format!("_csrf={}", url_enc(self.csrf.as_deref().expect("signed-in form"))));
        self.send("POST", path, &headers, Some(pairs.join("&").as_bytes()))
    }

    fn post_json_web(&self, path: &str, body: &Value, csrf: Option<&str>) -> WebAnswer {
        let mut headers = vec![
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("origin", self.origin.as_str()),
            ("sec-fetch-site", "same-origin"),
        ];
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

        let adopt = self.post_json_web("/web/session", &json!({ "token": web_tok }), None);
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

fn assert_strict_session_cookie(r: &WebAnswer) {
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

fn assert_strict_csp_and_headers(r: &WebAnswer, ctx: &str) {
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
    mallory.push_project(&hub, &other_proj, "vault.txt", OTHER_MARK, "mallory vault");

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
    assert!(pub_pr_res.json()["id"].as_str().is_some_and(|id| !id.is_empty()));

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

    update_indexes(&hub, &proj);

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

    let rev = alice_web.post_form(
        &format!("/p/{proj}/admin/groups/finance/members"),
        &[("op", "remove"), ("person", &bob.name)],
    );
    assert_eq!(rev.status, 303, "remove member via web failed: {}", rev.text());

    let after_rev = bob_on_b.get(&format!("/p/{proj}/file/billing/invoice.txt"));
    assert_eq!(after_rev.status, 404, "revoked member still read billing on server B: {}", after_rev.text());
    assert_absent(&after_rev.text(), &[FIN_MARK, "invoice.txt"], "bob after revocation on server B");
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
    let tag = std::str::from_utf8(raw_sealed.split(|b| *b == b'\n').next().unwrap()).unwrap();
    let cipher = &raw_sealed[raw_sealed.len() - 16..];
    let cipher_marker = hex::encode(cipher);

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

    update_indexes(&hub, &proj);

    let cli_q = api.get(Some(&alice.token()), &format!("/v1/projects/{proj}/q/file?path=private_sec/.env"));
    assert_eq!(cli_q.status, 200);

    let mut web = WebClient::new(&hub);
    let ws = web.sign_in_derived(&hub, &alice);
    let web_tok = ws["token"].as_str().unwrap().to_string();

    let forbidden = [SEC_ALPHA, SEC_BETA, FORGED_SEC, "veil:seal", "veil:siv2", tag, &cipher_marker];
    let leaks = |body: &[u8]| {
        body.windows(cipher.len()).any(|w| w == cipher)
            || forbidden.iter().any(|m| body.windows(m.len()).any(|w| w == m.as_bytes()))
    };
    assert!(leaks(&raw_sealed) && leaks(tag.as_bytes()) && leaks(cipher) && leaks(cipher_marker.as_bytes()));
    let check_no_bytes = |r: &WebAnswer, label: &str| {
        assert!(!leaks(&r.body), "secret or sealed bytes leaked on {label}");
        for v in r.headers.values().flatten() {
            assert!(!leaks(v.as_bytes()), "secret or sealed bytes leaked in a {label} header");
        }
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
        assert!(!leaks(&r_bearer.body), "sealed bytes in r_bearer on {q_path}");

        let dev_auth = format!("Bearer {}", alice.token());
        let r_browser_hdr = api.get_with(&q_path, &[("authorization", &dev_auth), ("sec-fetch-dest", "empty")]);
        assert_eq!(r_browser_hdr.status, 403);
        assert_eq!(r_browser_hdr.json()["code"], "sealed_file");
        assert!(!leaks(&r_browser_hdr.body), "sealed bytes in r_browser_hdr on {q_path}");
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
    let tips: veil_core::hub::wire::Tips = serde_json::from_slice(&web_tips.body).unwrap();
    assert_eq!(tips.branches["forged-branch"], forged_snap_id);
    assert!(tips.grants.is_empty(), "web tips must omit read grants");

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
    for (post_secret_route, payload) in [
        (format!("/v1/projects/{proj}/fetch"), json!({ "snapshot": main_tip.hex(), "objects": [] })),
        (format!("/v1/projects/{proj}/history"), json!({ "tips": [main_tip.hex()], "stop": [] })),
    ] {
        let r1 = web.post_json_web(&post_secret_route, &payload, Some(&csrf));
        assert_eq!(r1.status, 403, "{post_secret_route} must refuse web session");
        assert_eq!(r1.json()["code"], "web_session");

        let r2 = api.post_json(Some(&web_tok), &post_secret_route, &payload);
        assert_eq!(r2.status, 403, "{post_secret_route} must refuse Bearer web- token");
        assert_eq!(r2.json()["code"], "web_session");
    }

    let cli_tips = api.tips(Some(&alice.token()), &proj).unwrap();
    let token = &cli_tips.grants["forged-branch"];
    let grant = veil_core::hub::grant::Grant::verify(token, cli_tips.grant_key.as_deref().unwrap()).unwrap();
    assert_eq!(grant.body.root, new_root_id);
    let ts = veil_core::now_millis();
    let sig = veil_core::hub::grant::sign_request(&alice.identity(), &grant, ts, &[sealed_id]);
    let chain = format!("{},{}", new_root_id.hex(), new_pub_id.hex());
    let signature = format!("{ts}.{sig}");
    let get = format!("/v1/objects/{proj}/{}", sealed_id.hex());
    let headers = [("veil-grant", token.as_str()), ("veil-chain", chain.as_str()), ("veil-signature", signature.as_str())];
    let device = api.get_with(&get, &headers);
    assert_eq!(device.status, 200, "{device:?}");
    assert_eq!(device.body, raw_sealed);
    let batch = format!("/v1/objects/{proj}:batch");
    let body = json!({
        "grant": token, "ts": ts, "signature": sig,
        "wants": [{"chain": [new_root_id, new_pub_id], "id": sealed_id}]
    });
    assert_eq!(api.post_json(None, &batch, &body).frames(), vec![(sealed_id, raw_sealed.clone())]);

    // Check both valid device requests and refusal before parsing incomplete requests.
    let mut browser = headers.to_vec();
    browser.push(("sec-fetch-mode", "cors"));
    for r in [
        web.get_with(&get, &browser),
        web.post_json_web(&batch, &body, None),
        web.get_with(&get, &[("veil-grant", token), ("sec-fetch-mode", "cors")]),
        web.post_json_web(&batch, &json!({"grant": token, "wants": [], "skip": []}), None),
    ] {
        assert_eq!(r.status, 403, "{}", r.text());
        assert_eq!(r.json()["code"], "web_session");
        check_no_bytes(&r, "browser object request");
    }
}

#[test]
fn web_search_and_reviews_stay_on_the_selected_revision() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let api = hub.api();
    let mut web = WebClient::new(&hub);
    web.sign_in_derived(&hub, &p.dev);
    let push_feature = |message: &str| {
        p.admin.ok(&p.dir, &["commit", "-m", message]);
        p.admin.ok(&p.dir, &["tag", "set", "feature", "-r", "@-", "--force"]);
        p.admin.ok(&p.dir, &["push", "-t", "feature"]);
    };
    p.admin.ok(&p.dir, &["new", "main"]);
    write_files(&p.dir, &[("src/feature.txt", "firstrevision\n"), ("src/retiredname.txt", "retired\n")]);
    push_feature("first patch");
    let prs = format!("/v1/projects/{}/prs", p.name);
    let created = api.post_json(Some(&p.admin.token()), &prs, &json!({"head": "feature", "onto": "main", "title": "Feature"}));
    assert_eq!(created.status, 200, "{created:?}");
    let first = created.json();
    let id = first["id"].as_str().unwrap();
    let pr = format!("/p/{}/prs/{id}", p.name);
    let first_patch = first["patch"].as_str().unwrap();

    p.admin.ok(&p.dir, &["new", "feature"]);
    std::fs::remove_file(p.dir.join("src/retiredname.txt")).unwrap();
    let long = format!("clippedline {}\n", "long ".repeat(150));
    write_files(&p.dir, &[("src/feature.txt", "secondrevision\n"), ("src/long.txt", &long)]);
    push_feature("second patch");
    let revision = api.post_json(Some(&p.admin.token()), &format!("{prs}/{id}/revisions"), &json!({"head": "feature"}));
    assert_eq!(revision.status, 200, "{revision:?}");
    let second = revision.json();
    let patch = second["patch"].as_str().unwrap();
    assert_ne!(first_patch, patch);
    update_indexes(&hub, &p.name);

    let old = web.get(&format!("{pr}?revision=1"));
    assert_eq!(old.status, 200, "{}", old.text());
    assert!(old.text().contains("Revision 1 of 2") && old.text().contains("firstrevision"));
    assert_absent(&old.text(), &["secondrevision", "/reviews", "/land", "name=\"patch\""], "historical revision");
    let current = web.get(&pr);
    assert_eq!(current.status, 200, "{}", current.text());
    let html = current.text();
    assert!(html.contains("Revision 2 of 2") && html.contains("secondrevision"), "{html}");
    assert!(!html.contains("firstrevision"));
    let action = format!("{pr}/reviews");
    assert!(html.contains(&format!("action=\"{action}\"")));
    assert!(html.contains(&format!("name=\"patch\" value=\"{patch}\"")));
    assert_eq!(web.post_form(&action, &[("patch", first_patch), ("verdict", "approve")]).status, 409);
    let reviewed = web.post_form(&action, &[("patch", patch), ("verdict", "approve")]);
    assert_eq!(reviewed.status, 303, "{}", reviewed.text());
    let after = api.get(Some(&p.dev.token()), &format!("{prs}/{id}"));
    assert_eq!(after.status, 200);
    assert!(after.json()["review"]["reviews"].as_array().unwrap().iter()
        .any(|r| r["by"] == p.dev.name && r["verdict"] == "approve" && r["current"] == true));

    let feature = api.tips(Some(&p.dev.token()), &p.name).unwrap().branches["feature"];
    let search = |mode: &str, q: &str| {
        let page = web.get(&format!("/p/{}/search?rev=feature&mode={mode}&q={q}", p.name));
        assert_eq!(page.status, 200, "{}", page.text());
        let html = page.text();
        assert!(html.contains("name=\"rev\" value=\"feature\""), "{html}");
        html
    };
    for mode in ["search", "grep"] {
        let html = search(mode, "secondrevision");
        let link = html.split("href=\"").filter_map(|s| s.split_once('"').map(|(href, _)| href))
            .find(|href| href.contains("/file/src/feature.txt")).expect("branch-only result link");
        assert_eq!(link, format!("/p/{}/file/src/feature.txt?rev={}", p.name, feature.hex()));
        let file = web.get(link);
        assert_eq!(file.status, 200, "{}", file.text());
        assert!(file.text().contains("secondrevision"));
    }
    let names = search("path", "retiredname");
    assert!(names.contains("src/retiredname.txt") && names.contains("historical name"), "{names}");
    assert!(!names.contains("/file/src/retiredname.txt"));
    let clipped = search("grep", "clippedline");
    assert!(clipped.contains("src/long.txt") && clipped.contains("Search incomplete"), "{clipped}");
}

#[test]
fn concurrent_passkey_starts_share_the_last_pending_slot() {
    let hub = TestHub::start_own();
    let one = WebClient::new(&hub);
    let two = WebClient::new(&hub);
    let begin = |web: &WebClient| web.post_json_web("/web/passkey/login/begin", &json!({}), None);
    for _ in 0..31 {
        let r = begin(&one);
        assert_eq!(r.status, 200, "{}", r.text());
        assert!(r.json()["challenge"].as_str().is_some_and(|value| !value.is_empty()));
    }
    let start = std::sync::Barrier::new(2);
    let attempt = |web: &WebClient| {
        start.wait();
        begin(web)
    };
    let mut results = std::thread::scope(|s| {
        let other = s.spawn(|| attempt(&two));
        [attempt(&one), other.join().unwrap()]
    });
    results.sort_by_key(|r| r.status);
    assert_eq!(
        [results[0].status, results[1].status], [200, 429],
        "concurrent sign-in responses: {} and {}", results[0].text(), results[1].text()
    );
    assert!(results[0].json()["challenge"].is_string());
    assert_eq!(results[1].json()["code"], "rate_limited");
    assert!(results[1].json()["message"].as_str().unwrap().contains("too many sign-ins"));
    let pending: i64 = hub.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_challenges WHERE kind = 'login'").fetch_one(&hub.hub().db),
    ).unwrap();
    assert_eq!(pending, 32);
}

// A virtual ES256 authenticator. The credential id and device are fresh per test.
fn attestation(key: &rcgen::KeyPair, credential: &[u8], rp_hash: &[u8]) -> Vec<u8> {
    let mut auth = rp_hash.to_vec();
    auth.push(0x45); // Present, verified, attested credential data.
    auth.extend_from_slice(&1u32.to_be_bytes());
    auth.extend_from_slice(&[0; 16]); // AAGUID
    auth.extend_from_slice(&(credential.len() as u16).to_be_bytes());
    auth.extend_from_slice(credential);
    // COSE key {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}.
    let point = key.public_key_raw();
    assert_eq!((point.len(), point[0]), (65, 4));
    auth.extend_from_slice(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
    auth.extend_from_slice(&point[1..33]);
    auth.extend_from_slice(&[0x22, 0x58, 32]);
    auth.extend_from_slice(&point[33..]);
    let mut cbor = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
    cbor.push(auth.len().try_into().unwrap());
    cbor.extend(auth);
    cbor
}

#[test]
fn passkey_sign_in_and_project_opt_in_gate_secret_opening() {
    use rcgen::SigningKey as _;
    use veil_core::hub::{web::{b64url_encode, seal_new_browser_device, sha256}, web_secrets::open_secret_in_worker};

    let hub = TestHub::start();
    let owner = hub.person("owner");
    let project = unique("passkey");
    let secret = "DEMO=browser-secret-8101\n";
    let dir = owner.push_project(&hub, &project, ".env", secret, "a sealed file");
    let mut web = WebClient::new(&hub);
    let login = "/web/passkey/login/begin";
    let named = json!({"person": owner.name});
    assert_eq!(web.post_json_web(login, &named, None).status, 401);
    let code: Value = serde_json::from_str(&owner.ok(&dir, &["web", "--json"])).unwrap();
    let begin = web.post_json_web("/web/passkey/register/begin", &json!({"code": code["code"]}), None);
    assert_eq!(begin.status, 200, "{}", begin.text());
    let registration = begin.json();
    assert_eq!(registration["person"], owner.name);
    let rp_hash = sha256(b"127.0.0.1");
    assert_eq!(registration["rp_id"], "127.0.0.1");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let credential = veil_core::crypto::random_bytes::<16>();
    let cid = b64url_encode(&credential);
    let prf = veil_core::crypto::random_bytes::<32>();
    let bundle = seal_new_browser_device(&owner.name, &cid, &prf).unwrap();
    let origin = web.origin.clone();
    let client_data = |kind: &str, challenge: &Value| serde_json::to_vec(&json!({
        "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false
    })).unwrap();
    let registered = web.post_json_web("/web/passkey/register/finish", &json!({
        "code": code["code"], "credential_id": cid,
        "client_data_json": b64url_encode(&client_data("webauthn.create", &registration["challenge"])),
        "attestation_object": b64url_encode(&attestation(&key, &credential, &rp_hash)),
        "prf_supported": true, "prf_salt": registration["prf_salt"], "public_identity": bundle.public_identity
    }), None);
    assert_eq!(registered.status, 200, "{}", registered.text());
    assert_strict_session_cookie(&registered);
    web.capture_cookie(&registered);
    web.csrf = Some(registered.json()["csrf"].as_str().unwrap().to_owned());
    assert_eq!(registered.json()["fingerprint"], bundle.fingerprint);
    assert_eq!(registered.json()["confirmed"], false);

    let rings = format!("/v1/projects/{project}/web/rings");
    let ciphertext = format!("/v1/projects/{project}/web/ciphertext?rev=main&path=.env");
    let worker = format!("/p/{project}/web/secret-worker.wasm");
    let toggle = format!("/p/{project}/admin/web-secrets");
    let disabled = |web: &WebClient| {
        for url in [&rings, &ciphertext, &worker] {
            let r = web.get_with(url, &[("accept", "application/json")]);
            assert_eq!(r.status, 403, "{url}: {}", r.text());
            assert_eq!(r.json()["code"], "web_secrets_disabled");
        }
    };
    disabled(&web);
    assert_eq!(web.post_form(&toggle, &[("enabled", "true")]).status, 400);
    let enabled = web.post_form(&toggle, &[("enabled", "true"), ("acknowledge_limit", "1")]);
    assert_eq!(enabled.status, 303, "{}", enabled.text());
    let pending = web.get(&rings);
    assert_eq!(pending.status, 403, "{}", pending.text());
    assert_eq!(pending.json()["code"], "unconfirmed_browser_device");
    owner.ok(&dir, &["identity", "confirm", &bundle.fingerprint]);
    owner.ok(&dir, &["share-keys"]);

    let logout = web.post_form("/web/logout", &[]);
    assert_eq!(logout.status, 303);
    assert_eq!(web.get(&rings).status, 401, "the old session is invalid");
    web.capture_cookie(&logout);
    assert!(web.cookie.is_none());
    let start = web.post_json_web(login, &named, None);
    assert_eq!(start.status, 200, "logout preserves the passkey: {}", start.text());
    let options = start.json();
    assert_eq!(options["allow_credentials"][0]["id"], cid);
    assert_eq!(options["allow_credentials"][0]["prf_salt"], registration["prf_salt"]);
    let client = client_data("webauthn.get", &options["challenge"]);
    let mut auth = rp_hash.to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha256(&client));
    let signature = key.sign(&signed).unwrap();
    let finish = web.post_json_web("/web/passkey/login/finish", &json!({
        "credential_id": cid, "client_data_json": b64url_encode(&client),
        "authenticator_data": b64url_encode(&auth), "signature": b64url_encode(&signature)
    }), None);
    assert_eq!(finish.status, 200, "{}", finish.text());
    assert_eq!(finish.json()["confirmed"], true);
    assert_strict_session_cookie(&finish);
    web.capture_cookie(&finish);
    web.csrf = Some(finish.json()["csrf"].as_str().unwrap().to_owned());

    let granted = web.get(&rings);
    assert_eq!(granted.status, 200, "{}", granted.text());
    let sealed = web.get(&ciphertext);
    assert_eq!(sealed.status, 200, "{}", sealed.text());
    assert!(!sealed.text().contains(secret));
    let opened = open_secret_in_worker(
        &cid, &prf, &bundle.sealed_identity_hex, &granted.json()["rings"].to_string(),
        Some(&owner.project_fingerprint(&dir)), Some(sealed.header("x-veil-object-id").unwrap()), &sealed.body,
    ).unwrap();
    assert_eq!(opened.text.as_deref(), Some(secret));
    for (path, marker) in [
        ("/static/enroll-worker.js".to_owned(), "/static/veil_web.wasm"),
        (format!("/p/{project}/web/secrets.js"), "secret-worker.js"),
        (format!("/p/{project}/web/secret-worker.js"), "secret-worker.wasm"),
    ] {
        let asset = web.get(&path);
        assert_eq!(asset.status, 200, "{path}");
        assert!(asset.header("content-type").unwrap().starts_with("text/javascript"));
        assert!(asset.text().contains(marker), "{path} missing {marker}");
    }
    assert_eq!(web.post_form(&toggle, &[("enabled", "false")]).status, 303);
    disabled(&web);
    let removed = web.post_form("/web/devices/remove", &[("fingerprint", &bundle.fingerprint)]);
    assert_eq!(removed.status, 303, "{}", removed.text());
    assert_eq!(web.get(&rings).status, 401);
    web.capture_cookie(&removed);
    assert!(web.cookie.is_none());
    assert_eq!(web.post_json_web(login, &named, None).status, 401, "removal revokes the passkey");
}

#[test]
fn serves_the_enrollment_and_project_worker_wasm_assets() {
    // Scope both path overrides to a single test process. Other hubs in the
    // suite must never pick up these fixtures.
    const CHILD: &str = "VEIL_TEST_WEB_ASSET_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "web::serves_the_enrollment_and_project_worker_wasm_assets"])
            .env(CHILD, "1")
            .env("VEIL_WEB_WASM_PATH", dir.path().join("enrollment.wasm"))
            .env("VEIL_WEB_SECRET_WORKER_WASM_PATH", dir.path().join("worker.wasm"))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(dir.path().join("worker.wasm").is_file(), "child test did not run");
        return;
    }

    let hub = TestHub::start();
    let owner = hub.person("wasm");
    let project = unique("worker");
    owner.push_project(&hub, &project, "readme", "asset test", "init");
    let mut web = WebClient::new(&hub);
    web.sign_in_derived(&hub, &owner);
    let enabled = hub.api().post_json(Some(&owner.token()), &format!("/v1/projects/{project}/web-secrets"), &json!({"enabled": true}));
    assert_eq!(enabled.status, 200, "{enabled:?}");
    let worker = format!("/p/{project}/web/secret-worker.wasm");
    for (path, variable, file, tag) in [
        ("/static/veil_web.wasm", "VEIL_WEB_WASM_PATH", "web_wasm.wasm", b'e'),
        (worker.as_str(), "VEIL_WEB_SECRET_WORKER_WASM_PATH", "web_secret_worker.wasm", b'w'),
    ] {
        let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let example = std::path::Path::new("wasm32-unknown-unknown/release/examples").join(file);
        let built = [target.join("wasm-smoke").join(&example), target.join(example)].into_iter().find(|p| p.is_file());
        let initial = web.get(path);
        if let Some(built) = built {
            assert_eq!(initial.status, 200, "{path}");
            assert_eq!(initial.body, std::fs::read(built).unwrap());
        } else {
            assert_eq!(initial.status, 404, "missing {path}");
        }
        // Minimal WASM module with a distinct one-byte custom section name.
        let mut module = b"\0asm\x01\0\0\0\0\x02\x01".to_vec();
        module.push(tag);
        use std::io::Write;
        let mut file = std::fs::File::create_new(std::env::var_os(variable).unwrap()).unwrap();
        file.write_all(&module).unwrap();
        drop(file);
        let asset = web.get(path);
        assert_eq!(asset.status, 200, "{path}");
        assert_eq!(asset.header("content-type"), Some("application/wasm"));
        assert_eq!(asset.body, module, "{path}");
    }
}
