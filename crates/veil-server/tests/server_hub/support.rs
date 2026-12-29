
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::Duration,
};

use veil_core::{
    hub::{
        encoding,
        wire::{put_frame, Tips},
    },
    Identity, ObjectId,
};
use veil_server::{tls::TlsSource, Config, Running, Storage};

pub fn test_db_prefix() -> String {
    std::env::var("VEIL_TEST_DB_PREFIX").unwrap_or_else(|_| format!("r{}x", std::process::id()))
}

pub fn own_database(tag: &str) -> String {
    static MIGRATING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let admin = std::env::var("VEIL_TEST_DATABASE_URL").expect("VEIL_TEST_DATABASE_URL (run scripts/verify-server.sh)");
    let name = format!("{}{}", test_db_prefix(), unique(tag));
    let url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    let _one = MIGRATING.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let db = veil_server::db::connect(&admin, 1).await.unwrap();
        sqlx::raw_sql(&format!("CREATE DATABASE {name}")).execute(&db).await.unwrap();
        db.close().await;
        let db = veil_server::db::connect(&url, 1).await.unwrap();
        veil_server::db::migrate(&db).await.unwrap();
        let start = (1i64 << 32) + i64::from(u32::from_le_bytes(veil_core::crypto::random_bytes::<4>()));
        sqlx::query("SELECT setval(pg_get_serial_sequence('projects', 'id'), $1)").bind(start).execute(&db).await.unwrap();
        db.close().await;
    });
    url
}

pub fn unique(prefix: &str) -> String {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{prefix}{n:x}{}", hex::encode(veil_core::crypto::random_bytes::<4>()))
}

pub struct TestHub {
    pub rt: tokio::runtime::Runtime,
    running: Option<Running>,
    pub port: u16,
    pub ca: PathBuf,
    pub cert_pem: String,
    config: Config,
    watch_id: u64,
    pub _dir: tempfile::TempDir,
}

pub fn env_object_layout() -> veil_server::ObjectLayout {
    match std::env::var("VEIL_TEST_OBJECT_LAYOUT") {
        Ok(v) if !v.is_empty() => v.parse().unwrap_or_else(|e| panic!("VEIL_TEST_OBJECT_LAYOUT={v:?}: {e}")),
        _ => veil_server::ObjectLayout::Objects,
    }
}

impl TestHub {
    pub fn start() -> TestHub {
        TestHub::start_with_ttl(Duration::from_secs(3600))
    }

    pub fn start_own() -> TestHub {
        TestHub::start_on(own_database("veil_epochs_"), Duration::from_secs(3600), TestHub::limits())
    }

    pub fn start_with_ttl(ttl: Duration) -> TestHub {
        TestHub::start_on(Self::shared_url(), ttl, TestHub::limits())
    }

    fn shared_url() -> String {
        std::env::var("VEIL_TEST_DATABASE_URL").expect("VEIL_TEST_DATABASE_URL (run scripts/verify-server.sh)")
    }

    pub fn start_with_limits(limits: veil_server::limits::Settings) -> TestHub {
        TestHub::start_on(Self::shared_url(), Duration::from_secs(3600), limits)
    }

    fn start_on(database_url: String, ttl: Duration, limits: veil_server::limits::Settings) -> TestHub {
        let dir = tempfile::Builder::new().prefix("veil-hub-test").tempdir().unwrap();
        let storage = match std::env::var("VEIL_TEST_S3_ENDPOINT").ok() {
            Some(endpoint) => Storage::S3 {
                endpoint,
                bucket: std::env::var("VEIL_TEST_S3_BUCKET").unwrap_or_else(|_| "veil-test".into()),
                region: "us-east-1".into(),
                key: std::env::var("VEIL_TEST_S3_KEY").unwrap(),
                secret: std::env::var("VEIL_TEST_S3_SECRET").unwrap(),
            },
            None => Storage::Dir(dir.path().join("objects")),
        };
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            database_url,
            storage,
            object_layout: env_object_layout(),
            tls: TlsSource::SelfSigned,
            data_dir: dir.path().join("data"),
            session_ttl: ttl,
            db_connections: 16,
            catch_up_at_start: false,
            limits,
        };
        TestHub::run(config, dir)
    }

    pub fn limits() -> veil_server::limits::Settings {
        use veil_server::limits::bucket::Rate;
        veil_server::limits::Settings {
            device: Rate { per_second: 100_000, per_hour: 100_000_000 },
            anonymous: Rate { per_second: 100_000, per_hour: 100_000_000 },
            max_connections: 1 << 14,
            ..Default::default()
        }
    }

    pub fn beside(other: &TestHub) -> TestHub {
        let dir = tempfile::Builder::new().prefix("veil-hub-test").tempdir().unwrap();
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            ..other.config.clone()
        };
        TestHub::run(config, dir)
    }

    pub fn restart(mut self, between: impl FnOnce(&str)) -> TestHub {
        self.stop_serving();
        between(&self.config.database_url);
        let config = Config {
            listen: format!("127.0.0.1:{}", self.port).parse().unwrap(),
            ..self.config.clone()
        };
        let dir = std::mem::replace(&mut self._dir, tempfile::Builder::new().prefix("veil-hub-test").tempdir().unwrap());
        TestHub::run(config, dir)
    }

    fn run(config: Config, dir: tempfile::TempDir) -> TestHub {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(8)
            .thread_stack_size(veil_server::THREAD_STACK)
            .build()
            .unwrap();
        let running = rt.block_on(veil_server::start(config.clone())).expect("server starts");
        let port = running.addr.port();
        let ca = config.data_dir.join("self-signed-cert.pem");
        let watch_id = watchdog::enter(format!("hub 127.0.0.1:{port}"));
        TestHub {
            port,
            cert_pem: running.cert_pem.clone(),
            running: Some(running),
            rt,
            ca,
            config,
            watch_id,
            _dir: dir,
        }
    }

    pub fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn url(&self, project: &str) -> String {
        format!("veil://{}/{project}", self.authority())
    }

    pub fn person(&self, prefix: &str) -> Person {
        let p = Person::new(self, &unique(prefix));
        p.ok(p.home.path(), &["login", &format!("veil://{}", self.authority()), "--name", &p.name, "--ca", self.ca.to_str().unwrap()]);
        p
    }

    pub fn new_device_of(&self, of: &Person) -> Person {
        let p = Person::new(self, &of.name);
        let out = p.fails(p.home.path(), &["login", &format!("veil://{}", self.authority()), "--name", &p.name, "--ca", self.ca.to_str().unwrap()]);
        assert!(out.contains("vl identity confirm"), "{out}");
        p
    }

    pub fn anyone(&self) -> Person {
        Person::new(self, "anyone")
    }

    pub fn newcomer(&self, prefix: &str) -> Person {
        Person::new(self, &unique(prefix))
    }

    pub fn api(&self) -> Api {
        Api::new(self)
    }

    pub fn hub(&self) -> Arc<veil_server::Hub> {
        self.running.as_ref().unwrap().hub.clone()
    }

    pub fn database_url(&self) -> &str {
        &self.config.database_url
    }

    pub fn stop_serving(&mut self) {
        if let Some(r) = self.running.take() {
            self.rt.block_on(r.stop());
        }
    }

}

impl Drop for TestHub {
    fn drop(&mut self) {
        if let Some(r) = self.running.take() {
            self.rt.block_on(r.stop());
            let rt = std::mem::replace(&mut self.rt, tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
            rt.shutdown_timeout(Duration::from_secs(15));
        }
        watchdog::leave(self.watch_id);
    }
}

mod watchdog {
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex, OnceLock,
        },
        time::{Duration, Instant},
    };

    struct Entry {
        thread: String,
        what: String,
        started: Instant,
        next_report: Duration,
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static ACTIVE: OnceLock<Mutex<BTreeMap<u64, Entry>>> = OnceLock::new();

    fn threshold() -> Duration {
        let secs = std::env::var("VEIL_TEST_WATCHDOG_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(300u64).max(1);
        Duration::from_secs(secs)
    }

    fn table() -> &'static Mutex<BTreeMap<u64, Entry>> {
        ACTIVE.get_or_init(|| {
            let m = Mutex::new(BTreeMap::new());
            std::thread::Builder::new()
                .name("server-hub-watchdog".into())
                .spawn(|| loop {
                    let limit = threshold();
                    std::thread::sleep(limit.min(Duration::from_secs(5)).max(Duration::from_millis(200)));
                    let lines = due_reports(&mut table().lock().unwrap(), Instant::now(), limit);
                    for line in lines {
                        write_stderr(line.as_bytes());
                    }
                })
                .ok();
            m
        })
    }

    #[cfg(unix)]
    fn write_stderr(bytes: &[u8]) {
        use std::{io::Write, os::fd::FromRawFd};
        let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(2) });
        let _ = f.write_all(bytes);
    }

    #[cfg(not(unix))]
    fn write_stderr(bytes: &[u8]) {
        use std::io::Write;
        let _ = std::io::stderr().write_all(bytes);
    }

    pub fn enter(what: String) -> u64 {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let thread = std::thread::current().name().unwrap_or("<unnamed>").to_string();
        table().lock().unwrap().insert(id, Entry { thread, what, started: Instant::now(), next_report: threshold() });
        id
    }

    pub fn leave(id: u64) {
        if let Some(t) = ACTIVE.get() {
            t.lock().unwrap().remove(&id);
        }
    }

    pub struct Guard(u64);
    impl Guard {
        pub fn new(what: String) -> Guard {
            Guard(enter(what))
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            leave(self.0);
        }
    }

    fn due_reports(entries: &mut BTreeMap<u64, Entry>, now: Instant, limit: Duration) -> Vec<String> {
        let mut lines = Vec::new();
        for e in entries.values_mut() {
            let elapsed = now.duration_since(e.started);
            if elapsed >= e.next_report {
                lines.push(format!(
                    "[server_hub watchdog] pid={} test={} elapsed={}s: {}\n",
                    std::process::id(), e.thread, elapsed.as_secs(), e.what
                ));
                e.next_report = elapsed + limit.min(Duration::from_secs(60));
            }
        }
        lines
    }

    #[test]
    fn bug_2720_watchdog_reports_overdue_operations_and_clears_finished_ones() {
        let what = r#"admin vl ["access", "infra/", "ops"]"#;
        let guard = Guard::new(what.into());
        let id = guard.0;
        // Isolate this entry without advancing other tests' reporting deadlines.
        let mut entries = table().lock().unwrap();
        let mut own = BTreeMap::from([(id, entries.remove(&id).unwrap())]);
        let start = own[&id].started;
        let limit = own[&id].next_report;
        let due = start + limit;
        let early = due_reports(&mut own, start, limit);
        let report = due_reports(&mut own, due, limit);
        let repeated = due_reports(&mut own, due, limit);
        entries.append(&mut own);
        drop(entries);
        drop(guard);
        assert!(early.is_empty() && repeated.is_empty());
        assert_eq!(report.len(), 1);
        assert!(report[0].contains("bug_2720_watchdog_reports_overdue_operations") && report[0].contains(what), "{report:?}");
        assert!(!table().lock().unwrap().contains_key(&id));
    }
}

pub struct Person {
    pub name: String,
    pub home: tempfile::TempDir,
    ca: PathBuf,
}

pub fn vl_bin() -> PathBuf {
    PathBuf::from(std::env::var("VEIL_TEST_VL").expect("VEIL_TEST_VL (run scripts/verify-server.sh)"))
}

impl Person {
    fn new(hub: &TestHub, name: &str) -> Person {
        Person {
            name: name.to_string(),
            home: tempfile::Builder::new().prefix("veil-person").tempdir().unwrap(),
            ca: hub.ca.clone(),
        }
    }

    pub fn command(&self, dir: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(vl_bin());
        c.args(args)
            .current_dir(dir)
            .env("VEIL_HOME", self.home.path().join("veil"))
            .env("VEIL_USER", &self.name)
            .env("VEIL_HUB_CA", &self.ca)
            .env("NO_COLOR", "1");
        c
    }

    pub fn run(&self, dir: &Path, args: &[&str]) -> Output {
        let _watch = watchdog::Guard::new(format!("{} vl {args:?} in {}", self.name, dir.display()));
        let c = self.command(dir, args);
        Command::new("timeout")
            .arg("--kill-after=10")
            .arg("300")
            .arg(c.get_program())
            .args(c.get_args())
            .envs(c.get_envs().filter_map(|(k, v)| Some((k, v?))))
            .current_dir(dir)
            .output()
            .unwrap()
    }

    pub fn ok(&self, dir: &Path, args: &[&str]) -> String {
        let o = self.run(dir, args);
        let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(o.status.success(), "{} vl {args:?} failed:\n{all}", self.name);
        all
    }

    pub fn fails(&self, dir: &Path, args: &[&str]) -> String {
        let o = self.run(dir, args);
        let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert_eq!(o.status.code(), Some(1), "{} vl {args:?} should have returned a CLI error:\n{all}", self.name);
        all
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    pub fn identity(&self) -> Identity {
        Identity::from_json(&std::fs::read_to_string(self.home.path().join("veil/identity.json")).unwrap()).unwrap()
    }

    pub fn fingerprint(&self) -> String {
        let out = self.ok(self.home.path(), &["identity", "show"]);
        let line = out.lines().find(|l| l.starts_with("device ")).expect("vl identity show prints the device fingerprint");
        line.split_whitespace().nth(1).unwrap().to_string()
    }

    pub fn token(&self) -> String {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(self.home.path().join("veil/hub.json")).unwrap()).unwrap();
        let servers = v["servers"].as_object().unwrap();
        servers.values().next().unwrap()["token"].as_str().unwrap().to_string()
    }

    pub fn project_fingerprint(&self, dir: &Path) -> String {
        let out = self.ok(dir, &["identity", "show"]);
        let line = out.lines().find(|l| l.starts_with("project ")).unwrap_or_else(|| panic!("no project line in:\n{out}"));
        let fp = line.split_whitespace().nth(1).unwrap().to_string();
        assert!(veil_core::hub::wire::normalize_fingerprint(&fp).is_some(), "the clone trusts no project fingerprint: {line}");
        fp
    }

    pub fn clone_trusting(&self, url: &str, dir: &Path, fp: &str) {
        self.ok(self.home.path(), &["clone", "--full", url, dir.to_str().unwrap()]);
        self.ok(dir, &["identity", "confirm", fp]);
    }

    pub fn trust_project(&self, hub: &TestHub, project: &str, fp: &str) {
        let d = self.dir(&format!("trust-{}", unique("c")));
        self.clone_trusting(&hub.url(project), &d, fp);
    }

    pub fn push_project(&self, hub: &TestHub, name: &str, path: &str, contents: &str, message: &str) -> PathBuf {
        let dir = self.dir(name);
        std::fs::create_dir_all(&dir).unwrap();
        self.ok(&dir, &["init"]);
        write_files(&dir, &[(path, contents)]);
        self.ok(&dir, &["remote", "add", "origin", &hub.url(name)]);
        self.commit_main(&dir, message);
        self.ok(&dir, &["push"]);
        dir
    }

    pub fn commit_main(&self, dir: &Path, msg: &str) {
        self.ok(dir, &["commit", "-m", msg]);
        self.ok(dir, &["tag", "set", "main", "-r", "@-", "--force"]);
    }
}

pub fn write_files(root: &Path, files: &[(&str, &str)]) {
    for (p, c) in files {
        let path = root.join(p);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, c).unwrap();
    }
}

pub struct Api {
    agent: ureq::Agent,
    base: String,
    pub authority: String,
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
    pub fn snapshot_frames(&self) -> Vec<(ObjectId, Snapshot)> {
        let frames = self.frames();
        assert!(!frames.is_empty(), "empty history");
        frames.into_iter().map(|(id, raw)| {
            let O::Snapshot(s) = O::decode(&raw).expect("history object") else { panic!("expected a snapshot for {id}") };
            (id, s)
        }).collect()
    }

    pub fn frames(&self) -> Vec<(ObjectId, Vec<u8>)> {
        assert_eq!(self.status, 200, "{}", String::from_utf8_lossy(&self.body));
        encoding::read_frames(&self.body, 1 << 32).unwrap().into_iter().map(|(i, r)| (i, r.into_owned())).collect()
    }

}

impl Api {
    fn new(hub: &TestHub) -> Api {
        let authority = hub.authority();
        let certs = certificates(&hub.cert_pem);
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(120)))
            .build()
            .new_agent();
        Api {
            agent,
            base: format!("https://{authority}"),
            authority,
        }
    }

    #[track_caller]
    fn finish(r: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Reply {
        let r = r.unwrap();
        let status = r.status().as_u16();
        let body = r.into_body().with_config().limit(1 << 32).read_to_vec().unwrap();
        Reply { status, body }
    }

    #[track_caller]
    pub fn get(&self, token: Option<&str>, path: &str) -> Reply {
        let mut r = self.agent.get(format!("{}{path}", self.base));
        if let Some(t) = token {
            r = r.header("authorization", &format!("Bearer {t}"));
        }
        Self::finish(r.call())
    }

    #[track_caller]
    pub fn get_with(&self, path: &str, headers: &[(&str, &str)]) -> Reply {
        let mut r = self.agent.get(format!("{}{path}", self.base));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        Self::finish(r.call())
    }

    #[track_caller]
    pub fn agent_delete(&self, token: &str, path: &str) -> Reply {
        Self::finish(self.agent.delete(format!("{}{path}", self.base)).header("authorization", &format!("Bearer {token}")).call())
    }

    #[track_caller]
    pub fn post(&self, token: Option<&str>, path: &str, body: &[u8], json: bool) -> Reply {
        let mut r = self.agent.post(format!("{}{path}", self.base));
        if let Some(t) = token {
            r = r.header("authorization", &format!("Bearer {t}"));
        }
        r = r.header("content-type", if json { "application/json" } else { "application/octet-stream" });
        Self::finish(r.send(body))
    }

    #[track_caller]
    pub fn put_json(&self, token: Option<&str>, path: &str, v: &impl serde::Serialize) -> Reply {
        let mut r = self.agent.put(format!("{}{path}", self.base)).header("content-type", "application/json");
        if let Some(t) = token {
            r = r.header("authorization", &format!("Bearer {t}"));
        }
        Self::finish(r.send(&serde_json::to_vec(v).unwrap()))
    }

    #[track_caller]
    pub fn post_with(&self, path: &str, body: &[u8], headers: &[(&str, &str)]) -> Reply {
        let mut r = self.agent.post(format!("{}{path}", self.base)).header("content-type", "application/json");
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        Self::finish(r.send(body))
    }

    #[track_caller]
    pub fn history(&self, token: &str, project: &str, tips: &[ObjectId]) -> Reply {
        let body = serde_json::to_vec(&serde_json::json!({"tips": tips.iter().map(|t| t.hex()).collect::<Vec<_>>()})).unwrap();
        let auth = format!("Bearer {token}");
        let format = veil_core::repo::REPO_FORMAT.to_string();
        self.post_with(
            &format!("/v1/projects/{project}/history"),
            &body,
            &[("authorization", &auth), (veil_core::hub::wire::FORMAT_HEADER, &format)],
        )
    }

    #[track_caller]
    pub fn post_json(&self, token: Option<&str>, path: &str, v: &serde_json::Value) -> Reply {
        self.post(token, path, &serde_json::to_vec(v).unwrap(), true)
    }

    pub fn login(&self, id: &Identity, name: Option<&str>) -> Result<String, Reply> {
        let ch = self.post_json(None, "/v1/auth/challenge", &serde_json::json!({"key": id.verifying_hex()}));
        assert_eq!(ch.status, 200);
        let challenge = ch.json()["challenge"].as_str().unwrap().to_string();
        let sig = id.sign(
            veil_core::crypto::domains::SIG_CONTEXT_HUB_LOGIN,
            &veil_core::hub::wire::login_message(&self.authority, &challenge),
        );
        let r = self.post_json(
            None,
            "/v1/auth/login",
            &serde_json::json!({"key": id.verifying_hex(), "challenge": challenge, "hub": self.authority,
                "signature": sig, "identity": id.public_id(), "name": name}),
        );
        if r.status == 200 {
            Ok(r.json()["token"].as_str().unwrap().to_string())
        } else {
            Err(r)
        }
    }

    pub fn tips(&self, token: Option<&str>, project: &str) -> Option<Tips> {
        let r = self.get(token, &format!("/v1/projects/{project}/tips"));
        (r.status == 200).then(|| serde_json::from_slice(&r.body).unwrap())
    }

    pub fn upload_anon(&self, project: &str) -> Reply {
        self.post(None, &format!("/v1/projects/{project}/objects"), b"", false)
    }

    pub fn upload(&self, token: &str, project: &str, objects: &[(ObjectId, Vec<u8>)]) -> Reply {
        let mut body = Vec::new();
        for (id, raw) in objects {
            put_frame(&mut body, id, raw);
        }
        self.post(Some(token), &format!("/v1/projects/{project}/objects"), &body, false)
    }
}

pub fn everything_in(clone: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if clone.join(".veil").try_exists().unwrap() {
        let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(clone)), None, "test").unwrap();
        for id in repo.store().list_objects().unwrap() {
            let raw = repo.store().get_raw(&id).unwrap_or_else(|e| panic!("object {id}: {e}"));
            out.push((format!("object {}", id.short()), raw));
        }
        if let Some(cache) = repo.store().cache() {
            for id in cache.list_objects().unwrap() {
                let raw = cache.get_raw(&id).unwrap_or_else(|e| panic!("cached object {id}: {e}"));
                out.push((format!("cached object {}", id.short()), raw));
            }
        }
    }
    let mut stack = vec![clone.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
        for e in entries {
            let e = e.unwrap();
            let p = e.path();
            let kind = e.file_type().unwrap();
            if kind.is_dir() {
                stack.push(p);
            } else {
                out.push((format!("name {}", p.display()), p.to_string_lossy().as_bytes().to_vec()));
                if kind.is_file() {
                    let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
                    out.push((p.display().to_string(), bytes));
                } else if kind.is_symlink() {
                    out.push((p.display().to_string(), std::fs::read_link(&p).unwrap().to_string_lossy().into_owned().into_bytes()));
                }
            }
        }
    }
    out
}

pub fn project_id(hub: &TestHub, name: &str) -> i64 {
    let h = hub.hub();
    hub.rt.block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(name).fetch_one(&h.db)).unwrap()
}

pub fn project_keys(hub: &TestHub, project: i64) -> Vec<String> {
    hub.rt.block_on(hub.hub().objects.list_keys(&format!("p/{project}/"))).unwrap()
}

pub fn stored_bytes(path: &Path, b: &[u8]) -> Vec<u8> {
    if b.starts_with(veil_server::pack::MAGIC) {
        let index = veil_server::pack::parse_index(b, Some(b.len() as u64)).expect("a pack the server wrote");
        let mut out = Vec::new();
        for (id, s) in index.iter() {
            let enc = veil_server::pack::entry(id, *s, &b[s.offset as usize..=s.last() as usize]).expect("an entry starts with its id and its length");
            out.extend_from_slice(&encoding::decode(id, enc, u64::MAX).expect("a packed object matches its id"));
        }
        return out;
    }
    let name = |p: Option<&Path>| p.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let hex = format!("{}{}", name(path.parent()), name(Some(path)));
    match ObjectId::from_hex(&hex) {
        Ok(id) if encoding::is_compressed(b) => encoding::decode(&id, b, u64::MAX).expect("a stored object matches its id").into_owned(),
        _ => b.to_vec(),
    }
}

pub fn assert_no_marker(items: &[(String, Vec<u8>)], markers: &[&str], who: &str) {
    for (what, bytes) in items {
        for m in markers {
            assert!(
                !bytes.windows(m.len()).any(|w| w == m.as_bytes()),
                "{who} received marker {m} in {what}"
            );
        }
    }
}

pub fn has_marker(items: &[(String, Vec<u8>)], marker: &str) -> bool {
    items.iter().any(|(_, b)| b.windows(marker.len()).any(|w| w == marker.as_bytes()))
}

pub struct Project {
    pub name: String,
    pub admin: Person,
    pub dir: PathBuf,
    pub fp: String,
    pub dev: Person,
    pub fin: Person,
    pub carol: Person,
    pub sec: Person,
}

pub const ROOT_FILE: &str = "README-root-6a1f09e2.md";
pub const ROOT_MARK: &str = "MARKER-ROOT-PRIVATE-7f3a91c4";
pub const BILL_DIR: &str = "bill-77a1c3d9";
pub const BILL_MARK: &str = "MARKER-BILLING-CONTENT-a8e0bb51";
pub const NESTED_DIR: &str = "sec-9d0e4b12";
pub const NESTED_MARK: &str = "MARKER-NESTED-CONTENT-41d2aa07";
pub const PERSON_DIR: &str = "carol-only-3e8f21aa";
pub const PERSON_MARK: &str = "MARKER-PERSON-CONTENT-2c6fcc90";
pub const ENV_MARK: &str = "MARKER-SECRET-ENV-e51a55f3";
pub const DESC_MARK: &str = "MARKER-DESC-HIDDEN-ONLY-0b77ee42";
pub const PUBLIC_MARK: &str = "MARKER-PUBLIC-CONTENT-90ab12cd";

pub fn restricted_markers() -> Vec<&'static str> {
    vec![ROOT_FILE, ROOT_MARK, BILL_DIR, BILL_MARK, NESTED_DIR, NESTED_MARK, PERSON_DIR, PERSON_MARK, ENV_MARK, DESC_MARK]
}

impl Project {
    pub fn hidden_from(&self, who: &Person) -> Vec<&'static str> {
        match &who.name {
            n if *n == self.fin.name => vec![ROOT_MARK, NESTED_MARK, PERSON_MARK],
            n if *n == self.sec.name => vec![ROOT_MARK, BILL_MARK, PERSON_MARK, ENV_MARK],
            n if *n == self.carol.name => vec![ROOT_MARK, BILL_MARK, NESTED_MARK, ENV_MARK],
            _ => restricted_markers(),
        }
    }
}

pub fn setup_project(hub: &TestHub) -> Project {
    let admin = hub.person("admin");
    let dev = hub.person("dev");
    let fin = hub.person("fin");
    let carol = hub.person("carol");
    let sec = hub.person("sec");
    let name = unique("acme");
    let dir = admin.dir("proj");
    std::fs::create_dir_all(&dir).unwrap();
    admin.ok(&dir, &["init"]);
    write_files(
        &dir,
        &[
            (ROOT_FILE, ROOT_MARK),
            ("src/lib.rs", PUBLIC_MARK),
            (&format!("src/{NESTED_DIR}/key.txt"), NESTED_MARK),
            (&format!("{BILL_DIR}/acme/invoice.txt"), BILL_MARK),
            (&format!("{BILL_DIR}/.env"), &format!("KEY={ENV_MARK}\n")),
            (&format!("{PERSON_DIR}/notes.txt"), PERSON_MARK),
        ],
    );
    admin.ok(&dir, &["remote", "add", "origin", &hub.url(&name)]);
    admin.commit_main(&dir, "initial import");
    let out = admin.ok(&dir, &["push"]);
    assert!(out.contains("Created project"), "{out}");
    for g in ["devs", "finance", "security"] {
        admin.ok(&dir, &["group", "create", g]);
    }
    admin.ok(&dir, &["group", "add", "devs", &dev.name, "--confirm", &dev.fingerprint()]);
    admin.ok(&dir, &["group", "add", "finance", &fin.name, "--confirm", &fin.fingerprint()]);
    admin.ok(&dir, &["group", "add", "security", &sec.name, "--confirm", &sec.fingerprint()]);
    admin.ok(&dir, &["access", "src/", "public", "devs"]);
    admin.ok(&dir, &["access", &format!("src/{NESTED_DIR}/"), "security"]);
    admin.ok(&dir, &["access", &format!("{BILL_DIR}/"), "finance"]);
    admin.ok(&dir, &["access", &format!("{PERSON_DIR}/"), &carol.name]);
    admin.commit_main(&dir, "access rules");
    admin.ok(&dir, &["push"]);
    write_files(&dir, &[(&format!("{BILL_DIR}/acme/invoice.txt"), &format!("{BILL_MARK}\nsecond"))]);
    admin.commit_main(&dir, DESC_MARK);
    admin.ok(&dir, &["push"]);
    let fp = admin.project_fingerprint(&dir);
    for who in [&dev, &fin, &carol, &sec] {
        who.trust_project(hub, &name, &fp);
    }
    Project {
        name,
        fp,
        admin,
        dir,
        dev,
        fin,
        carol,
        sec,
    }
}

pub fn real_paths(dir: &Path) -> Vec<(String, ObjectId)> {
    let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(dir)), None, "test").unwrap();
    let tip = repo.view().tags["main"].target;
    let mut out = vec![(String::new(), repo.snapshot(&tip).unwrap().tree)];
    let mut stack = out.clone();
    while let Some((p, id)) = stack.pop() {
        let t = repo.store().tree(&id).unwrap_or_else(|e| panic!("admin tree {p:?}: {e}"));
        for e in &t.entries {
            let c = if p.is_empty() { e.name.clone() } else { format!("{p}/{}", e.name) };
            out.push((c.clone(), e.id));
            if e.kind == veil_core::EntryKind::Dir {
                stack.push((c, e.id));
            }
        }
    }
    out
}

pub fn real_snapshots(dir: &Path) -> Vec<ObjectId> {
    let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(dir)), None, "test").unwrap();
    let mut out = Vec::new();
    let mut stack = vec![repo.view().tags["main"].target];
    while let Some(id) = stack.pop() {
        if out.contains(&id) {
            continue;
        }
        out.push(id);
        stack.extend(repo.snapshot(&id).unwrap().parents.iter().copied());
    }
    out
}

pub struct Craft<'a> {
    pub api: &'a Api,
    pub token: String,
    pub identity: Identity,
    pub project: String,
    pub tip: ObjectId,
    pub root: ObjectId,
    pub objects: Vec<(ObjectId, Vec<u8>)>,
}

use veil_core::object::{EntryKind as K, Object as O, Snapshot, Text, Tree, TreeEncoding, TreeEntry, Visibility};

impl<'a> Craft<'a> {
    pub fn new(api: &'a Api, person: &Person, project: &str, branch: &str) -> Craft<'a> {
        let token = person.token();
        let identity = person.identity();
        let tip = api.tips(Some(&token), project).unwrap().branches[branch];
        let h = api.history(&token, project, &[tip]);
        let (_, s) = h.snapshot_frames().into_iter().find(|(id, _)| *id == tip).unwrap();
        Craft {
            api,
            token,
            identity,
            project: project.to_string(),
            tip,
            root: s.tree,
            objects: Vec::new(),
        }
    }

    fn tree(&self, path: &str, id: ObjectId) -> Tree {
        if let Some((_, raw)) = self.objects.iter().find(|(i, _)| *i == id) {
            if let O::Tree(t) = O::decode(raw).unwrap() {
                return t;
            }
        }
        let r = self.api.post_json(
            Some(&self.token),
            &format!("/v1/projects/{}/fetch", self.project),
            &serde_json::json!({"snapshot": self.tip.hex(), "objects": [{"path": path, "id": id.hex()}]}),
        );
        match O::decode(&r.frames()[0].1).unwrap() {
            O::Tree(t) => t,
            _ => panic!("not a tree"),
        }
    }

    pub fn put(&mut self, o: O) -> ObjectId {
        let raw = o.encode_with(TreeEncoding::Binary);
        let id = ObjectId::hash(&raw);
        self.objects.push((id, raw));
        id
    }

    pub fn set(&mut self, path: &str, object: O, vis: Visibility) {
        self.set_kind(path, object, K::File, vis)
    }

    pub fn set_kind(&mut self, path: &str, object: O, kind: K, vis: Visibility) {
        let size = match &object {
            O::Blob(b) => b.len() as u64,
            o => o.encode().len() as u64,
        };
        let id = self.put(object);
        let parts: Vec<&str> = path.split('/').collect();
        let entry = TreeEntry {
            name: parts.last().unwrap().to_string(),
            kind,
            id,
            size: if kind == K::Conflict { 0 } else { size },
            executable: false,
            visibility: vis,
        };
        self.root = self.set_at("", Some(self.root), &parts, entry);
    }

    fn set_at(&mut self, dir: &str, tree: Option<ObjectId>, parts: &[&str], entry: TreeEntry) -> ObjectId {
        let mut t = match tree {
            Some(id) => self.tree(dir, id),
            None => Tree::default(),
        };
        if parts.len() == 1 {
            t.remove(parts[0]);
            t.insert(entry);
        } else {
            let child = t.get(parts[0]).filter(|e| e.kind == K::Dir).map(|e| e.id);
            let sub = if dir.is_empty() { parts[0].to_string() } else { format!("{dir}/{}", parts[0]) };
            let id = self.set_at(&sub, child, &parts[1..], entry);
            t.remove(parts[0]);
            t.insert(TreeEntry::dir(parts[0], id));
        }
        self.put(O::Tree(t))
    }

    pub fn file(&mut self, path: &str, content: &str) {
        self.set(path, O::Blob(content.as_bytes().to_vec()), Visibility::Public);
    }

    pub fn push(self, branch: &str, msg: &str) -> Reply {
        let tip = self.tip;
        self.push_to(branch, Some(tip), msg).1
    }

    pub fn push_to(mut self, branch: &str, expected: Option<ObjectId>, msg: &str) -> (ObjectId, Reply) {
        let mut s = Snapshot {
            parents: vec![self.tip],
            change_id: veil_core::ChangeId::random(),
            tree: self.root,
            description: Text::Plain(msg.to_owned()),
            author: "crafter".into(),
            timestamp: veil_core::now_millis(),
            predecessors: vec![],
            conflicts: vec![],
            embargo: None,
            agent: None,
            abandoned: None,
            attempts: vec![],
            signature: None,
        };
        s.sign(&self.identity);
        let id = self.put(O::Snapshot(s));
        let r = self.send(serde_json::json!({"updates": [{"branch": branch, "expected": expected.map(|e| e.hex()), "new": id.hex()}]}));
        (id, r)
    }

    fn send(&self, mut body: serde_json::Value) -> Reply {
        let up = self.api.upload(&self.token, &self.project, &self.objects);
        assert_eq!(up.status, 200, "{}", String::from_utf8_lossy(&up.body));
        let receipts = up.json()["receipts"].as_array().unwrap().clone();
        assert_eq!(receipts.len(), self.objects.len());
        let map: serde_json::Map<String, serde_json::Value> =
            self.objects.iter().zip(receipts).map(|((id, _), r)| (id.hex(), r)).collect();
        body["receipts"] = serde_json::Value::Object(map);
        self.api.post_json(Some(&self.token), &format!("/v1/projects/{}/push", self.project), &body)
    }

    pub fn refer_dir(&mut self, path: &str, id: ObjectId) {
        let parts: Vec<&str> = path.split('/').collect();
        let entry = TreeEntry::dir(parts.last().unwrap(), id);
        self.root = self.set_at("", Some(self.root), &parts, entry);
    }

}

pub struct WebAnswer {
    pub status: u16,
    pub headers: std::collections::BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

pub struct WebTransport {
    rt: tokio::runtime::Runtime,
    authority: String,
    tls: tokio_rustls::TlsConnector,
    conn: std::sync::Mutex<Option<hyper::client::conn::http2::SendRequest<axum::body::Body>>>,
}

#[derive(Clone)]
struct OnRuntime(tokio::runtime::Handle);

impl<F> hyper::rt::Executor<F> for OnRuntime
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        self.0.spawn(fut);
    }
}

fn certificates(cert_pem: &str) -> Vec<ureq::tls::Certificate<'static>> {
    ureq::tls::parse_pem(cert_pem.as_bytes())
        .filter_map(|i| match i {
            Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
            _ => None,
        })
        .collect()
}

impl WebTransport {
    pub fn new(authority: &str, cert_pem: &str) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        for c in certificates(cert_pem) {
            roots.add(rustls::pki_types::CertificateDer::from(c.der().to_vec())).expect("the test server's certificate");
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            rt: tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap(),
            authority: authority.to_string(),
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
            conn: std::sync::Mutex::new(None),
        }
    }

    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> WebAnswer {
        let url = format!("https://{}{path}", self.authority);
        let mut req = ureq::http::Request::builder().method(method).uri(&url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req.body(axum::body::Body::from(body.unwrap_or_default().to_vec())).expect("a request");
        let (status, head, body) = self.request(req);
        let mut headers: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for (k, v) in &head {
            if let Ok(s) = v.to_str() {
                headers.entry(k.as_str().to_ascii_lowercase()).or_default().push(s.to_string());
            }
        }
        WebAnswer { status: status.as_u16(), headers, body }
    }

    fn own_address(to: std::net::SocketAddr) -> Option<tokio::net::TcpSocket> {
        let std::net::IpAddr::V4(v4) = to.ip() else { return None };
        if !v4.is_loopback() {
            return None;
        }
        let own = std::net::Ipv4Addr::new(127, 1 + (to.port() % 250) as u8, (to.port() / 250 % 250) as u8, 1);
        let socket = tokio::net::TcpSocket::new_v4().ok()?;
        socket.bind((own, 0).into()).ok()?;
        Some(socket)
    }

    fn request(&self, req: ureq::http::Request<axum::body::Body>) -> (ureq::http::StatusCode, ureq::http::HeaderMap, Vec<u8>) {
        self.rt.block_on(async {
            let kept = self.conn.lock().unwrap().take();
            let mut sender = match kept {
                Some(s) if !s.is_closed() => s,
                _ => self.connect().await,
            };
            let r = tokio::time::timeout(Duration::from_secs(60), sender.send_request(req)).await.expect("an answer within a minute").expect("HTTP/2 response");
            assert_eq!(r.version(), ureq::http::Version::HTTP_2);
            let (parts, body) = r.into_parts();
            let body = axum::body::to_bytes(axum::body::Body::new(body), 16 << 20).await.expect("the answer's body");
            *self.conn.lock().unwrap() = Some(sender);
            (parts.status, parts.headers, body.to_vec())
        })
    }

    async fn connect(&self) -> hyper::client::conn::http2::SendRequest<axum::body::Body> {
        let host = self.authority.rsplit_once(':').map_or(self.authority.as_str(), |(h, _)| h).to_string();
        let tcp = match self.authority.parse::<std::net::SocketAddr>().ok().and_then(|to| Some((to, Self::own_address(to)?))) {
            Some((to, socket)) => socket.connect(to).await,
            None => tokio::net::TcpStream::connect(&self.authority).await,
        }
        .unwrap_or_else(|e| panic!("connecting to {}: {e}", self.authority));
        let name = rustls::pki_types::ServerName::try_from(host).expect("a server name");
        let tls = self.tls.connect(name, tcp).await.expect("the TLS handshake");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]), "the server chose HTTP/2, as it does for a browser");
        let (sender, conn) = hyper::client::conn::http2::handshake(OnRuntime(self.rt.handle().clone()), hyper_util::rt::TokioIo::new(tls)).await.expect("the HTTP/2 handshake");
        self.rt.spawn(async move {
            let _ = conn.await;
        });
        sender
    }
}
