

use veil_core::secrets::scan;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn hexs(r: &mut Rng, n: usize) -> String {
    r.bytes(n).iter().map(|b| format!("{b:02x}")).collect()
}

const RUST: &str = r#"
use std::collections::HashMap;

/// Checks a user's password against the stored hash.
pub fn verify_password(user: &User, password: &str) -> Result<bool, AuthError> {
    let password_hash = user.password_hash.as_deref().ok_or(AuthError::NoPassword)?;
    let api_key = std::env::var("API_KEY").map_err(|_| AuthError::MissingKey)?;
    let secret_key = config.secret_key.clone();
    let access_token = request.headers().get("authorization").and_then(parse_bearer);
    let client_secret = settings.oauth.client_secret_v2.as_str();
    let auth_token = AuthToken::new(&api_key, Duration::from_secs(3600));
    tracing::debug!(password_len = password.len(), "verifying");
    argon2::verify_encoded(password_hash, password.as_bytes()).map_err(Into::into)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbConfig {
    pub host: String,
    pub password: Option<String>,
    #[serde(rename = "apiKey")]
    pub api_key: String,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self { host: "localhost".into(), password: None, api_key: String::new() }
    }
}
"#;

const PYTHON: &str = r#"
import os
from django.conf import settings

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DATABASE_PASSWORD = os.environ.get("DATABASE_PASSWORD", "")
API_KEY = settings.EXTERNAL_API_KEY
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
]

def login(request, password=None, api_key=None, access_token=None):
    password = request.POST.get("password")
    access_token = oauth_client.fetch_access_token(code=request.GET["code"])
    secret_key = get_secret_key_from_vault(path="kv/app")
    client = Client(api_key=api_key, password=password, auth_token=access_token)
    user = authenticate(username=request.POST["user"], password=password)
    passwd = getpass.getpass("Password: ")
    return client.login(password_hash=hash_password(password, salt=os.urandom(16)))
"#;

const CONFIG: &str = r#"
# Application settings. Secrets come from the environment.
database:
  host: db.internal
  port: 5432
  password: ${DATABASE_PASSWORD}
  password_file: /run/secrets/db_password
redis:
  password: *default_redis_password
  auth_token: "{{ .Values.redis.authToken }}"
smtp:
  password: <your-smtp-password-here>
  api_key: changeme
oauth:
  client_secret: $OAUTH_CLIENT_SECRET
  access_token_url: https://auth.example.com/oauth/token
  private_key_path: /etc/app/keys/private_key_v2.pem
DB_PASSWORD=
API_KEY=your-api-key-goes-here
SECRET_KEY=${SECRET_KEY:-development-only}
export AUTH_TOKEN="$(cat /run/secrets/token)"
password: process.env.DB_PASSWORD_PRIMARY
api_key: os.environ.API_KEY_V2
access_token: request.session.access_token_v2
"#;

const PROSE: &str = "\
## Configuring authentication\n\n\
Set the `API_KEY` environment variable to your API key, and the `password` field \n\
to the database password. Never commit a password; use `vl secret set` instead. \n\
The access token expires after one hour, and the client secret can be rotated in \n\
the dashboard under Settings → API keys. Private keys are stored as PEM files.\n\n";

fn package_lock(r: &mut Rng) -> String {
    let name = ["left-pad", "lodash", "react-dom", "@types/node", "esbuild", "postcss"][r.below(6)];
    format!(
        "    \"node_modules/{name}\": {{\n      \"version\": \"{}.{}.{}\",\n      \"resolved\": \"https://registry.npmjs.org/{name}/-/{name}-4.17.21.tgz\",\n      \"integrity\": \"sha512-{}\",\n      \"dev\": true\n    }},\n",
        r.below(20),
        r.below(20),
        r.below(20),
        base64(&r.bytes(64))
    )
}

fn cargo_lock(r: &mut Rng) -> String {
    let name = ["serde", "tokio", "regex-automata", "aho-corasick", "sk-hash", "akia-parser"][r.below(6)];
    format!(
        "[[package]]\nname = \"{name}\"\nversion = \"1.{}.{}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n\n",
        r.below(50),
        r.below(50),
        hexs(r, 32)
    )
}

fn yarn_lock(r: &mut Rng) -> String {
    format!(
        "\"@babel/core@^7.{}.0\":\n  version \"7.{}.3\"\n  resolved \"https://registry.yarnpkg.com/@babel/core/-/core-7.24.3.tgz#{}\"\n  integrity sha1-{}\n\n",
        r.below(30),
        r.below(30),
        hexs(r, 20),
        base64(&r.bytes(20))
    )
}

fn assert_clean(name: &str, data: &[u8]) {
    let f = scan(data);
    assert!(f.is_empty(), "{name}: false positive(s): {f:?}");
}

#[test]
fn ordinary_source_code_is_not_flagged() {
    assert_clean("rust", RUST.as_bytes());
    assert_clean("python", PYTHON.as_bytes());
    assert_clean("prose", PROSE.as_bytes());
}

#[test]
fn config_with_placeholders_and_references_is_not_flagged() {
    for line in CONFIG.lines() {
        assert_clean(line, line.as_bytes());
    }
    assert_clean("config", CONFIG.as_bytes());
}

#[test]
fn lock_files_are_not_flagged() {
    let mut r = Rng(7);
    let npm: String = (0..2000).map(|_| package_lock(&mut r)).collect();
    let cargo: String = (0..2000).map(|_| cargo_lock(&mut r)).collect();
    let yarn: String = (0..2000).map(|_| yarn_lock(&mut r)).collect();
    assert_clean("package-lock.json", npm.as_bytes());
    assert_clean("Cargo.lock", cargo.as_bytes());
    assert_clean("yarn.lock", yarn.as_bytes());
}
