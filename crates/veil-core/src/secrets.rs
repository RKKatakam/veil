//! Engine-level secret detection.

use std::sync::OnceLock;

use regex::bytes::Regex;

/// Bumped whenever the rules change, so cached "scanned clean" facts (see `statcache`) from an older scanner are not reused.
pub const RULES_VERSION: u32 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub line: usize,
    /// Redacted excerpt that is safe to print.
    pub excerpt: String,
}

#[derive(Clone, Copy)]
enum Edge {
    None,
    /// Not `[A-Za-z0-9]`. `_` and `-` are allowed, so `AWS_KEY_AKIA…` and `TOKEN_ghp_…` match while `xAKIA…` inside a longer word does not.
    Alnum,
    /// Not `[A-Z0-9]` (AWS key ids: `aws_key=AKIA…`, `"AKIA…"`).
    UpperDigit,
    /// Not `[A-Za-z0-9_-]` (fixed-length base64url tokens).
    Base64Url,
}

impl Edge {
    fn allows(self, b: Option<u8>) -> bool {
        let Some(b) = b else { return true };
        match self {
            Edge::None => true,
            Edge::Alnum => !b.is_ascii_alphanumeric(),
            Edge::UpperDigit => !(b.is_ascii_uppercase() || b.is_ascii_digit()),
            Edge::Base64Url => !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        }
    }
}

#[derive(Clone, Copy)]
enum Check {
    None,
    /// Minimum Shannon entropy (bits/char) of the token.
    Entropy(f64),
    /// `key = value` assignment: the value must look like a credential, not like code, a reference or a placeholder (see [`plausible_value`]), and the key must name a credential (see [`credential_key`]).
    Assignment,
    /// The password of a `scheme://user:password@host` URL.
    UrlPassword,
    /// A PEM private-key header. In text that is enough; inside binary data (NUL bytes nearby) it must be followed by key material, because programs that read keys carry the bare header as a string constant.
    PemHeader,
    /// The JWT pattern stays short by matching only the header and start of the payload.
    /// [`jwt_tail`] bounds the remaining checks and [`WORK_FACTOR`] caps repeated work in a search.
    Jwt,
}

struct Rule {
    name: &'static str,
    pattern: String,
    before: Edge,
    after: Edge,
    check: Check,
}

const KEYWORDS: &str = r"password|passwd|(?P<gk>key|salt)|secret|token|pwd|identified[ \t]{1,8}by";

const COMPOUNDS: &[(&str, &[&str])] = &[("key", &["api", "private", "secret", "secret_access"]), ("secret", &["client"]), ("token", &["access", "auth"])];

const KEY_NAMES: &[&str] = &["account", "app", "auth", "encryption", "hmac", "logged_in", "master", "nonce", "secure_auth", "shared_access", "signing"];

const MORE_KEY_NAMES: &[&str] = &[
    "access", "admin", "aes", "cipher", "crypt", "crypto", "decryption", "jwt", "license", "licence", "otp", "server", "service", "session",
    "totp", "webhook",
];

const SALT_NAMES: &[&str] = &["auth", "logged_in", "nonce", "secure_auth"];

const KEY_NOT_CREDENTIAL: &[&str] = &[
    "attr", "attribute", "bucket", "cache", "candidate", "child", "col", "column", "composite", "compound", "config", "cursor", "dedup",
    "dedupe", "default", "dict", "dictionary", "entry", "env", "event", "field", "file", "first", "foreign", "gpg", "group", "hash",
    "header", "host", "hot", "i18n", "id", "idempotency", "index", "item", "json", "kms", "l10n", "label", "last", "list", "locale",
    "lookup", "map", "max", "message", "meta", "min", "msg", "name", "natural", "next", "node", "object", "option", "page", "param",
    "parent", "partition", "path", "pgp", "prev", "primary", "prop", "property", "pub", "public", "publishable", "query", "range", "react",
    "ref", "reference", "registry", "route", "routing", "row", "schema", "sequence", "setting", "settings", "shard", "sharding", "short",
    "shortcut", "site", "sort", "ssh", "start", "state", "surrogate", "table", "tag", "text", "title", "translation", "type", "unique",
    "url", "verification", "verify", "verifying",
];

const NOT_A_CREDENTIAL: &[&str] = &[
    "age", "algo", "algorithm", "arn", "callback", "check", "checksum", "class", "cmd", "command", "count", "created", "date", "delimiter",
    "desc", "description", "digest", "dir", "enabled", "endpoint", "env", "error", "expiration", "expires", "expiry", "field", "file",
    "fingerprint", "flag", "flags", "fn", "format", "handler", "hash", "hashed", "header", "help", "hint", "host", "icon", "id",
    "identifier", "ids", "info", "input", "interval", "kind", "label", "last", "len", "length", "location", "mask", "max", "message",
    "method", "min", "mode", "name", "options", "param", "path", "pattern", "placeholder", "policy", "prefix", "prompt", "provider", "ref",
    "reference", "regex", "regexp", "required", "rule", "salt", "schema", "separator", "size", "source", "state", "status", "store",
    "strength", "suffix", "text", "time", "timeout", "timestamp", "title", "ttl", "type", "updated", "uri", "url", "usage", "usages",
    "used", "validator", "var", "version", "visible",
];

const TOKEN_NOT_CREDENTIAL: &[&str] = &[
    "abort", "cancel", "cancellation", "change", "client", "close", "continuation", "csrf", "current", "cursor", "device", "end", "expected", "first",
    "idempotency", "last", "lexer", "lookahead", "next", "open", "page", "pagination", "parser", "peek", "prev", "previous", "request",
    "resume", "start", "stop", "sync", "syntax", "xsrf",
];

struct Rules {
    /// Token rules, searched together: one alternation of literal-prefixed patterns is a single SIMD-prefiltered pass instead of one per rule. Capture group `token_groups[i]` is `tokens[i]`.
    tokens: Vec<Rule>,
    token_re: Regex,
    /// The alternation `token_re` was compiled from.
    token_pattern: String,
    /// `token_re` unbounded, for capture groups (see [`Assignments::caps`]), compiled for the first match.
    token_caps: OnceLock<Regex>,
    token_groups: Vec<usize>,
    /// Groups of `token_re` holding the part to judge and print.
    token_values: Vec<usize>,
    /// `key = value` assignments, run on ASCII-lowercased text: `(?i)` keywords have too many case variants for the literal prefilter.
    assignment: Rule,
    /// Compiled for the first text holding a keyword: only such text is searched for assignments ([`search_assignments`]), and compiling them costs more than all the rest of a one-file commit.
    assignments: OnceLock<Assignments>,
}

struct Assignments {
    re: Regex,
    /// The same pattern with its repetitions unbounded, for the capture groups of a match already found: its smaller automaton computes them several times faster on the match alone (where no bound is needed). The groups are numbered the same.
    caps: Regex,
    groups: AssignGroups,
}

impl Rules {
    fn token_caps(&self) -> &Regex {
        self.token_caps.get_or_init(|| compile(&unbounded(&self.token_pattern)))
    }

    fn assignments(&self) -> &Assignments {
        self.assignments.get_or_init(|| {
            let re = compile(&self.assignment.pattern);
            Assignments {
                caps: compile(&unbounded(&self.assignment.pattern)),
                groups: AssignGroups::new(&re),
                re,
            }
        })
    }
}

fn compile(p: &str) -> Regex {
    regex::bytes::RegexBuilder::new(&format!("(?-u){p}"))
        .size_limit(64 << 20)
        .dfa_size_limit(16 << 20)
        .build()
        .expect("valid secret pattern")
}

struct AssignGroups {
    kw: usize,
    /// `key` or `salt` ([`KEY_NAMES`]).
    gk: usize,
    sfx: usize,
    /// How the value is attached when it is not `key = value` (see [`assignment_pattern`]): SQL (`WITH PASSWORD '…'`), an element (`<key …>value</`, `<![CDATA[value]]>`) or a plist entry (`<key>Password</key><string>value</string>`).
    sql: usize,
    el: usize,
    /// An element whose key is an attribute (`<entry key="db.password">`).
    ek: usize,
    /// A single-quoted value (the only kind SQL has).
    s: usize,
    /// A Google app password with its spaces ([`app_password`]).
    g: usize,
    /// The rest of a line ([`assignment_pattern`]), whole or truncated.
    line: [usize; 2],
    /// The next line's `value:`, whole or truncated.
    k8s: [usize; 2],
    /// A quoted value on the next line's `value:`.
    k8q: usize,
    /// An unquoted value in code, whole or truncated.
    u: usize,
    ut: usize,
    /// Groups that hold the value.
    values: Vec<usize>,
    /// Those of them that hold a quoted value, an element's text or an app password, not the rest of a line or an unquoted token.
    literal: Vec<usize>,
}

impl AssignGroups {
    fn new(re: &Regex) -> AssignGroups {
        let g = |n| group(re, n);
        AssignGroups {
            kw: g("kw"),
            gk: g("gk"),
            ek: g("ek"),
            sfx: g("sfx"),
            sql: g("sql"),
            el: g("el"),
            s: g("s"),
            g: g("g"),
            line: [g("l"), g("lt")],
            k8s: [g("kl"), g("klt")],
            k8q: g("k8q"),
            u: g("u"),
            ut: g("ut"),
            values: ["q", "qt", "s", "st", "b", "bt", "g", "kl", "klt", "l", "lt", "u", "ut", "xc", "x"].iter().map(|n| g(n)).collect(),
            literal: ["q", "qt", "s", "st", "b", "bt", "g", "xc", "x"].iter().map(|n| g(n)).collect(),
        }
    }
}

fn group(re: &Regex, name: &str) -> usize {
    re.capture_names().position(|n| n == Some(name)).expect("named group")
}

fn key_pattern() -> String {
    format!(r"(?P<kw>{KEYWORDS})(?:s|[0-9]{{1,3}})?(?P<sfx>[a-z0-9]*(?:[_-][a-z0-9]+){{0,6}})")
}

const LINE_VALUE: &str = r"(?:(?P<VALUE>[!-~\x80-\xff]{12,256})(?:[ \t]+#[^\r\n]{0,256})?[ \t]*(?:\r?\n|$)|(?P<VALUEt>[!-~\x80-\xff]{256})[!-~\x80-\xff])";

fn assignment_pattern() -> String {
    let dq = r"(?:\\[!-~]|[!#-~\x80-\xff])"; // one unit of a "…" value
    let sq = r"(?:\\[!-~]|''|[!-&(-~\x80-\xff])"; // one unit of a '…' value
    let bq = r"(?:\\[!-~]|[!-_a-~\x80-\xff])"; // one unit of a `…` value (JavaScript)
    let uq = r"[a-z0-9!#$%&*+./:=?@^_~|\-]"; // an unquoted value in code
    let uq1 = r"[a-z0-9!#$%&*+./=?@^_~|\-]"; // its first byte: not `:` (`Token::Str`)
    let xt = r"[!-;=?-~\x80-\xff]"; // element text: no `<`, `>`
    let xc = r"[!-\\^-~\x80-\xff]"; // CDATA: no `]`
    let sep = r"(?:[:C]=|[=E]>|[:=CE])";
    let k8s = r#"["']?[ \t]*\r?\n[ \t]*value[ \t]*[:C]"#;
    let attrs = r#"(?:\s+[a-z_:][a-z0-9_:.\-]*\s*[=E]\s*(?:"[^"<>]{0,128}"|'[^'<>]{0,128}')){0,4}"#;
    let key = key_pattern();
    let assign = format!(r#"(?:["']\]?\s*(?:,|{sep})|\]?\s*{sep})\s*"#);
    let typed = r#"["']?[ \t]*[:C][ \t]*(?:&(?:'static[ \t]+)?str|string|str|secretstr|optional\[str\])[?!]?[ \t]*[=E][ \t]*"#;
    let connector = format!(r#"{assign}|{typed}|(?P<k8q>{k8s})[ \t]*|["'][ \t]+value[ \t]*[=E][ \t]*|(?P<sql>[ \t]+)"#);
    let app = format!(r#"{assign}["']?(?P<g>[a-z]{{4}} [a-z]{{4}} [a-z]{{4}} [a-z]{{4}})(?:[\s,;)\]}}"']|$)"#);
    let quoted = format!(r#"(?:{connector})(?:"(?:(?P<q>{dq}{{12,256}})"|(?P<qt>{dq}{{256}}){dq})|'(?:(?P<s>{sq}{{12,256}})'|(?P<st>{sq}{{256}}){sq})|`(?:(?P<b>{bq}{{12,256}})`|(?P<bt>{bq}{{256}}){bq}))"#);
    let k8s_line = format!("{k8s}[ \\t]*{}", LINE_VALUE.replace("VALUE", "kl"));
    let unquoted = format!(r#"["']?[ \t]*{sep}[ \t]*(?:(?P<u>{uq1}{uq}{{11,255}})(?:[\s,;)\]}}"']|$)|(?P<ut>{uq1}{uq}{{255}}){uq})"#);
    let element = format!(
        r#"(?P<el>{attrs}\s*>|</key>\s*<string>|(?P<ek>["']{attrs}\s*>\s*(?:<value>)?))[ \t]*(?:<!\[cdata\[(?P<xc>{xc}{{12,256}})\]\]>|(?P<x>{xt}{{12,256}})[ \t]*</)"#
    );
    let line = format!(r#"["']?[ \t]*[CE][ \t]*{}"#, LINE_VALUE.replace("VALUE", "l"));
    format!("{key}(?:{quoted}|{app}|{k8s_line}|{line}|{unquoted}|{element})")
}

fn unbounded(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after.find('}').filter(|&e| after[..e].bytes().all(|b| b.is_ascii_digit() || b == b','));
        match end.map(|e| (&after[..e], e)) {
            Some((body, e)) if !body.is_empty() && !body.starts_with(',') => {
                let (min, range) = body.split_once(',').map_or((body, false), |(min, _)| (min, true));
                let min: usize = min.parse().expect("repetition count");
                match (range, min >= 12) {
                    (true, _) => out.push_str(&format!("{{{min},}}")),
                    (false, true) => out.push_str("{12,}"),
                    (false, false) => out.push_str(&format!("{{{min}}}")),
                }
                rest = &after[e + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

static RULES: OnceLock<Rules> = OnceLock::new();

const TOKEN_LITERALS: &[(&str, &[&str])] = &[
    ("private-key", &["-----BEGIN "]),
    ("aws-access-key-id", &["AKIA", "ASIA", "ABIA", "ACCA"]),
    ("github-token", &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
    ("gitlab-token", &["glpat-"]),
    ("slack-token", &["xox"]),
    ("stripe-secret-key", &["k_live_"]),
    ("anthropic-api-key", &["sk-ant-"]),
    ("openai-api-key", &["sk-"]),
    ("google-api-key", &["AIza"]),
    ("jwt", &["eyJ"]),
    ("url-password", &["://", r":\/\/"]),
];

fn token_literals() -> &'static aho_corasick::AhoCorasick {
    static FINDER: OnceLock<aho_corasick::AhoCorasick> = OnceLock::new();
    FINDER.get_or_init(|| {
        aho_corasick::AhoCorasick::new(TOKEN_LITERALS.iter().flat_map(|(_, l)| l.iter())).expect("token literals")
    })
}

fn keyword_parts() -> &'static aho_corasick::AhoCorasick {
    static FINDER: OnceLock<aho_corasick::AhoCorasick> = OnceLock::new();
    FINDER.get_or_init(|| {
        aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .build(KEYWORD_PARTS)
            .expect("keyword parts")
    })
}

/// Compile the rules on another thread, for a command that may scan soon: the token rules take 2 to 3 ms to compile (the assignment rule's are compiled when a keyword is first found), about what the rest of a one-file commit's scan of the working copy takes, which it overlaps. A scan that comes first waits for that compilation instead of starting its own (`OnceLock`); a thread that cannot be started changes nothing.
#[cfg(feature = "os")]
pub fn prepare() {
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if RULES.get().is_none() && !STARTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        let _ = std::thread::Builder::new().name("veil-scanner".into()).spawn(|| {
            rules();
        });
    }
}

fn rules() -> &'static Rules {
    RULES.get_or_init(|| {
        let r = |name, pattern: &str, before, after, check| Rule {
            name,
            pattern: pattern.to_string(),
            before,
            after,
            check,
        };
        use Check as C;
        use Edge as E;
        let tokens = vec![
            r("private-key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", E::None, E::None, C::PemHeader),
            r("aws-access-key-id", r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}", E::UpperDigit, E::UpperDigit, C::None),
            r("github-token", r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}", E::Alnum, E::None, C::None),
            r("gitlab-token", r"glpat-[A-Za-z0-9_\-]{20,255}", E::Alnum, E::None, C::None),
            r("slack-token", r"xox[baprs]-[A-Za-z0-9\-]{10,255}", E::Alnum, E::None, C::None),
            r("stripe-secret-key", r"[sr]k_live_[0-9A-Za-z]{20,255}", E::Alnum, E::None, C::None),
            r("anthropic-api-key", r"sk-ant-[A-Za-z0-9_\-]{32,255}", E::Alnum, E::None, C::None),
            r("openai-api-key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,255}", E::Alnum, E::None, C::Entropy(3.5)),
            r("google-api-key", r"AIza[0-9A-Za-z_\-]{35}", E::Alnum, E::Base64Url, C::None),
            r("jwt", r"eyJ[A-Za-z0-9_\-]{10,256}\.eyJ[A-Za-z0-9_\-]{10,64}", E::Alnum, E::None, C::Jwt),
            r(
                "url-password",
                r#":(?://|\\/\\/)[^\s:/?#@'"<>]{0,128}:(?P<pw>[^\s/?#@'"<>]{8,128})@[A-Za-z0-9\[]"#,
                E::None,
                E::None,
                C::UrlPassword,
            ),
        ];
        let assignment = r("generic-secret-assignment", &assignment_pattern(), E::None, E::None, C::Assignment);
        let alternation: Vec<String> = tokens.iter().enumerate().map(|(i, t)| format!("(?P<t{i}>{})", t.pattern)).collect();
        let token_pattern = alternation.join("|");
        let token_re = compile(&token_pattern);
        Rules {
            token_groups: (0..tokens.len()).map(|i| group(&token_re, &format!("t{i}"))).collect(),
            token_values: vec![group(&token_re, "pw")],
            assignments: OnceLock::new(),
            token_re,
            token_pattern,
            token_caps: OnceLock::new(),
            tokens,
            assignment,
        }
    })
}

pub fn looks_binary(data: &[u8]) -> bool {
    data.iter().take(8000).any(|&b| b == 0)
}

fn shannon_entropy(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in s {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

const ENGLISH_MIN: usize = 8;

const BIGRAMS: [[u8; 26]; 26] = [
    *b"bfggbcfbfadhghafahghedddea", // a
    *b"fcdbeaaaedafbbecaeeceaaada", // b
    *b"gaecgbbgeaffcchcafdgebaada", // c
    *b"fccehcbagaaeccfbaeecebbaca", // d
    *b"gdghffecdacgfhdfeihhdedgda", // e
    *b"eaccffbagaaeabfbaedeeaaaca", // f
    *b"dabbgaceeaadcedbaeecdaaaaa", // g
    *b"gabbfaaaeabccbfaadcecaaaba", // h
    *b"fegffefababgfigfbfggaeadae", // i
    *b"baaacaaabaaaaacaaabacaaaaa", // j
    *b"dabbfabbeaacabbbabdbbabaaa", // k
    *b"gccehcbbhabgccgdabefecaafa", // l
    *b"gdachaaafabddbffaaeceaaaba", // m
    *b"gbgggehbfbddcefdacgheebaca", // n
    *b"deffbdebdadffhefahfffefdab", // o
    *b"gbccgdbdeaafbbfeagefeabada", // p
    *b"aaaaaaaaaaaaaaaabbbafaaaaa", // q
    *b"hceeidebgaddfehdafggedcaea", // r
    *b"ebfdhccfgadedcffccghfbcaea", // s
    *b"gcedidbghaaedcgeagffebcafb", // t
    *b"efededdaeaaffgcfafffaaaaaa", // u
    *b"faaagaaaeaaaaacaaaaaaaaaaa", // v
    *b"eabbeaaceaabaddaaddaaaaaaa", // w
    *b"cadbdcaadaabcabdaabeaaacca", // x
    *b"bbbbcaaacaaccdbeabddaabaaa", // y
    *b"caaaeaaacaaaaabaaabaaaaaaa", // z
];

fn english_like(letters: &[u8]) -> bool {
    let mut score = 0i32;
    let pairs = letters.len().saturating_sub(1) as i32;
    for (i, w) in letters.windows(2).enumerate() {
        let hump = w[1].is_ascii_uppercase()
            && (w[0].is_ascii_lowercase() || letters.get(i + 2).is_some_and(u8::is_ascii_lowercase));
        if !hump {
            let row = &BIGRAMS[(w[0].to_ascii_lowercase() - b'a') as usize];
            score += i32::from(row[(w[1].to_ascii_lowercase() - b'a') as usize]) - i32::from(b'e');
        }
    }
    let lower = letters.len() >= 12 && letters.iter().all(u8::is_ascii_lowercase);
    score * if lower { 2 } else { 1 } >= if lower { pairs } else { 0 }
}

fn plain_case(word: &[u8]) -> bool {
    const TWO: &[&[u8; 2]] = &[
        b"on", b"no", b"id", b"of", b"to", b"in", b"by", b"is", b"at", b"or", b"up", b"do", b"go", b"my", b"if", b"as", b"be", b"an", b"it",
        b"we", b"me", b"so", b"us", b"db", b"io", b"ok", b"os", b"ui", b"js", b"ip", b"tx", b"rx", b"ts", b"ms", b"vm", b"fs", b"fn",
    ];
    let runs: Vec<&[u8]> = word.chunk_by(|a, b| a.is_ascii_uppercase() == b.is_ascii_uppercase()).collect();
    runs.iter().enumerate().all(|(i, run)| {
        let last = i + 1 == runs.len();
        match run[0].is_ascii_uppercase() {
            true => last || run.len() == 1 || run.len() >= 3,
            false => i == 0 || last || run.len() >= 2 || TWO.iter().any(|w| **w == [runs[i - 1][runs[i - 1].len() - 1].to_ascii_lowercase(), run[0]]),
        }
    })
}

fn wordlike(seg: &[u8], english: bool) -> bool {
    if number(seg) {
        return true;
    }
    let letters = seg.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let (word, digits) = seg.split_at(letters);
    if !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if english && word.len() >= ENGLISH_MIN {
        return plain_case(word) && english_like(word);
    }
    if word.is_empty() || word.iter().all(u8::is_ascii_uppercase) {
        return true;
    }
    !word.windows(2).any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase())
}

fn number(seg: &[u8]) -> bool {
    let digits = seg.iter().take_while(|b| b.is_ascii_digit()).count();
    let (int, suffix) = seg.split_at(digits);
    if int.is_empty() {
        return false;
    }
    let hex = int == b"0" && suffix.first().is_some_and(|b| matches!(b, b'x' | b'X')) && suffix[1..].iter().all(u8::is_ascii_hexdigit);
    let typed = [&b"u8"[..], b"u16", b"u32", b"u64", b"u128", b"usize", b"i8", b"i16", b"i32", b"i64", b"i128", b"isize", b"f32", b"f64", b"l", b"ul", b"ll", b"ull", b"u", b"f", b"d", b"n"]
        .iter()
        .any(|t| suffix.eq_ignore_ascii_case(t));
    let exp = suffix.first().is_some_and(|b| matches!(b, b'e' | b'E')) && suffix.len() > 1 && suffix[1..].iter().all(u8::is_ascii_digit);
    suffix.is_empty() || hex || typed || exp
}

fn identifier(v: &[u8]) -> bool {
    v.split(|b| matches!(b, b'.' | b'_' | b'-' | b':' | b'/')).all(|s| wordlike(s, true))
}

fn plausible_value(v: &[u8]) -> bool {
    let v = match unquote(trim_code_end(v)) {
        u if u.len() < trim_code_end(v).len() => u,
        _ => unquote(v),
    };
    if v.is_empty()
        || v.iter().filter(|&&b| b >= 0x80).count() * 2 >= v.len()
        || !v.iter().any(u8::is_ascii_alphabetic)
        || whole_reference(trim_code_end(v))
        || not_a_secret(v)
    {
        return false;
    }
    let rest = strip_templates(v);
    let rest = match &rest {
        Some(rest) if rest.len() < 8 => return false,
        Some(rest) => rest.as_slice(),
        None => v,
    };
    let rest = trim_code_end(rest);
    let rest = rest.strip_prefix(b"&mut ").or_else(|| rest.strip_prefix(b"&")).or_else(|| rest.strip_prefix(b"*")).unwrap_or(rest);
    !identifier(rest) && shannon_entropy(v) >= min_entropy(v)
}

fn key_value(v: &[u8]) -> bool {
    let u = trim_code_end(unquote(v));
    let hex = u.iter().all(u8::is_ascii_hexdigit);
    plausible_value(v) && u.len() >= if hex { 32 } else { 16 } && !uuid(u)
}

fn uuid(v: &[u8]) -> bool {
    v.len() == 36 && v.iter().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() })
}

fn wordy(v: &[u8]) -> bool {
    if v.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let letters = v.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let in_words: usize = v
        .split(|b| !b.is_ascii_alphabetic())
        .flat_map(words)
        .filter(|w| w.len() >= 3 && plain_case(w) && english_like(w))
        .map(<[u8]>::len)
        .sum();
    letters > 0 && in_words * 3 >= letters * 2
}

fn min_entropy(v: &[u8]) -> f64 {
    let len = (v.len() as f64).log2();
    if v.iter().all(u8::is_ascii_hexdigit) {
        (len - 1.8).min(2.9)
    } else if v.iter().all(u8::is_ascii_lowercase) {
        (len - 1.4).min(3.2) // 26 symbols: 2.6 at 16 letters
    } else {
        (len - 1.0).min(3.2)
    }
}

fn unquote(v: &[u8]) -> &[u8] {
    for q in [&b"\\\""[..], b"\\'", b"&quot;", b"&apos;", b"&#39;", b"&#34;", b"&#x27;", b"&#x22;"] {
        if let Some(inner) = v.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    v
}

fn app_password(v: &[u8]) -> bool {
    let letters: Vec<u8> = v.iter().copied().filter(|&b| b != b' ').collect();
    let sequence = letters.windows(2).filter(|w| w[1] == w[0].wrapping_add(1)).count();
    letters.iter().all(u8::is_ascii_lowercase)
        && !english_like(&letters)
        && sequence * 2 < letters.len()
        && shannon_entropy(&letters) >= min_entropy(&letters)
}

fn app_password_shape(m: &[u8]) -> bool {
    let m = m.trim_ascii_end();
    let m = m.strip_suffix(b"\"").or_else(|| m.strip_suffix(b"'")).unwrap_or(m);
    m.len() >= 19 && m[m.len() - 19..].iter().enumerate().all(|(i, b)| if i % 5 == 4 { *b == b' ' } else { b.is_ascii_alphabetic() })
}

fn whole_reference(v: &[u8]) -> bool {
    let name = |n: &[u8], extra: &[u8]| {
        !n.is_empty()
            && n.iter().all(|b| b.is_ascii_alphanumeric() || extra.contains(b))
            && n.split(|b| !b.is_ascii_alphanumeric()).all(|s| wordlike(s, true) && plain_case(&s[..s.iter().take_while(|b| b.is_ascii_alphabetic()).count()]))
    };
    match v {
        [b'<', inner @ .., b'>'] => name(inner, b"_-. "),
        [b'%', inner @ .., b'%'] => name(inner, b"_"),
        [b'$', rest @ ..] => name(rest, b"_.-:>[]'\"/"),
        [b'@' | b'*' | b'&', rest @ ..] => name(rest, b"_.-/"),
        [b'!', rest @ ..] => {
            let tag = rest.strip_prefix(b"!").unwrap_or(rest);
            (1..=16).contains(&tag.len()) && tag.iter().all(u8::is_ascii_alphabetic) && plain_case(tag) && english_like(tag)
        }
        [b':', rest @ ..] => name(rest, b"_"),
        _ => false,
    }
}

fn strip_templates(v: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut i, mut any) = (0, false);
    while i < v.len() {
        match template_end(&v[i..]) {
            Some(n) => {
                any = true;
                i += n;
            }
            None => {
                out.push(v[i]);
                i += 1;
            }
        }
    }
    any.then_some(out)
}

fn template_end(s: &[u8]) -> Option<usize> {
    let close = |open: usize, closer: &[u8]| s[open..].windows(closer.len()).position(|w| w == closer).map(|p| open + p + closer.len());
    let named = |open: usize, then: &[u8]| {
        let rest = &s[open..];
        let n = rest.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')).count();
        let name = &rest[..n];
        name.first().is_some_and(|b| !b.is_ascii_digit())
            && name.split(|&b| b == b'.').all(|w| w.is_empty() || identifier(w))
            && rest.get(n).is_some_and(|b| then.contains(b))
    };
    match s {
        [b'{', b'{', ..] | [b'$', b'{', b'{', ..] => close(2, b"}}"),
        [b'{', b'%', ..] => close(2, b"%}"),
        [b'<', b'%', ..] => close(2, b"%>"),
        [b'$', b'{', ..] if named(2, b"}:-=?+#%/^,@[") => close(2, b"}"),
        [b'#' | b'%' | b'@', b'{', ..] if named(2, b"}[(") => close(2, b"}"),
        [b'$', b'(', ..] if named(2, b")") => close(2, b")"),
        [b'%', b'(', ..] if named(2, b")") => close(2, b")").map(|n| n + usize::from(s.get(n).is_some_and(u8::is_ascii_alphabetic))),
        _ => None,
    }
}

fn not_a_secret(v: &[u8]) -> bool {
    const CRYPT: &[&str] = &[
        "1", "2a", "2b", "2x", "2y", "5", "6", "7", "y", "gy", "apr1", "md5", "sha1", "bcrypt", "scrypt", "argon2i", "argon2d", "argon2id",
        "pbkdf2", "pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512",
    ];
    const DJANGO: &[&str] = &["pbkdf2_sha256", "pbkdf2_sha1", "argon2", "bcrypt_sha256", "bcrypt", "scrypt", "sha1", "md5", "unsalted_md5", "unsalted_sha1", "crypt"];
    const SCHEMES: &[&str] = &[
        "ssha", "sha", "ssha256", "ssha384", "ssha512", "sha256", "sha384", "sha512", "md5", "smd5", "crypt", "bcrypt", "scrypt", "argon2",
        "pbkdf2", "pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512", "cipher",
    ];
    let prefix = |from: usize, end: u8, names: &[&str]| {
        v[from..].iter().position(|&b| b == end).is_some_and(|n| names.iter().any(|w| w.as_bytes().eq_ignore_ascii_case(&v[from..from + n])))
    };
    let hash = || v.iter().filter(|&&b| b == b'$').count() >= 2 && v.iter().all(|b| b.is_ascii_alphanumeric() || b"$./=,+-_".contains(b));
    (v[0] == b'$' && prefix(1, b'$', CRYPT) && hash())
        || (prefix(0, b'$', DJANGO) && hash())
        || (v[0] == b'{' && prefix(1, b'}', SCHEMES))
        || v.starts_with(b"vault:v")
        || v.starts_with(b"AQICAH")
        || json(v)
        || timestamp(v)
        || code_like(v)
        || expression(v)
}

fn json(v: &[u8]) -> bool {
    let v = v.strip_suffix(b",").unwrap_or(v);
    ((v.starts_with(b"{\"") || v.starts_with(b"{\\\"")) && v.ends_with(b"}")) || (v.starts_with(b"[\"") && v.ends_with(b"]"))
}

#[inline(never)]
fn expression(v: &[u8]) -> bool {
    let v = v.strip_suffix(b";").or_else(|| v.strip_suffix(b",")).unwrap_or(v);
    let mut p = Expr { v, i: 0, structure: false };
    p.term(0) && p.i == v.len() && p.structure
}

struct Expr<'a> {
    v: &'a [u8],
    i: usize,
    /// Has it seen a call, an index or a list?
    structure: bool,
}

impl Expr<'_> {
    const DEPTH: usize = 16;

    fn peek(&self) -> Option<u8> {
        self.v.get(self.i).copied()
    }

    fn eat(&mut self, s: &[u8]) -> bool {
        let ok = self.v[self.i..].starts_with(s);
        if ok {
            self.i += s.len();
        }
        ok
    }

    fn term(&mut self, depth: usize) -> bool {
        if depth > Self::DEPTH {
            return false;
        }
        if matches!(self.peek(), Some(b'&' | b'*' | b'!')) {
            self.i += 1;
        }
        let ok = match self.peek() {
            Some(b'(') => self.list(b')', depth),
            Some(b'[') => {
                self.structure = true;
                self.list(b']', depth)
            }
            Some(b'"' | b'\'') => self.string(),
            Some(b'-') => {
                self.i += 1;
                return self.peek().is_some_and(|b| b.is_ascii_digit()) && self.number();
            }
            Some(b) if b.is_ascii_digit() => return self.number(),
            Some(b'b' | b'r' | b'u' | b'f' | b'B' | b'R' | b'U' | b'F')
                if (1..=2).any(|n| self.v.get(self.i + n).is_some_and(|b| matches!(b, b'"' | b'\'')) && self.v[self.i..self.i + n].iter().all(|b| b"brufBRUF".contains(b))) =>
            {
                while !matches!(self.peek(), Some(b'"' | b'\'')) {
                    self.i += 1;
                }
                self.string()
            }
            Some(_) => self.name(),
            None => false,
        };
        if !ok {
            return false;
        }
        loop {
            if self.eat(b".") || self.eat(b"::") || self.eat(b"->") {
                if !self.name() {
                    return false;
                }
            } else if matches!(self.peek(), Some(b'(' | b'[')) {
                self.structure = true;
                let close = if self.peek() == Some(b'(') { b')' } else { b']' };
                if !self.list(close, depth) {
                    return false;
                }
            } else if self.peek() == Some(b'?') {
                self.i += 1;
            } else {
                return true;
            }
        }
    }

    fn list(&mut self, close: u8, depth: usize) -> bool {
        self.i += 1;
        while self.peek() != Some(close) {
            let at = self.i;
            if !(self.name() && self.eat(b"=") && self.peek() != Some(b'=')) {
                self.i = at;
            }
            if !self.term(depth + 1) {
                return false;
            }
            if !self.eat(b",") {
                break;
            }
        }
        self.eat(&[close])
    }

    fn name(&mut self) -> bool {
        let rest = &self.v[self.i..];
        let n = rest.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')).count();
        let name = &rest[..n];
        let ok = name.first().is_some_and(|b| !b.is_ascii_digit())
            && name.split(|b| matches!(b, b'_' | b'$')).all(|w| wordlike(w, true));
        self.i += n;
        ok
    }

    fn number(&mut self) -> bool {
        let rest = &self.v[self.i..];
        let n = rest.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
        self.i += n;
        number(&rest[..n])
    }

    fn string(&mut self) -> bool {
        let q = self.v[self.i];
        let Some(n) = memchr::memchr(q, &self.v[self.i + 1..]) else { return false };
        let inner = &self.v[self.i + 1..self.i + 1 + n];
        self.i += n + 2;
        inner.len() < 8 || identifier(inner)
    }
}

fn timestamp(v: &[u8]) -> bool {
    let d = |r: std::ops::Range<usize>| v.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    d(0..4) && v.get(4) == Some(&b'-') && d(5..7) && v.get(7) == Some(&b'-') && d(8..10)
}

fn code_like(raw: &[u8]) -> bool {
    let v = trim_code_end(raw);
    let goes_on = matches!(raw.last(), Some(b'(' | b',' | b'\\'));
    let ident = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let name_before = |end: usize| v[..end].iter().rev().take_while(|b| ident(b)).count();
    let word = |w: &[u8], min: usize| {
        w.iter().filter(|b| b.is_ascii_alphabetic()).count() >= min
            && w.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && w.iter().all(ident)
            && w.split(|&b| b == b'_').all(|p| {
                let letters = &p[..p.iter().take_while(|b| b.is_ascii_alphabetic()).count()];
                plain_case(letters) && english_like(letters)
            })
    };
    let closes = |from: usize| goes_on || v[from..].contains(&b')');
    let method = |i: usize| {
        v[i] == b'.' && i > 0 && (ident(&v[i - 1]) || b")]\"'".contains(&v[i - 1])) && {
            let n = v[i + 1..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
            let name = &v[i + 1..i + 1 + n];
            n >= 4 && name[0].is_ascii_lowercase() && word(name, 4) && v.get(i + 1 + n) == Some(&b'(') && closes(i + 1 + n)
        }
    };
    let member = |i: usize| {
        v[i] == b')' && v.get(i + 1) == Some(&b'.') && v[i + 2..].iter().take_while(|b| b.is_ascii_alphabetic()).count() >= 2 && {
            let mut depth = 0usize;
            let open = (0..i).rev().find(|&j| match v[j] {
                b')' => {
                    depth += 1;
                    false
                }
                b'(' if depth == 0 => true,
                b'(' => {
                    depth -= 1;
                    false
                }
                _ => false,
            });
            open.is_some_and(|j| word(&v[j - name_before(j)..j], 3))
        }
    };
    if (0..v.len()).any(|i| method(i) || member(i)) {
        return true;
    }
    if let Some(open) = v.iter().position(|&b| b == b'(') {
        if goes_on && name_before(open) == open && word(&v[..open], ENGLISH_MIN) {
            return true;
        }
    }
    let generic = v.last() == Some(&b'>');
    if !matches!(v.last(), Some(b')' | b']' | b'>')) {
        return false;
    }
    let mut depth = Vec::new();
    for (i, &b) in v.iter().enumerate() {
        let arrow = i > 0 && matches!(v[i - 1], b'-' | b'=');
        let closes = match b {
            b'(' | b'[' => {
                depth.push(b);
                None
            }
            b'<' if generic => {
                depth.push(b);
                None
            }
            b')' => Some(b'('),
            b']' => Some(b'['),
            b'>' if generic && !arrow => Some(b'<'),
            _ => None,
        };
        if closes.is_some() && depth.pop() != closes {
            return false;
        }
    }
    if !depth.is_empty() {
        return false;
    }
    let opener = |b: &u8| matches!(b, b'(' | b'[') || (generic && *b == b'<');
    let Some(open) = v.iter().position(opener) else { return false };
    let head = v[..open].strip_prefix(b"&mut ").unwrap_or(&v[..open]);
    let sigils = head.iter().take_while(|b| b"&*<".contains(b)).count();
    let head = &head[sigils..];
    if head.is_empty() {
        return sigils > 0 && v[open] == b'['; // `&[u8]`
    }
    let mut parts = Vec::new();
    let mut rest = head;
    loop {
        let n = rest.iter().take_while(|b| ident(b) || **b == b'$').count();
        let (part, after) = rest.split_at(n);
        parts.push(part.strip_prefix(b"$").unwrap_or(part));
        let after = after.strip_prefix(b"!").unwrap_or(after);
        match [&b"."[..], b"::", b"->"].into_iter().find(|s| after.starts_with(s)) {
            Some(sep) => rest = &after[sep.len()..],
            None if after.is_empty() => break,
            None => return false,
        }
    }
    let type_name = parts.last().is_some_and(|p| p.first().is_some_and(u8::is_ascii_uppercase));
    if raw.ends_with(b";") && parts.iter().all(|p| p.len() >= 2) && head.len() >= 3 {
        return true;
    }
    match (generic, parts.as_slice()) {
        (true, _) => {
            const SHORT: &[&[u8]] = &[b"Rc", b"Arc", b"Box", b"Vec", b"Cow", b"Fn", b"Ref", b"Pin", b"Map", b"Set", b"std"];
            type_name && parts.iter().all(|p| word(p, 4) || SHORT.contains(p))
        }
        (false, [one]) => word(one, 4) || *one == b"ENC",
        (false, _) => parts.iter().all(|p| !p.is_empty() && (word(p, 0) || p.len() <= 3)),
    }
}

fn trim_code_end(v: &[u8]) -> &[u8] {
    let n = v.iter().rev().take_while(|b| b"?!,;([{\\".contains(b)).count();
    &v[..v.len() - n]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    /// Not a credential (`csrf_token`, `password_hash`, `primary_key`).
    No,
    /// A credential: its value is judged by [`plausible_value`].
    Credential,
    /// A `<word>_key` that may be a secret (`MAPBOX_KEY`, `stripeKey`): its value is judged by [`key_value`].
    Generic,
    /// A credential found by a rule added in scanner v6 (`githubToken`, `apiKeyProd`, `LICENSE_KEY`, `DB_PWD`, see [`credential_key`]): its value is held to more than [`plausible_value`] (see `search_with`).
    Strict,
    /// A credential found by an older rule, written in camelCase (`dbPassword`, `apiKey`, `_authToken`): held to what `Key::Strict` is, except that an unquoted value in code counts (`.npmrc`'s `//host/:_authToken=…`, `?accessToken=…` in a URL, kwargs), as it did before scanner v6 (BUG-487).
    Hump,
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn camel(text: &[u8], i: usize) -> bool {
    let (a, b) = (text[i - 1], text[i]);
    b.is_ascii_uppercase()
        && (a.is_ascii_lowercase() || a.is_ascii_digit() || (a.is_ascii_uppercase() && text.get(i + 1).is_some_and(u8::is_ascii_lowercase)))
}

fn word_start(lower: &[u8], text: &[u8], i: usize) -> bool {
    i == 0 || !word_byte(lower[i - 1]) || camel(text, i)
}

fn word_before<'a>(lower: &'a [u8], text: &[u8], end: usize) -> &'a [u8] {
    let mut j = end;
    while j > 0 && word_byte(lower[j - 1]) {
        j -= 1;
        if word_start(lower, text, j) {
            break;
        }
    }
    &lower[j..end]
}

fn suffix_start(lower: &[u8], end: usize, name: &str) -> Option<usize> {
    let mut j = end;
    for (n, w) in name.split('_').rev().enumerate() {
        if n > 0 && j > 0 && lower[j - 1] == b'_' {
            j -= 1;
        }
        match j.checked_sub(w.len()) {
            Some(i) if &lower[i..j] == w.as_bytes() => j = i,
            _ => return None,
        }
    }
    Some(j)
}

fn ends_with_words(lower: &[u8], text: &[u8], end: usize, name: &str) -> bool {
    suffix_start(lower, end, name).is_some_and(|j| word_start(lower, text, j))
}

fn words(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|b| matches!(b, b'_' | b'-')).flat_map(|part| {
        let mut from = 0;
        let mut i = 1;
        std::iter::from_fn(move || {
            while i < part.len() {
                let at = i;
                i += 1;
                if camel(part, at) {
                    let w = &part[from..at];
                    from = at;
                    return Some(w);
                }
            }
            (from < part.len()).then(|| {
                let w = &part[from..];
                from = part.len();
                w
            })
        })
    })
}

fn glued_ok(glued: &[u8], last: u8) -> bool {
    let plural = plural_len(glued, last);
    let before = if plural > 0 { glued[plural - 1] } else { last };
    match glued.get(plural) {
        None => true,
        Some(b) => b.is_ascii_uppercase() && (before.is_ascii_lowercase() || before.is_ascii_digit()),
    }
}

fn plural_len(glued: &[u8], last: u8) -> usize {
    match glued {
        [b's'] => 1,
        [b'S'] if last.is_ascii_uppercase() => 1,
        [b's', next, ..] if next.is_ascii_uppercase() => 1,
        _ => glued.iter().take(3).take_while(|b| b.is_ascii_digit()).count(),
    }
}

fn rejected_by_context(lower: &[u8], text: &[u8], kw: usize) -> bool {
    if kw == 0 || !word_byte(lower[kw - 1]) || camel(text, kw) {
        return false;
    }
    let at = &lower[kw..];
    let (k, names): (&[u8], &[&str]) = match () {
        _ if at.starts_with(b"token") => (b"token", &[]),
        _ if at.starts_with(b"pwd") => (b"pwd", &[]),
        _ if at.starts_with(b"key") => (b"key", KEY_NAMES),
        _ if at.starts_with(b"salt") => (b"salt", SALT_NAMES),
        _ => return false,
    };
    !compound(lower, kw, k) && !names.iter().any(|n| ends_with_words(lower, text, kw, n))
}

fn compound(lower: &[u8], kw: usize, k: &[u8]) -> bool {
    let end = if kw > 0 && lower[kw - 1] == b'_' { kw - 1 } else { kw };
    COMPOUNDS.iter().filter(|(c, _)| c.as_bytes() == k).flat_map(|(_, names)| names.iter())
        .any(|name| suffix_start(lower, end, name).is_some())
}

fn credential_key(caps: &regex::bytes::Captures, g: &AssignGroups, lower: &[u8], text: &[u8]) -> Key {
    let kw = caps.get(g.kw).expect("keyword group");
    let k = kw.as_bytes();
    let ident = |b: &u8| word_byte(*b);
    let after_ident = kw.start() > 0 && word_byte(lower[kw.start() - 1]);
    let before = &lower[kw.start().saturating_sub(256)..kw.start()];
    let identified = k.starts_with(b"identified");
    let sql = caps.get(g.sql);
    let yes = |b: bool| if b { Key::Credential } else { Key::No };
    if identified || sql.is_some() {
        let Some(sql) = sql else { return Key::No };
        if caps.get(g.s).is_none() || sql.start() != kw.end() || after_ident {
            return Key::No;
        }
        let words = before.trim_ascii_end();
        let word = |w: &[u8]| words.strip_suffix(w).is_some_and(|r| !r.last().is_some_and(ident));
        return yes(identified || (k == b"password" && (word(b"with") || word(b"encrypted"))));
    }
    let word_end = match kw.start().checked_sub(1) {
        Some(i) if lower[i] == b'_' => Some(i),
        _ if after_ident && camel(text, kw.start()) => Some(kw.start()),
        _ => None,
    };
    let compound = compound(lower, kw.start(), k);
    let at_hump = word_end == Some(kw.start());
    let hump = at_hump && !compound;
    if hump && word_before(lower, text, kw.start()).len() < 2 {
        return Key::No;
    }
    let mut kind = Key::Credential;
    let mut old_rule = matches!(k, b"password" | b"passwd") || compound || (matches!(k, b"secret" | b"token") && !after_ident);
    if k == b"token" && word_end.is_some_and(|e| TOKEN_NOT_CREDENTIAL.iter().any(|w| w.as_bytes() == word_before(lower, text, e))) {
        return Key::No;
    }
    if !compound && matches!(k, b"secret" | b"token" | b"pwd") {
        if after_ident && word_end.is_none() {
            return Key::No; // `mytoken`, `topsecret`, `OLDPWD`
        }
        if hump || k == b"pwd" {
            kind = Key::Strict; // (`pwd.getpwuid(…)` in Python)
        }
    } else if !compound && caps.get(g.gk).is_some() {
        let end = word_end.unwrap_or(kw.start());
        let names = if k == b"salt" { SALT_NAMES } else { KEY_NAMES };
        if !names.iter().any(|n| ends_with_words(lower, text, end, n)) {
            let Some(end) = word_end else { return Key::No };
            if k == b"salt" {
                return Key::No;
            }
            if MORE_KEY_NAMES.iter().any(|n| ends_with_words(lower, text, end, n)) {
                kind = Key::Strict;
            } else {
                let word = word_before(lower, text, end);
                if word.len() < 2 || KEY_NOT_CREDENTIAL.iter().any(|w| w.as_bytes() == word) {
                    return Key::No;
                }
                kind = Key::Generic;
            }
        } else {
            old_rule = true; // (as before scanner v6: `appKey`)
        }
    }
    let sfx_end = caps.get(g.sfx).map_or(kw.end(), |m| m.end());
    let tail = &text[kw.end()..sfx_end];
    let glued = &tail[..tail.iter().position(|b| matches!(b, b'_' | b'-')).unwrap_or(tail.len())];
    if !glued_ok(glued, text[kw.end() - 1]) {
        return Key::No; // `tokenizer`, `passwordless`
    }
    let is = |w: &[u8], list: &[&str]| list.iter().any(|n| n.as_bytes().eq_ignore_ascii_case(w));
    if words(tail).any(|w| is(w, NOT_A_CREDENTIAL)) {
        return Key::No;
    }
    if kind == Key::Generic && words(tail).any(|w| is(w, &["password", "passwd", "pwd", "secret", "token"])) {
        return Key::No;
    }
    let camel_tail = glued[plural_len(glued, text[kw.end() - 1])..].iter().any(u8::is_ascii_uppercase);
    if kind != Key::Credential || at_hump || camel_tail {
        let start = kw.start() - text[kw.start().saturating_sub(64)..kw.start()].iter().rev().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
        let keyword_words = words(&text[kw.range()]).all(|w| w.len() >= 2);
        if !keyword_words || !words(&text[start..sfx_end]).all(|w| wordlike(w, false)) {
            return Key::No;
        }
        if kind == Key::Credential && (at_hump || camel_tail) {
            kind = if camel_tail || !old_rule { Key::Strict } else { Key::Hump };
        }
    }
    if let Some(el) = caps.get(g.el) {
        let name = before.iter().rposition(|b| !(ident(b) || matches!(b, b'_' | b'-' | b'.' | b':')));
        if caps.get(g.ek).is_some() {
            let attr = |i: usize| {
                let b = before[..=i].strip_suffix(b"\"").or_else(|| before[..=i].strip_suffix(b"'"));
                let b = b.map(<[u8]>::trim_ascii_end).and_then(|b| b.strip_suffix(b"=").or_else(|| b.strip_suffix(&[CONFIG_EQUALS])));
                let b = b.map(<[u8]>::trim_ascii_end).unwrap_or(&[]);
                [&b"key"[..], b"name"].iter().any(|a| b.strip_suffix(*a).is_some_and(|r| r.last().is_some_and(u8::is_ascii_whitespace)))
            };
            return if name.is_some_and(attr) { kind } else { Key::No };
        }
        let ok = match el.as_bytes().starts_with(b"</key>") {
            true => name.is_some_and(|i| before[..=i].ends_with(b"<key>")),
            false => name.is_some_and(|i| before[i] == b'<'),
        };
        return if ok { kind } else { Key::No };
    }
    kind
}

fn assignment_value(caps: &regex::bytes::Captures, g: &AssignGroups, text: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut span = g.values.iter().find_map(|&i| caps.get(i))?.range();
    let line = g.line.iter().any(|&i| caps.get(i).is_some());
    if line && !config_line(text, caps.get(g.kw).expect("keyword group").start()) {
        span.end = span.start + code_token(&text[span.clone()])?;
    } else if line || g.k8s.iter().any(|&i| caps.get(i).is_some()) {
        let r = line_value(&text[span.clone()]);
        span = span.start + r.start..span.start + r.end;
    }
    if text[span.start] == b':' && text[span.start - 1] == b':' {
        return None;
    }
    let kw = caps.get(g.kw).expect("keyword group").start();
    let key = kw - text[..kw].iter().rev().take(256).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count();
    if key > 0 && matches!(text[key - 1], b'?' | b'&') {
        if let Some(n) = memchr::memchr(b'&', &text[span.clone()]) {
            span.end = span.start + n;
        }
    }
    if [g.u, g.ut].iter().any(|&i| caps.get(i).is_some()) {
        let blanks = text[span.end..].iter().take(64).take_while(|b| matches!(b, b' ' | b'\t')).count();
        let after = &text[span.end + blanks..];
        if after.first() == Some(&b'=') && !matches!(after.get(1), Some(b'=' | b'>')) {
            return None;
        }
    }
    Some(span)
}

fn line_value(v: &[u8]) -> std::ops::Range<usize> {
    let bare = v.strip_suffix(b",").or_else(|| v.strip_suffix(b";")).unwrap_or(v);
    let quoted = bare.len() > 1 && matches!(bare[0], b'"' | b'\'') && bare.last() == Some(&bare[0]);
    let end = if quoted { bare.len() - 1 } else { v.strip_suffix(b"\"").or_else(|| v.strip_suffix(b"'")).unwrap_or(v).len() };
    usize::from(quoted)..end
}

fn line_value_rejected(text: &[u8], kw: usize, rest: &[u8], config: bool) -> bool {
    if rest.len() < 12 || rest.iter().any(u8::is_ascii_whitespace) {
        return false;
    }
    let key = kw - text[..kw].iter().rev().take(256).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count();
    if key > 0 && matches!(text[key - 1], b'?' | b'&') {
        return false;
    }
    let line = match config {
        true => &rest[line_value(rest)],
        false => &rest[..code_token(rest).unwrap_or(rest.len())],
    };
    let token = rest[0] != b':' && rest.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&*+./:=?@^_~|-".contains(b));
    (line.is_empty() || !plausible_value(line)) && (!token || !plausible_value(rest))
}

fn code_token(v: &[u8]) -> Option<usize> {
    let n = v.iter().take_while(|b| b.is_ascii_alphanumeric() || b"!#$%&*+./:=?@^_~|-".contains(b)).count();
    (n >= 12 && v.get(n).is_none_or(|b| b.is_ascii_whitespace() || b",;)]}\"'".contains(b))).then_some(n)
}

fn value_start(m: &[u8]) -> Option<usize> {
    let mut i = m.iter().take_while(|&&b| word_byte(b) || matches!(b, b'_' | b'-')).count();
    i += usize::from(matches!(m.get(i), Some(b'"' | b'\'')));
    let blanks = |i: usize| i + m[i..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    i = blanks(i);
    let sep = [&b":="[..], b"C=", b"=>", b"E>", b":", b"C", b"=", b"E"].into_iter().find(|s| m[i..].starts_with(s))?;
    Some(blanks(i + sep.len()))
}

fn config_line(text: &[u8], kw: usize) -> bool {
    let from = kw.saturating_sub(256);
    let before = &text[from..kw];
    let line = match before.iter().rposition(|&b| b == b'\n' || b == 0) {
        Some(i) => &before[i + 1..],
        None if from == 0 => before,
        None => return false,
    };
    let mut s = line.trim_ascii_start();
    for p in [&b"export "[..], b"set ", b"ENV ", b"ARG ", b"-"] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.trim_ascii_start();
            break;
        }
    }
    let s = s.strip_prefix(b"\"").or_else(|| s.strip_prefix(b"'")).unwrap_or(s);
    s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn url_syntax(prev: Option<u8>, text: &[u8], m: std::ops::Range<usize>) -> bool {
    let scheme = prev.is_some_and(|b| b.is_ascii_graphic());
    let bytes = &text[m.clone()];
    if !scheme || bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok() || memchr::memchr(0, &text[m.start.saturating_sub(4096)..(m.end + 4096).min(text.len())]).is_none()
}

fn plausible_url_password(v: &[u8]) -> bool {
    let decoded = percent_decode(v);
    let v = decoded.as_slice();
    if v.is_empty() || matches!(v[0], b'*' | b'[') || whole_reference(v) {
        return false;
    }
    let stripped = strip_templates(v);
    let v = match &stripped {
        Some(rest) if rest.len() < 4 => return false,
        Some(rest) => rest.as_slice(),
        None => v,
    };
    let identifier = v.split(|b| matches!(b, b'.' | b'_' | b'-' | b':')).all(|s| wordlike(s, false));
    !identifier && shannon_entropy(v) >= 2.5
}

fn percent_decode(v: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        match (v[i], v.get(i + 1).and_then(|&b| hex(b)), v.get(i + 2).and_then(|&b| hex(b))) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn identifier_like(s: &[u8]) -> bool {
    s.split(|&b| matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'"' | b'\'') || b.is_ascii_whitespace())
        .all(|s| wordlike(s, true))
}

fn pem_body_prefix(rest: &[u8]) -> bool {
    rest.get(..32).is_some_and(|prefix| prefix.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
}

fn pem_body_follows(rest: &[u8]) -> bool {
    let rest = rest.strip_prefix(b"\r").unwrap_or(rest);
    let Some(rest) = rest.strip_prefix(b"\n") else { return false };
    rest.starts_with(b"Proc-Type:") || pem_body_prefix(rest)
}

fn escaped_pem_body_follows(rest: &[u8]) -> bool {
    let rest = rest.strip_prefix(b"\\r").unwrap_or(rest);
    let Some(rest) = rest.strip_prefix(b"\\n") else { return false };
    pem_body_prefix(rest)
}

const JWT_MAX: usize = 64 << 10;

fn jwt_tail(rest: &[u8]) -> bool {
    let b64 = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let payload = rest.iter().take(JWT_MAX).take_while(|b| b64(b)).count();
    let Some(sig) = rest[payload..].strip_prefix(b".") else { return false };
    sig.iter().take(10).take_while(|b| b64(b)).count() >= 10
}

fn redact(s: &[u8]) -> String {
    let s = String::from_utf8_lossy(s);
    let visible: String = s.chars().take(4).collect();
    format!("{visible}…({} chars)", s.chars().count())
}

const MAX_FINDINGS: usize = 16;
const CHUNK: usize = 256 << 10;
const OVERLAP: usize = 16 << 10;

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct Hit {
    rule: &'static str,
    offset: usize,
    excerpt: String,
}

fn search_tokens(hay: &[u8], from: usize, limit: usize, stripped: bool, out: &mut Vec<Hit>) {
    if !token_literals().is_match(hay) {
        return;
    }
    search_all_tokens(hay, from, limit, stripped, out);
}

#[cfg(test)]
thread_local! {
    static FULL_TOKEN_SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn search_all_tokens(hay: &[u8], from: usize, limit: usize, stripped: bool, out: &mut Vec<Hit>) {
    #[cfg(test)]
    FULL_TOKEN_SEARCHES.set(FULL_TOKEN_SEARCHES.get() + 1);
    let rules = rules();
    search_with(&rules.token_re, &|| rules.token_caps(), &rules.token_values, None, stripped, hay, hay, from..limit, out, |caps| {
        let i = rules.token_groups.iter().position(|&g| caps.get(g).is_some()).expect("one alternative matched");
        &rules.tokens[i]
    });
}

fn search_assignments(text: &[u8], lower: &[u8], keywords: Option<(usize, usize)>, from: usize, limit: usize, out: &mut Vec<Hit>) {
    let Some((first, last)) = keywords else { return };
    let hay = &lower[..(last + OVERLAP).min(lower.len())];
    let rules = rules();
    let a = rules.assignments();
    search_with(&a.re, &|| &a.caps, &a.groups.values, Some(&a.groups), false, hay, text, from.max(first)..limit.min(hay.len()), out, |_| {
        &rules.assignment
    });
}

/// How much work a search may spend *again* (on bytes it has already searched or matched, after restarting inside a rejected match) per byte of its input before `search_with` gives up on it (`scan-limit`). Work is counted in units of about a nanosecond: a byte searched again is 1, starting such a search `FIND_COST` (256), a byte whose capture groups are computed again `CAPTURE_COST` (160). Work done once per byte is bounded by the input itself and not counted. Ordinary text does almost no work again; crafted input that hits the limit is still scanned at 25+ MiB/s.
pub const WORK_FACTOR: usize = 16;
const WORK_SLACK: usize = 4 << 20;
const FIND_COST: usize = 256;
const CAPTURE_COST: usize = 160;

#[allow(clippy::too_many_arguments)]
fn search_with<'r>(
    re: &Regex,
    caps_re: &dyn Fn() -> &'r Regex,
    values: &[usize],
    assign: Option<&AssignGroups>,
    stripped: bool,
    hay: &[u8],
    text: &[u8],
    range: std::ops::Range<usize>,
    out: &mut Vec<Hit>,
    rule_of: impl Fn(&regex::bytes::Captures) -> &'r Rule,
) {
    let mut found = 0;
    let (mut at, limit) = (range.start, range.end);
    let budget = WORK_FACTOR * hay.len() + WORK_SLACK;
    let (mut work, mut searched, mut captured) = (0usize, 0usize, 0usize);
    while at < limit {
        let Some(whole) = re.find_at(hay, at) else { break };
        if whole.start() >= limit {
            break;
        }
        if at < searched {
            work += searched.min(whole.end()) - at + FIND_COST;
        }
        searched = searched.max(whole.end());
        if work > budget {
            out.push(Hit {
                rule: "scan-limit",
                offset: whole.start(),
                excerpt: "crafted input? the scanner's work limit was reached here".to_string(),
            });
            break;
        }
        let restart = whole.start() + 1;
        at = whole.end().max(whole.start() + 1);
        let retry_inside = |at: &mut usize| {
            if assign.is_some() {
                if let Some(m) = keyword_parts().find(&hay[restart..whole.end()]) {
                    *at = restart + m.start();
                }
            } else if token_literals().is_match(&hay[restart..whole.end()]) {
                *at = restart;
            }
        };
        let prev = whole.start().checked_sub(1).map(|i| text[i]);
        let next = text.get(whole.end()).copied();
        if assign.is_some() && (hay[whole.end() - 1] == b'\n' || whole.end() == hay.len()) {
            let m = &hay[whole.range()];
            if let Some(v) = value_start(m) {
                let rest = &text[whole.start() + v..whole.end()];
                let rest_trimmed = rest.strip_suffix(b"\n").unwrap_or(rest);
                let rest_trimmed = rest_trimmed.strip_suffix(b"\r").unwrap_or(rest_trimmed);
                let rest_app = match rest_trimmed.last() {
                    Some(b',' | b';' | b')' | b']' | b'}') => &rest_trimmed[..rest_trimmed.len() - 1],
                    _ => rest_trimmed,
                };
                let is_quoted_or_app = matches!(rest_trimmed.first(), Some(b'"' | b'\'' | b'`'))
                    || matches!(rest_trimmed.last(), Some(b'"' | b'\'' | b'`'))
                    || app_password_shape(rest_app);
                if !is_quoted_or_app {
                    let config = config_line(text, whole.start());
                    if !config && code_token(rest).is_none() {
                        at = whole.start() + v;
                        continue;
                    }
                    if line_value_rejected(text, whole.start(), rest_trimmed, config) {
                        at = whole.start() + v;
                        continue;
                    }
                }
            }
        }
        if assign.is_some() {
            let m = &text[whole.range()];
            let body = match m.last() {
                Some(b',' | b';' | b')' | b']' | b'}') => &m[..m.len() - 1],
                _ => m,
            };
            if identifier_like(body) && !app_password_shape(body) {
                retry_inside(&mut at);
                continue;
            }
        }
        work += CAPTURE_COST * captured.clamp(whole.start(), whole.end()).saturating_sub(whole.start());
        captured = captured.max(whole.end());
        if assign.is_some() && rejected_by_context(hay, text, whole.start()) {
            at = restart;
            continue;
        }
        let caps = caps_re().captures_at(&hay[..whole.end()], whole.start()).expect("the same match");
        let rule = rule_of(&caps);
        if !rule.before.allows(prev) {
            at = restart;
            continue;
        }
        if !rule.after.allows(next) {
            retry_inside(&mut at);
            continue;
        }
        let key = assign.map(|g| credential_key(&caps, g, hay, text));
        if key == Some(Key::No) {
            at = restart;
            continue;
        }
        let span = match assign {
            Some(g) => match assignment_value(&caps, g, text) {
                Some(span) => span,
                None => {
                    retry_inside(&mut at);
                    continue;
                }
            },
            None => values.iter().find_map(|&g| caps.get(g)).unwrap_or(whole).range(),
        };
        if let (Some(g), Some(Key::Generic | Key::Strict | Key::Hump)) = (assign, key) {
            let kw_end = caps.get(g.kw).expect("keyword group").end();
            let multi = [g.k8q, g.k8s[0], g.k8s[1], g.el].iter().any(|&i| caps.get(i).is_some());
            let v = &text[span.clone()];
            let literal = g.literal.iter().any(|&i| caps.get(i).is_some());
            let bare = v.strip_suffix(b";").or_else(|| v.strip_suffix(b",")).unwrap_or(v);
            let token = bare.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&*+./:=?@^_~|-".contains(b));
            let ident = whole.start() - text[..whole.start()].iter().rev().take(256).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count();
            let unquoted = [g.u, g.ut].iter().any(|&i| caps.get(i).is_some());
            let code = key != Some(Key::Hump) && unquoted && !config_line(text, whole.start()) && ident.checked_sub(1).map(|i| text[i]) != Some(b';');
            if (!multi && text[kw_end..span.start].contains(&b'\n')) || !(literal || token) || code || wordy(v) || uuid(trim_code_end(unquote(v))) {
                at = restart;
                continue;
            }
        }
        let token = &text[span];
        let ok = match rule.check {
            Check::None => true,
            Check::Entropy(min) => shannon_entropy(token) >= min,
            Check::Assignment if assign.is_some_and(|g| caps.get(g.g).is_some()) => app_password(token),
            Check::Assignment if key == Some(Key::Generic) => key_value(token),
            Check::Assignment => plausible_value(token),
            Check::UrlPassword => url_syntax(prev, text, whole.range()) && plausible_url_password(token),
            Check::PemHeader => {
                let around = &text[whole.start().saturating_sub(256)..(whole.end() + 256).min(text.len())];
                let binary = stripped || around.contains(&0);
                let rest = &text[whole.end()..];
                !binary || pem_body_follows(rest) || escaped_pem_body_follows(rest)
            }
            Check::Jwt => jwt_tail(&text[whole.end()..]),
        };
        if ok {
            out.push(Hit {
                rule: rule.name,
                offset: whole.start(),
                excerpt: redact(token),
            });
            found += 1;
            if found >= MAX_FINDINGS {
                break;
            }
        } else {
            retry_inside(&mut at);
        }
    }
}

fn newlines(s: &[u8]) -> usize {
    s.iter().filter(|&&b| b == b'\n').count()
}

fn nul_padded(chunk: &[u8], window: &[u8], bom: bool) -> bool {
    if bom {
        return true;
    }
    let nuls = memchr::memchr_iter(0, chunk).count();
    nuls > 0 && nuls * 32 >= chunk.len() || utf16_run(window)
}

const UTF16_RUN: usize = 8;

fn utf16_run(data: &[u8]) -> bool {
    let text = |b: u8| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e);
    let unit = |z: usize, k: usize, le: bool| {
        let n = z + 2 * k;
        match le {
            true => n < data.len() && data[n] == 0 && text(data[n - 1]),
            false => n + 1 < data.len() && data[n] == 0 && text(data[n + 1]),
        }
    };
    memchr::memchr_iter(0, data).any(|z| {
        data.get(z + 2) == Some(&0)
            && ((z > 0 && (0..UTF16_RUN).all(|k| unit(z, k, true))) || (0..UTF16_RUN).all(|k| unit(z, k, false)))
    })
}

#[derive(Clone, Copy)]
struct Units {
    size: usize,
    ascii: usize,
}

fn units_of(window: &[u8], at: usize) -> Option<Units> {
    let mut c = [0usize; 4];
    for z in memchr::memchr_iter(0, window) {
        c[(at + z) % 4] += 1;
    }
    let n: usize = c.iter().sum();
    let few = |k: usize| k * 16 <= n;
    let many = |k: usize| k * 4 >= n;
    let units = |size, ascii| Some(Units { size, ascii });
    match () {
        _ if n < 8 => None,
        _ if few(c[0] + c[2]) => units(2, 0),
        _ if few(c[1] + c[3]) => units(2, 1),
        _ if few(c[0]) && many(c[2]) && many(c[3]) => units(4, 0),
        _ if few(c[3]) && many(c[0]) && many(c[1]) => units(4, 3),
        _ => None,
    }
}

fn strip_nuls(out: &mut Vec<u8>, data: &[u8], from: usize, to: usize, units: Option<Units>) {
    let keep = |out: &mut Vec<u8>, bytes: &[u8]| out.extend(bytes.iter().copied().filter(|&b| b != 0));
    let Some(Units { size, ascii }) = units else {
        return keep(out, &data[from..to]);
    };
    let is_ascii = |unit: &[u8]| unit.iter().enumerate().all(|(i, &b)| i == ascii || b == 0);
    let text = |k: usize| {
        data.get(k..k + size)
            .is_some_and(|unit| is_ascii(unit) && matches!(unit[ascii], b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
    };
    let first = from.next_multiple_of(size).min(to);
    keep(out, &data[from..first]);
    let mut k = first;
    while k + size <= to {
        let unit = &data[k..k + size];
        if is_ascii(unit) {
            if unit[ascii] != 0 {
                out.push(unit[ascii]);
            }
        } else if (k >= size && text(k - size)) || text(k + size) {
            out.push(b' ');
        } else {
            keep(out, unit);
        }
        k += size;
    }
    keep(out, &data[k..to]);
}

fn lowercase_into(buf: &mut Vec<u8>, s: &[u8]) -> Option<(usize, usize)> {
    buf.clear();
    buf.extend(s.iter().map(|&b| if b == b'-' { b'_' } else { b.to_ascii_lowercase() }));
    let mark = |buf: &mut Vec<u8>, line: usize| {
        match key_separator(&s[line..]) {
            Ok(i) => {
                buf[line + i] = if s[line + i] == b':' { CONFIG_COLON } else { CONFIG_EQUALS };
                dots_to_underscores(&mut buf[line..line + i]);
            }
            Err(first) if s.get(line + first) == Some(&b'<') => xml_key_attributes(buf, s, line),
            Err(_) => {}
        }
    };
    let finder = keyword_parts();
    let mut pos = 0;
    let mut first = None;
    while let Some((start, end)) = finder.find(&buf[pos..]).map(|m| (pos + m.start(), pos + m.end())) {
        first.get_or_insert(start);
        let from = start.saturating_sub(256);
        match memchr::memrchr2(b'\n', 0, &buf[from..start]) {
            Some(i) => mark(buf, from + i + 1),
            None if from == 0 => mark(buf, 0),
            None => {}
        }
        pos = memchr::memchr(b'\n', &buf[end..]).map_or(buf.len(), |i| end + i + 1);
    }
    first.map(|first| (first, pos))
}

fn dots_to_underscores(key: &mut [u8]) {
    key.iter_mut().filter(|b| **b == b'.').for_each(|b| *b = b'_');
}

#[inline(never)]
fn xml_key_attributes(buf: &mut [u8], s: &[u8], line: usize) {
    let end = (line + 512).min(s.len());
    for i in memchr::memchr2_iter(b'=', b'\n', &s[line..end]).map(|i| line + i) {
        if s[i] == b'\n' {
            break;
        }
        let q = match s[..end].get(i + 1) {
            Some(&q) if q == b'"' || q == b'\'' => q,
            _ => continue,
        };
        let name = &buf[line..i];
        let attr = [&b"key"[..], b"name"].iter().any(|a| name.strip_suffix(*a).is_some_and(|r| r.last().is_some_and(u8::is_ascii_whitespace)));
        if attr {
            let open = i + 2;
            if let Some(n) = memchr::memchr(q, &s[open..end]) {
                dots_to_underscores(&mut buf[open..open + n]);
            }
        }
    }
}

const KEYWORD_PARTS: &[&str] = &["password", "passwd", "secret", "token", "key", "salt", "pwd", "identified"];

const CONFIG_COLON: u8 = b'C';
const CONFIG_EQUALS: u8 = b'E';

fn key_separator(line: &[u8]) -> Result<usize, usize> {
    let line = &line[..line.len().min(512)];
    const BLANK: u8 = 1; // ` \t\r\x0c`
    const KEY: u8 = 2; // `[A-Za-z0-9_.-]`
    const SPACE: u8 = 4; // ` \t`
    static CLASS: [u8; 256] = {
        let mut t = [0u8; 256];
        let mut b = 0;
        while b < 256 {
            let c = b as u8;
            if matches!(c, b' ' | b'\t') {
                t[b] = BLANK | SPACE;
            } else if matches!(c, b'\r' | b'\x0c') {
                t[b] = BLANK;
            } else if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-') {
                t[b] = KEY;
            }
            b += 1;
        }
        t
    };
    let skip = |mut i: usize, class: u8| {
        while i < line.len() && CLASS[line[i] as usize] & class != 0 {
            i += 1;
        }
        i
    };
    let mut i = skip(0, BLANK);
    let first = i;
    match line.get(i) {
        Some(b'-') => i = skip(i + 1, BLANK),
        Some(b'e') if line[i..].starts_with(b"export ") => i = skip(i + 7, BLANK),
        Some(b's') if line[i..].starts_with(b"set ") => i = skip(i + 4, BLANK),
        Some(b'E') if line[i..].starts_with(b"ENV ") => i = skip(i + 4, BLANK),
        Some(b'A') if line[i..].starts_with(b"ARG ") => i = skip(i + 4, BLANK),
        _ => {}
    }
    let quote = |i: usize| i + usize::from(matches!(line.get(i), Some(b'"' | b'\'')));
    i = skip(quote(i), KEY);
    i = skip(quote(i), SPACE);
    if matches!(line.get(i), Some(b':' | b'=')) {
        Ok(i)
    } else {
        Err(first)
    }
}

fn text_line(line: &[u8]) -> bool {
    std::str::from_utf8(line).is_ok_and(|s| !s.chars().any(|c| c.is_control() && c != '\t' && c != '\r'))
}

fn nul_separated_lines(data: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    memchr::memchr(0, data)?;
    let short = |b: u8| matches!(b, b'\t' | b'\r' | 0x20..=0x7e);
    let is_text = |line: &[u8]| if line.len() == 1 { short(line[0]) } else { text_line(line) };
    let (mut text, mut other) = (0usize, 0usize);
    let mut start = 0;
    for end in memchr::memchr_iter(0, data) {
        let line = &data[start..end];
        if !line.is_empty() {
            if is_text(line) {
                if line.len() >= 2 {
                    text += line.len();
                }
            } else {
                other += line.len();
                if other * 2 > data.len() {
                    return None; // text can no longer be half
                }
            }
        }
        start = end + 1;
    }
    other += data.len() - start;
    if text == 0 || text < other {
        return None;
    }
    let mut lines = Vec::new();
    let mut start = 0;
    for end in memchr::memchr_iter(0, data) {
        let line = &data[start..end];
        if !line.is_empty() && is_text(line) {
            lines.push((start, line));
        }
        start = end + 1;
    }
    Some(lines)
}

fn scan_nul_separated(data: &[u8]) -> Vec<Finding> {
    let Some(lines) = nul_separated_lines(data) else { return Vec::new() };
    let mut found = Vec::new();
    let (mut lower, mut hits) = (Vec::new(), Vec::new());
    for order in [false, true] {
        let mut text = Vec::new();
        let mut starts = Vec::with_capacity(lines.len());
        let mut push = |(at, line): &(usize, &[u8])| {
            starts.push((text.len(), *at));
            text.extend_from_slice(line);
            text.push(b'\n');
        };
        match order {
            false => lines.iter().for_each(&mut push),
            true => lines.iter().rev().for_each(&mut push),
        }
        let mut start = 0;
        while start < text.len() && found.len() < MAX_FINDINGS {
            let end = (start + CHUNK).min(text.len());
            let from = line_start(&text, start);
            let window = &text[from..(end + OVERLAP).min(text.len())];
            hits.clear();
            search_tokens(window, start - from, end - from, true, &mut hits);
            let keywords = lowercase_into(&mut lower, window);
            search_assignments(window, &lower, keywords, start - from, end - from, &mut hits);
            for h in hits.drain(..) {
                let at = from + h.offset;
                let i = starts.partition_point(|&(t, _)| t <= at) - 1;
                let line = 1 + newlines(&data[..starts[i].1]);
                let f = Finding { rule: h.rule, line, excerpt: h.excerpt };
                if !found.contains(&f) {
                    found.push(f);
                }
            }
            start = end;
        }
    }
    found
}

fn line_start(data: &[u8], start: usize) -> usize {
    let from = start.saturating_sub(LINE_LOOKBACK);
    memchr::memrchr(b'\n', &data[from..start]).map_or(from, |i| from + i + 1)
}

const LINE_LOOKBACK: usize = 2048;

/// Scan file content for likely credentials.
pub fn scan(data: &[u8]) -> Vec<Finding> {
    let mut hits = Vec::new();
    search_tokens(data, 0, data.len(), false, &mut hits);

    let bom = data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]);
    let mut stripped_found: Vec<Finding> = Vec::new();
    let (mut pos, mut line) = (0, 1);
    let (mut lower, mut stripped, mut chunk_hits) = (Vec::new(), Vec::new(), Vec::new());
    let mut start = 0;
    while start < data.len() && hits.len() + stripped_found.len() < MAX_FINDINGS {
        let end = (start + CHUNK).min(data.len());
        let window_end = (end + OVERLAP).min(data.len());
        let from = line_start(data, start);
        let window = &data[from..window_end];
        let keywords = lowercase_into(&mut lower, window);
        chunk_hits.clear();
        search_assignments(window, &lower, keywords, start - from, end - from, &mut chunk_hits);
        hits.extend(chunk_hits.drain(..).map(|h| Hit { offset: h.offset + from, ..h }));

        let window = &data[start..window_end];
        if nul_padded(&data[start..end], window, bom) {
            stripped.clear();
            let units = units_of(window, start);
            strip_nuls(&mut stripped, data, from, start, units);
            let first = stripped.len();
            strip_nuls(&mut stripped, data, start, end, units);
            let limit = stripped.len();
            strip_nuls(&mut stripped, data, end, window_end, units);
            let keywords = lowercase_into(&mut lower, &stripped);
            search_tokens(&stripped, first, limit, true, &mut chunk_hits);
            search_assignments(&stripped, &lower, keywords, first, limit, &mut chunk_hits);
            if !chunk_hits.is_empty() {
                line += newlines(&data[pos..from]);
                pos = from;
                for h in chunk_hits.drain(..) {
                    stripped_found.push(Finding {
                        rule: h.rule,
                        line: line + newlines(&stripped[..h.offset]),
                        excerpt: h.excerpt,
                    });
                }
            }
        }
        start = end;
    }

    if hits.len() + stripped_found.len() < MAX_FINDINGS {
        stripped_found.extend(scan_nul_separated(data));
    }

    hits.sort_by_key(|h| h.offset);
    let (mut pos, mut line) = (0, 1);
    let mut found: Vec<Finding> = Vec::new();
    for h in hits {
        line += newlines(&data[pos..h.offset]);
        pos = h.offset;
        found.push(Finding { rule: h.rule, line, excerpt: h.excerpt });
    }
    for f in stripped_found {
        if !found.contains(&f) {
            found.push(f);
        }
    }
    found.sort_by_key(|f| f.line);
    let mut lines = Vec::new();
    found.retain(|f| {
        if f.rule != rules().assignment.name {
            return true;
        }
        let first = !lines.contains(&f.line);
        lines.push(f.line);
        first
    });
    found.truncate(MAX_FINDINGS);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_token_prefix_holds_one_of_its_rules_literals() {
        use regex_syntax::hir::literal::{ExtractKind, Extractor};
        let rules = rules();
        let names: Vec<&str> = rules.tokens.iter().map(|t| t.name).collect();
        let listed: Vec<&str> = TOKEN_LITERALS.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, listed, "TOKEN_LITERALS must list every token rule, in order");
        for (t, (_, literals)) in rules.tokens.iter().zip(TOKEN_LITERALS) {
            let hir = regex_syntax::ParserBuilder::new().utf8(false).unicode(false).build().parse(&t.pattern).unwrap();
            let seq = Extractor::new().kind(ExtractKind::Prefix).extract(&hir);
            let prefixes = seq.literals().unwrap_or_else(|| panic!("{}: its prefixes are not a finite set", t.name));
            assert!(!prefixes.is_empty(), "{}", t.name);
            for p in prefixes {
                let p = p.as_bytes();
                assert!(
                    literals.iter().any(|l| p.windows(l.len()).any(|w| w == l.as_bytes())),
                    "{}: prefix {:?} holds none of {literals:?}",
                    t.name,
                    String::from_utf8_lossy(p)
                );
            }
        }
    }

    fn seeded(mut x: u64) -> impl FnMut() -> u64 {
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    #[test]
    fn token_literal_check_finds_what_the_full_search_finds() {
        let pieces: &[&str] = &[
            "AKIA", "AKIAIOSFODNN7EXAMPLE", "ASIA", "ghp_", "gho_", "gh", "ghp", "github_pat_", "glpat-", "glpat", "xox", "xoxb-",
            "sk_live_", "rk_live_", "k_live", "sk-", "sk-ant-", "sk-proj-", "AIza", "eyJ", "eyJhbGciOiJIUzI1NiJ9", ".", "://", ":\\/\\/",
            ":/", "@db", "@", "-----BEGIN ", "-----BEGIN RSA PRIVATE KEY-----", "PRIVATE KEY-----", "user:", "hunter2hunter2",
            "Xk9mQ2vL7pR4wZt8uY3nXk9mQ2vL7pR4wZt8", "0123456789ABCDEF", "abcdefghijklmnopqrstuvwxyz0123456789", "_", "-", " ", "\n", "\0",
            "\u{9ad8}", "\u{FF}",
        ];
        let mut next = seeded(0x2545_f491_4f6c_dd1d);
        let mut found = 0;
        for _ in 0..20_000 {
            let n = 1 + next() % 12;
            let mut text = Vec::new();
            for _ in 0..n {
                text.extend_from_slice(pieces[(next() % pieces.len() as u64) as usize].as_bytes());
            }
            let (mut a, mut b) = (Vec::new(), Vec::new());
            search_tokens(&text, 0, text.len(), false, &mut a);
            search_all_tokens(&text, 0, text.len(), false, &mut b);
            found += b.len();
            assert_eq!(a, b, "{:?}", String::from_utf8_lossy(&text));
        }
        assert!(found > 1000, "the inputs exercise the rules: {found} findings");
    }

    #[test]
    fn literal_check_skips_plain_text_and_keeps_utf16_tokens() {
        FULL_TOKEN_SEARCHES.set(0);
        for text in ["change 1 0.123\n", "fn main() {}\n", "password = \"Xk9mQ2vL7pR4wZt8uY3n\"\n"] {
            let mut hits = Vec::new();
            search_tokens(text.as_bytes(), 0, text.len(), false, &mut hits);
            assert!(hits.is_empty());
        }
        assert_eq!(FULL_TOKEN_SEARCHES.get(), 0);
        let token = b"AKIAIOSFODNN7EXAMPLE";
        let mut hits = Vec::new();
        search_tokens(token, 0, token.len(), false, &mut hits);
        assert_eq!(FULL_TOKEN_SEARCHES.get(), 1);
        assert_eq!(hits.len(), 1);
        let utf16: Vec<u8> = "token AKIAIOSFODNN7EXAMPLE\n".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(!scan(&utf16).is_empty(), "a UTF-16 token is still found");
        assert!(!scan(b"x = 1\nkey AKIAIOSFODNN7EXAMPLE\n").is_empty());
    }

    #[test]
    fn token_literal_check_adversarial_windows() {
        let pieces: &[&[u8]] = &[
            b"AKIA", b"akia", b"AKIA\nIOSFODNN7EXAMPLE", b"AKIAIOSFODNN7EXAMPLE", b"ASIAIOSFODNN7EXAMPLE", b"ACCAIOSFODNN7EXAMPLE",
            b"ABIAIOSFODNN7EXAMPLE", b"AK\0IA", b"A\0K\0I\0A\0", b"GHP_", b"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            b"ghs_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", b"github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789aBcDeFgHiJkLmNoPqRs",
            b"glpat-aBcDeFgHiJkLmNoPqRsT", b"xoxb-1234567890-abc", b"xoxp-", b"XOXB-", b"sk_live_aBcDeFgHiJkLmNoPqRsT",
            b"rk_live_aBcDeFgHiJkLmNoPqRsT", b"sk-ant-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345", b"sk-proj-Xk9mQ2vL7pR4wZt8uY3nXk9mQ2vL7pR4",
            b"sk-Xk9mQ2vL7pR4wZt8uY3nXk9mQ2vL7pR4wZt8", b"SK-", b"s\xc2\xadk-", b"AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz012345678",
            b"aiza", b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_nature-123", b"eyj", b"postgres://app:hunter2hunter2@db",
            b"postgres:\\/\\/app:hunter2hunter2@db", b"postgres:%2F%2Fapp:hunter2hunter2@db", b":/\\/", b"\xef\xbc\x9a//",
            b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN\tRSA PRIVATE KEY-----", b"-----begin ", b"-----BEGIN ", b"\xff\xfe",
            b"\0", b"\0\0\0", b"\n", b"\r\n", b" ", b"_", b"-", b".", b"@", b":", b"//", b"Xk9mQ2vL7pR4wZt8uY3n", b"\xe2\x80\x8b",
        ];
        let mut next = seeded(0x9e37_79b9_7f4a_7c15);
        let mut found = 0;
        for round in 0..30_000 {
            let n = 1 + next() % 16;
            let mut text = Vec::new();
            for _ in 0..n {
                text.extend_from_slice(pieces[(next() % pieces.len() as u64) as usize]);
            }
            let stripped = round % 3 == 0;
            if stripped {
                text.retain(|&b| b != 0);
            }
            let from = (next() as usize) % (text.len() + 1);
            let limit = from + (next() as usize) % (text.len() - from + 1);
            let (mut a, mut b) = (Vec::new(), Vec::new());
            search_tokens(&text, from, limit, stripped, &mut a);
            search_all_tokens(&text, from, limit, stripped, &mut b);
            assert_eq!(a, b, "{:?} {from}..{limit} stripped={stripped}", String::from_utf8_lossy(&text));
            found += b.len();
        }
        assert!(found > 2000, "the inputs exercise the rules: {found} findings");
        for token in ["AKIAIOSFODNN7EXAMPLE", "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "postgres://app:hunter2hunter2@db.example"] {
            let line = format!("value {token}\n");
            let le: Vec<u8> = line.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let be: Vec<u8> = [0xfe, 0xff].into_iter().chain(line.encode_utf16().flat_map(|u| u.to_be_bytes())).collect();
            let u32le: Vec<u8> = line.chars().flat_map(|c| (c as u32).to_le_bytes()).collect();
            for data in [le, be, u32le] {
                assert!(!scan(&data).is_empty(), "{token} in {:?}", &data[..8]);
            }
        }
    }

    const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBGqZt3YkVvQ2mR8sXlN0pWcF4hTj7uK9eAoD1bLyS6xQAAAJgVb1oKFW9a
-----END OPENSSH PRIVATE KEY-----
";

    fn swap(text: &str, reversed: bool) -> Vec<u8> {
        let mut out = b"b0VIM 9.1".to_vec();
        out.resize(1024, 0);
        out.extend_from_slice(&[b't', b'p', 0, 0, 7, 0, 0, 0, 0x10, 0x20, 0, 0]);
        out.resize(2048, 0);
        let mut lines: Vec<&str> = text.lines().collect();
        if reversed {
            lines.reverse();
        }
        for l in lines {
            out.extend_from_slice(l.as_bytes());
            out.push(0);
        }
        out
    }

    #[test]
    fn nul_separated_text_is_scanned() {
        for reversed in [false, true] {
            let f = scan(&swap(PEM, reversed));
            assert!(f.iter().any(|f| f.rule == "private-key"), "reversed: {reversed}: {f:?}");
            let f = scan(&swap("x = 1\nDB_PASSWORD=Xk9mQ2vL7pR4wZt8\n", reversed));
            assert!(!f.is_empty(), "reversed: {reversed}");
        }
        let f = scan(&swap("-----BEGIN RSA PRIVATE KEY-----\nPEM_read_bio\n", false));
        assert!(f.is_empty(), "{f:?}");
        assert!(scan(&swap("hello\nworld\n", true)).is_empty());
        let mut bin: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        bin.extend_from_slice(b"short\0");
        assert!(nul_separated_lines(&bin).is_none());
        let utf16: Vec<u8> = "some text in UTF-16".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(nul_separated_lines(&utf16).is_none());
        assert!(nul_separated_lines(b"no nul at all").is_none());
    }

    #[test]
    fn detects_common_secrets() {
        assert_eq!(scan(b"key = AKIAIOSFODNN7EXAMPLE\n")[0].rule, "aws-access-key-id");
        assert_eq!(
            scan(b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc")[0].line,
            2
        );
        assert!(!scan(br#"password = "Xk9#mQ2$vL7pR4wZ""#).is_empty());
        assert!(scan(br#"password = "aaaaaaaaaaaaaaaa""#).is_empty(), "low entropy ignored");
        assert!(scan(b"fn main() { println!(\"hello\"); }").is_empty());
    }

    #[test]
    fn token_edges() {
        assert!(!scan(b"AWS_KEY_AKIAIOSFODNN7EXAMPLE").is_empty());
        assert!(!scan(b"x=AKIAIOSFODNN7EXAMPLE;").is_empty());
        assert!(scan(b"XAKIAIOSFODNN7EXAMPLE").is_empty(), "inside a longer upper-case word");
        assert!(scan(b"AKIAIOSFODNN7EXAMPLEXY").is_empty(), "too long for a key id");
        assert!(!scan(b"task-0123456789abcdefghijABCDEFGHIJ_sk-0a9Zb8Yc7Xd6We5Vf4Ug3Th2Si1Rj0Qk").is_empty());
    }

    #[test]
    fn pem_headers_in_binaries_need_key_material() {
        let header = b"-----BEGIN OPENSSH PRIVATE KEY-----";
        let mut constant = b"\x7fELF\0\0".to_vec();
        constant.extend_from_slice(header);
        constant.extend_from_slice(b"\n\0-----END OPENSSH PRIVATE KEY-----\n\0");
        assert!(scan(&constant).is_empty(), "a string constant in a program");
        let mut embedded = b"\x7fELF\0\0".to_vec();
        embedded.extend_from_slice(header);
        embedded.extend_from_slice(b"\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz\n\0");
        assert!(!scan(&embedded).is_empty(), "a real key compiled into a binary");
    }

    #[test]
    fn assignment_values() {
        for v in [&b"Xk9mQ2vL7pR4wZt8"[..], b"9f86d081884c7d659a2feaa0c55ad015", b"123e4567-e89b-12d3-a456-426614174000"] {
            assert!(plausible_value(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [
            &b"settings.SECRET_KEY"[..],
            b"os.environ.API_KEY_V2",
            b"your-api-key-goes-here",
            b"this.accessToken",
            b"/run/secrets/db_password",
            b"${DB_PASSWORD}",
            b"$OAUTH_CLIENT_SECRET",
            b"*default_password",
            b"<your-password-here>",
            b"aaaaaaaaaaaaaaaa",
            b"Password123456",
            b"getPasswordFromEnv",
        ] {
            assert!(!plausible_value(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"$Xk9mQ2vL7pR4wZt8"[..], b"@Xk9mQ2vL7pR4wZt8", b"Xk9m%(Q2vL7pR4wZt8", b"Xk9m${Q2v}L7pR4wZt8", b"qzvxkwprmtfhjlnb", b"%21Xk9mQ2vL7"] {
            assert!(plausible_value(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"${SECRET_KEY:-development-only}"[..], b"$2b$12$KIXQJbXk9mQ2vL7pR4wZt8eOuLmNp3q", b"ENC(G6N718UuyPE5bHyWKyuLQ)", b"os.getenv(\"DB_PASSWORD\")", b"Option<String>,", b"&#39;Xk&#39;"] {
            assert!(!plausible_value(v), "{}", String::from_utf8_lossy(v));
        }
    }

    #[test]
    fn words_and_random_letters() {
        for w in [&b"getPasswordFromEnv"[..], b"XMLHttpRequest", b"CFDataCreateWithBytesNoCopy", b"defaultpassword", b"userIdField", b"posX"] {
            assert!(plain_case(w) && (w.len() < ENGLISH_MIN || english_like(w)), "{}", String::from_utf8_lossy(w));
        }
        for w in [&b"qzvxkwprmtfhjlnb"[..], b"aEMexGAnEbQWaalh", b"fgbvLiUbhfedusrH"] {
            assert!(!(plain_case(w) && english_like(w)), "{}", String::from_utf8_lossy(w));
        }
        assert!(app_password(b"qzvx kwpr mtfh jlnb"));
        assert!(!app_password(b"abcd efgh ijkl mnop") && !app_password(b"well done good luck"));
    }

    #[test]
    fn code_and_config_lines() {
        for v in [&b"input.parse()?,"[..], b"Token::Str(\"x\"),", b"SharedSecret<Kem>,", b"&[AnsiString<'_>],", b"config[\"db\"]", b"ENC(abc)", b"\"foo\".into()"] {
            assert!(code_like(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"Xk9(mQ2)vL7pR4wZt8"[..], b"aRfbG<I?oiMeN3K>", b"9g.llq(m0_D/Z>eM/0N*b[[M", b"&(OQXSGt}M@b29;DAGSdV:)"] {
            assert!(!code_like(v), "{}", String::from_utf8_lossy(v));
        }
        let at = |t: &[u8]| config_line(t, t.len());
        assert!(at(b"x\nspring.datasource.") && at(b"  - \"DB_") && at(b"export ") && at(b""));
        assert!(!at(b"x\nconnect(host, ") && !at(b"    let "));
    }

    #[test]
    fn identifier_words() {
        let w = |s: &str| words(s.as_bytes()).map(|w| String::from_utf8_lossy(w).into_owned()).collect::<Vec<_>>().join(" ");
        assert_eq!(w("passwordHashV2"), "password Hash V2");
        assert_eq!(w("DB_PASSWORD_PROD"), "DB PASSWORD PROD");
        assert_eq!(w("getHTTPClient_x"), "get HTTP Client x");
        assert_eq!(w("Hash"), "Hash");
        assert_eq!(w(""), "");
        let before = |s: &str| {
            let lower = s.to_ascii_lowercase();
            String::from_utf8_lossy(word_before(lower.as_bytes(), s.as_bytes(), s.len())).into_owned()
        };
        assert_eq!(before("nextPage"), "page");
        assert_eq!(before("NEXT_PAGE"), "page");
        assert_eq!(before("XSRF"), "xsrf");
        assert_eq!(before("x.csrf"), "csrf");
        for (g, ok) in [("", true), ("s", true), ("S", true), ("sManager", true), ("Prod", true), ("izer", false), ("2", true), ("2Prod", true), ("less", false)] {
            assert_eq!(glued_ok(g.as_bytes(), b'n'), ok, "{g}");
        }
        assert!(glued_ok(b"S", b'N') && !glued_ok(b"PROD", b'N'));
    }

    #[test]
    fn context_rejection_agrees_with_the_key_check() {
        let parts = [
            "key", "Key", "KEY", "token", "Token", "pwd", "Pwd", "salt", "Salt", "secret", "api", "Api", "app", "access", "Access", "auth",
            "client", "my", "x", "X", "whatsapp", "nonce", "_", "_", "-", "2", "s", "license", "logged", "in",
        ];
        let mut next = seeded(0x9e3779b97f4a7c15);
        let rules = rules();
        let (mut checked, mut lower) = (0, Vec::new());
        for _ in 0..20_000 {
            let n = 1 + next() % 5;
            let ident: String = (0..n).map(|_| parts[(next() % parts.len() as u64) as usize]).collect();
            let line = format!("{ident} = \"Xk9mQ2vL7pR4wZt8uY3n\"\n");
            let text = line.as_bytes();
            lowercase_into(&mut lower, text);
            for m in rules.assignments().re.find_iter(&lower) {
                if rejected_by_context(&lower, text, m.start()) {
                    let caps = rules.assignments().caps.captures_at(&lower[..m.end()], m.start()).expect("same match");
                    assert!(credential_key(&caps, &rules.assignments().groups, &lower, text) == Key::No, "{line:?} at {}", m.start());
                    checked += 1;
                }
            }
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn xml_attribute_quotes_stay_inside_the_line_window() {
        for eq in [506, 510, 511] {
            let prefix = "<password ";
            let xml = format!("{prefix}{} key=\"a.b\"/>", " ".repeat(eq - prefix.len() - 4));
            assert_eq!(xml.as_bytes()[eq], b'=');
            let mut lower = Vec::new();
            assert!(lowercase_into(&mut lower, xml.as_bytes()).is_some());
            assert_eq!(lower[eq + 3], if eq == 506 { b'_' } else { b'.' });
            assert!(scan(xml.as_bytes()).is_empty());
        }
    }

    #[test]
    fn configuration_lines_and_compounds() {
        for (line, sep) in [
            ("DB_PASSWORD=x", Some(11)),
            ("  password: x", Some(10)),
            ("export API_KEY=\"x\"", Some(14)),
            ("ENV MAPBOX_KEY=x", Some(14)),
            ("- \"githubToken\": x", Some(15)),
            ("spring.datasource.password = x", Some(27)),
            ("    let password = x;", None),
            ("x = password", Some(2)),
            ("<add key=\"x\"/>", None),
        ] {
            assert_eq!(key_separator(line.as_bytes()).ok(), sep, "{line}");
        }
        assert_eq!(key_separator(format!("{}=x", "a".repeat(600)).as_bytes()).ok(), None, "beyond 512 bytes");
        let at = |s: &str, k: &str| {
            let i = s.rfind(k).unwrap();
            compound(s.as_bytes(), i, k.as_bytes())
        };
        assert!(at("x_api_key", "key") && at("myapikey", "key") && at("aws_secret_access_key", "key") && at("clientsecret", "secret"));
        assert!(at("accesstoken", "token") && at("auth_token", "token"));
        assert!(!at("monkey", "key") && !at("mytoken", "token") && !at("topsecret", "secret"));
    }

    #[test]
    fn key_values_and_words() {
        for v in [&b"?NonExpressionParenKeyword"[..], b"D3DKMT_PRESENTHISTORYTOKEN", b"BCryptGenerateSymmetricKeyFn", b"my-app/22a0-stage-150819_185942.war", b"Ipv6CidrAssociations"] {
            assert!(wordy(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"Xk9mQ2vL7pR4wZt8uY3n"[..], b"9f86d081884c7d659a2feaa0c55ad015", b"deadbeefcafefacefeedbadc0ffee123"] {
            assert!(!wordy(v), "{}", String::from_utf8_lossy(v));
        }
        assert!(key_value(b"Xk9mQ2vL7pR4wZt8uY3n") && key_value(b"9f86d081884c7d659a2feaa0c55ad015"));
        assert!(!key_value(b"123e4567-e89b-12d3-a456-426614174000"), "a UUID");
        assert!(!key_value(b"9f86d081884c7d65"), "16 hex digits: 64 bits");
        assert!(!key_value(b"Xk9mQ2vL7pR4"), "too short");
        assert!(timestamp(b"2016-09-08T21:47:36Z") && !timestamp(b"2016-0X"));
    }

    #[test]
    fn entropy_bars() {
        assert!((min_entropy(&[b'X'; 16]) - 3.0).abs() < 1e-9);
        assert!((min_entropy(&[b'x'; 16]) - 2.6).abs() < 1e-9, "lower-case");
        assert!((min_entropy(&[b'a'; 32]) - 2.9).abs() < 1e-9, "hex");
        assert_eq!(min_entropy(&[b'X'; 64]), 3.2);
    }

    #[test]
    fn code_expressions() {
        for v in [
            &b"lookup(user)"[..],
            b"self.dirdbm[c.username]",
            b"[output_token]",
            b"len(self._input_token)",
            b"cfg.get(\"password\",default)",
            b"Jobs[-1].JobId",
            b"getpass.getpass(b'Password:')",
            b"self.get_signing_keys(refresh=True)",
            b"str(token_response);",
        ] {
            assert!(expression(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [
            &b"Xk9(mQ2)vL7pR4wZt8"[..],
            b"q8Zr4XvT2mLpW9nB7kYd3HsJ",
            b"t.mz>vn<VS99",
            b"vf<Q81(nvpF)",
            b"(OK.DZG%bqF)",
            b"p(emv)>KY*We",
            b"0(wRyqrF/Wl)",
            b"Secret(\"Xk9mQ2vL7pR4wZt8\")",
            b"self.password",
            b"a+b(c)",
        ] {
            assert!(!expression(v), "{}", String::from_utf8_lossy(v));
        }
        assert!(json(b"{\"type\":\"string\"},") && json(b"[\"a\",\"b\"]") && !json(b"{\"type\""));
    }

    #[test]
    fn line_value_rejection_agrees_with_the_full_check() {
        let keys = ["password", "DB_PASSWORD", "apiKey", "secret_key", "_authToken", "MAPBOX_KEY", "db.password", "githubToken", "API_KEYS"];
        let lines = ["{k}={v}", "  {k}: {v}", "export {k}={v}", "x = f({k}={v}", "x = f(a, {k}={v})", "GET /?{k}={v}", "//h/:{k}={v}", "  - \"{k}={v}\"", "\"{k}\": {v}"];
        let values = [
            "Xk9mQ2vL7pR4wZt8", "${DATABASE_PASSWORD}", "os.environ[\"X\"]", "lookup(user)", "<your-key-here>", "\"Xk9mQ2vL7pR4wZt8\",",
            "'q8Zr4XvT2mLpW9nB7kYd3HsJ';", "Xk9mQ2vL7pR4wZt8;", "Xk9mQ2vL7pR4wZt8,", "\"Xk9mQ2vL7pR4wZt8", "Xk9mQ2vL7pR4&a=b", "abc&x=Xk9mQ2vL7pR4wZt8",
            "self.password_value", "{\"type\":\"string\"},", "[output_token]", "Xk9(mQ2)vL7pR4wZt8", "*default_password_x", "$2b$12$KIXQJbXk9mQ2vL7pR4wZt8",
        ];
        let rules = rules();
        let (mut fired, mut compared, mut lower) = (0, 0, Vec::new());
        let sample = b"password=lookup(user)\n";
        lowercase_into(&mut lower, sample);
        let caps = rules.assignments().caps.captures(&lower).unwrap();
        assert_eq!(assignment_value(&caps, &rules.assignments().groups, sample), Some(9..21));
        for k in keys {
            for l in lines {
                for v in values {
                    let line = format!("{}\n", l.replace("{k}", k).replace("{v}", v));
                    let text = line.as_bytes();
                    lowercase_into(&mut lower, text);
                    for m in rules.assignments().re.find_iter(&lower) {
                        let Some(vs) = value_start(&lower[m.range()]).filter(|_| lower[m.end() - 1] == b'\n') else { continue };
                        let rest = &text[m.start() + vs..m.end() - 1];
                        if !line_value_rejected(text, m.start(), rest, config_line(text, m.start())) {
                            continue;
                        }
                        fired += 1;
                        let caps = rules.assignments().caps.captures_at(&lower[..m.end()], m.start()).expect("same match");
                        if let Some(span) = assignment_value(&caps, &rules.assignments().groups, text) {
                            assert!(!plausible_value(&text[span]), "{line:?}");
                            compared += 1;
                        }
                    }
                }
            }
        }
        assert!(fired > 300, "{fired}");
        assert!(compared > 100, "{compared} spans compared out of {fired} rejections");
    }

    #[test]
    fn unbounded_patterns() {
        assert_eq!(unbounded(r"a{12,256}b{256}c{0,4}d{16}e{3}f{5,}[{]x\{"), r"a{12,}b{12,}c{0,}d{12,}e{3}f{5,}[{]x\{");
    }

    #[test]
    fn utf16_layouts() {
        let le: Vec<u8> = "キーAKIA".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let units = units_of(&le.repeat(8), 0).expect("utf-16le");
        let mut out = Vec::new();
        strip_nuls(&mut out, &le, 0, le.len(), Some(units));
        assert_eq!(out, b"\xad\x30 AKIA");
    }
}

