//! Search (milestone S15; `docs/design/server/phase-3-server-history.md` §3.5): code and names, answered per viewer.

pub mod index;
pub mod pattern;
pub mod segment;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use veil_core::{object::EntryKind, ObjectId};

use self::{
    index::{flags_of, identity, read_head, read_state, text_of, Shard, CODE, NAMES},
    pattern::{extensions, has_extension, Pattern, Terms},
    segment::{tree_cmp, Budget, Doc, Holding, Segment, TEXT},
};
use crate::{
    auth::Caller,
    derive::{changes::join, lines::Lines},
    error::{Error, Result},
    query::{
        self,
        graph::{self, blocking, too_slow, G},
        parse_id,
        trees::{clean_path, Trees},
        Ask,
    },
    sync::Source,
    Hub, HubState,
};

/// The bounds of one query.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Most results of a ranked page.
    pub results: usize,
    /// Most candidate files a ranked code search reads, and bytes.
    pub confirm_files: usize,
    pub confirm_bytes: u64,
    /// Most candidate paths a name search checks.
    pub names: usize,
    /// Lines shown per ranked result.
    pub lines: usize,
    /// Most files a grep page reads, and bytes.
    pub grep_files: usize,
    pub grep_bytes: u64,
    /// Matching lines shown per file of a grep.
    pub grep_lines: usize,
    /// About the most bytes of lines a page shows.
    pub page_bytes: usize,
    /// Most bytes of one line shown.
    pub line_bytes: usize,
    pub deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            results: 100,
            confirm_files: 4_000,
            confirm_bytes: 32 << 20,
            names: 100_000,
            lines: 5,
            grep_files: 20_000,
            grep_bytes: 256 << 20,
            grep_lines: 1_000,
            page_bytes: 8 << 20,
            line_bytes: 512,
            deadline: Duration::from_secs(2),
        }
    }
}

/// The branch's index is not built yet under the accepted policy (a new branch, a new policy): it is being built; the caller tries again.
pub fn indexing() -> Error {
    Error::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "indexing",
        "this branch is being indexed for search; try again in a few seconds",
    )
}

fn shown(line: &[u8], max: usize) -> (String, bool) {
    let s = String::from_utf8_lossy(line);
    if s.len() <= max {
        return (s.into_owned(), false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

struct Opened(Vec<(Shard, Vec<Arc<Segment>>)>);

impl Opened {
    fn open(src: &Source, shards: BTreeMap<String, Shard>, b: &Budget) -> Result<Opened> {
        let mut out = Vec::new();
        for (_, s) in shards {
            let mut segs = Vec::with_capacity(s.segments.len());
            for r in &s.segments {
                b.check()?;
                segs.push(segment::load(src, &ObjectId::from_hex(&r.id).map_err(|e| Error::Other(anyhow::anyhow!("{e}")))?)?);
            }
            out.push((s, segs));
        }
        Ok(Opened(out))
    }

    fn holds(&self, path: &str) -> bool {
        self.0.iter().any(|(_, segs)| {
            for s in segs.iter().rev() {
                if s.find(path).is_some() {
                    return true;
                }
                if s.dead.contains(path) {
                    return false;
                }
            }
            false
        })
    }

    fn live_text_in(&self, only: &[String], b: &Budget) -> Result<(i64, i64)> {
        let (mut docs, mut bytes) = (0i64, 0i64);
        for (_, segs) in &self.0 {
            for i in 0..segs.len() {
                let (seg, newer) = (&segs[i], &segs[i + 1..]);
                for o in only {
                    let (lo, hi) = seg.range(o, "");
                    for d in &seg.docs[lo as usize..hi as usize] {
                        b.step(1 + newer.len() as u64)?;
                        if d.searchable() && !newer.iter().any(|n| n.shadows(&d.path)) {
                            docs += 1;
                            bytes += d.size as i64;
                        }
                    }
                }
            }
        }
        Ok((docs, bytes))
    }

    // Large and binary files have no postings, even for a query with required trigrams.
    fn skipped_files(&self, dir: &str, after: &str, viewer: &crate::perm::Viewer, b: &Budget) -> Result<bool> {
        for (_, segs) in &self.0 {
            for (i, seg) in segs.iter().enumerate() {
                if seg.skipped.is_empty() {
                    continue;
                }
                let (lo, hi) = seg.range(dir, after);
                let start = seg.skipped.partition_point(|&o| o < lo);
                for &o in &seg.skipped[start..] {
                    if o >= hi {
                        break;
                    }
                    let path = &seg.docs[o as usize].path;
                    let newer = &segs[i + 1..];
                    b.step(1 + newer.len() as u64)?;
                    if viewer.within_narrowing(path) && !newer.iter().any(|s| s.shadows(path)) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn count(&self, want: &[u32], keep: &dyn Fn(&Doc) -> bool, cap: u64, b: &Budget) -> Result<u64> {
        let mut n = 0;
        for (_, segs) in &self.0 {
            for i in 0..segs.len() {
                let mut st = Stream::new(&segs[i], &segs[i + 1..], want, ("", ""), keep);
                while n < cap && st.next(b)?.is_some() {
                    n += 1;
                }
                if n >= cap {
                    return Ok(cap);
                }
            }
        }
        Ok(n)
    }
}

struct Stream<'a> {
    seg: &'a Segment,
    newer: &'a [Arc<Segment>],
    it: Holding<'a>,
    keep: &'a dyn Fn(&Doc) -> bool,
}

impl<'a> Stream<'a> {
    fn new(seg: &'a Segment, newer: &'a [Arc<Segment>], want: &[u32], (dir, after): (&str, &str), keep: &'a dyn Fn(&Doc) -> bool) -> Stream<'a> {
        let (lo, hi) = seg.range(dir, after);
        Stream {
            seg,
            newer,
            it: Holding::new(seg, want, lo, hi),
            keep,
        }
    }

    fn next(&mut self, b: &Budget) -> Result<Option<&'a Doc>> {
        while let Some(o) = self.it.next(b)? {
            let d = &self.seg.docs[o as usize];
            b.step(1 + self.newer.len() as u64)?;
            if (self.keep)(d) && !self.newer.iter().any(|n| n.shadows(&d.path)) {
                return Ok(Some(d));
            }
        }
        Ok(None)
    }
}

struct Merge<'a> {
    streams: Vec<Stream<'a>>,
    heap: BinaryHeap<Reverse<Head<'a>>>,
    last: Option<&'a str>,
}

struct Head<'a>(&'a Doc, usize);

impl PartialEq for Head<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == std::cmp::Ordering::Equal
    }
}
impl Eq for Head<'_> {}
impl PartialOrd for Head<'_> {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Head<'_> {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        tree_cmp(&self.0.path, &o.0.path).then(self.1.cmp(&o.1))
    }
}

impl<'a> Merge<'a> {
    fn new(opened: &'a Opened, want: &[u32], range: (&str, &str), keep: &'a dyn Fn(&Doc) -> bool, b: &Budget) -> Result<Merge<'a>> {
        let mut streams = Vec::new();
        for (_, segs) in &opened.0 {
            for i in 0..segs.len() {
                streams.push(Stream::new(&segs[i], &segs[i + 1..], want, range, keep));
            }
        }
        let mut heap = BinaryHeap::with_capacity(streams.len());
        for (i, st) in streams.iter_mut().enumerate() {
            if let Some(d) = st.next(b)? {
                heap.push(Reverse(Head(d, i)));
            }
        }
        Ok(Merge { streams, heap, last: None })
    }

    fn next(&mut self, b: &Budget) -> Result<Option<&'a Doc>> {
        while let Some(Reverse(Head(d, i))) = self.heap.pop() {
            if let Some(n) = self.streams[i].next(b)? {
                self.heap.push(Reverse(Head(n, i)));
            }
            if self.last == Some(d.path.as_str()) {
                continue;
            }
            self.last = Some(&d.path);
            return Ok(Some(d));
        }
        Ok(None)
    }
}

fn branch_of(ask: &Ask, rev: Option<&str>) -> Result<String> {
    let b = rev.unwrap_or(&ask.project.default_branch).to_string();
    if parse_id(&b).is_some() {
        return Err(Error::bad_request("search covers branch tips: name a branch (grep scans other revisions)"));
    }
    Ok(b)
}

async fn shards(hub: &Arc<Hub>, ask: &Ask, kind: &'static str, branch: &str) -> Result<Option<(String, BTreeMap<String, Shard>)>> {
    let lines = Lines::new(&ask.project.policy);
    let ident = identity(&lines);
    let keys = lines.readable(&ask.project.view(&ask.viewer));
    let b = branch.to_string();
    let (head, covered, target, shards) = blocking(hub, ask.project.id, move |cx| {
        let pool = &cx.hub().db;
        let shard_branch = if kind == NAMES { "" } else { b.as_str() };
        let walked = if kind == NAMES { Some(read_head(cx, pool, index::WALK, &b)?.map(|w| w.snapshot)) } else { None };
        let (head, shards) = read_state(cx, pool, kind, shard_branch, Some(&keys))?;
        let covered = match walked {
            Some(w) => w,
            None => head.as_ref().map(|h| h.snapshot.clone()),
        };
        let target: Option<String> = cx.db(|| {
            sqlx::query_scalar("SELECT target FROM branches WHERE project_id = $1 AND name = $2 AND hidden_for_embargo IS NULL")
                .bind(cx.project())
                .bind(&b)
                .fetch_optional(pool)
        })?;
        Ok((head, covered, target, shards))
    })
    .await?;
    let ready = head.as_ref().is_some_and(|h| h.lines == ident);
    if !ready || covered.is_none() || covered != target {
        index::landed(hub, ask.project.id, vec![branch.to_string()]);
    }
    Ok(match (ready, covered) {
        (true, Some(c)) => Some((c, shards)),
        _ => None,
    })
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SearchParams {
    pub q: Option<String>,
    pub rev: Option<String>,
    pub kind: Option<String>,
    pub path: Option<String>,
    pub lang: Option<String>,
    pub n: Option<usize>,
    pub after: Option<String>,
}

const K1: f64 = 1.2;
const B: f64 = 0.75;
const NAME_BOOST: f64 = 1.5;

fn parse_cursor(s: &str) -> Result<(i64, String)> {
    let bad = || Error::bad_request("invalid cursor");
    let (score, path) = s.split_once(':').ok_or_else(bad)?;
    Ok((score.parse().map_err(|_| bad())?, path.to_string()))
}

struct Hit {
    path: String,
    score: i64,
    v: Value,
}

struct Rank(Hit);

impl Rank {
    fn key(&self) -> (Reverse<i64>, &str) {
        (Reverse(self.0.score), &self.0.path)
    }
}
impl PartialEq for Rank {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == std::cmp::Ordering::Equal
    }
}
impl Eq for Rank {}
impl PartialOrd for Rank {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Rank {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        let (a, b) = (self.key(), o.key());
        a.0.cmp(&b.0).then_with(|| tree_cmp(a.1, b.1))
    }
}

fn page(hits: Vec<Hit>, after: Option<(i64, String)>, n: usize) -> (Vec<Value>, Option<String>) {
    let mut best: BinaryHeap<Rank> = BinaryHeap::with_capacity(n + 2);
    for h in hits {
        if let Some((score, path)) = &after {
            if Reverse(h.score).cmp(&Reverse(*score)).then_with(|| tree_cmp(&h.path, path)) != std::cmp::Ordering::Greater {
                continue;
            }
        }
        best.push(Rank(h));
        if best.len() > n + 1 {
            best.pop();
        }
    }
    let rest: Vec<Hit> = best.into_sorted_vec().into_iter().map(|r| r.0).collect();
    let next = (rest.len() > n).then(|| format!("{}:{}", rest[n - 1].score, rest[n - 1].path));
    (rest.into_iter().take(n).map(|h| h.v).collect(), next)
}

/// Most documents a word's ranking statistic counts (BM25's document frequency saturates there, so counting it is bounded too: BUG-1232).
pub const DF_CAP: u64 = 10_000;

/// A ranked search.
pub async fn search(hub: &Arc<Hub>, ask: &Ask, q: SearchParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let text = q.q.clone().unwrap_or_default();
    let terms = Terms::parse(&text)?;
    let dir = ask.file_path(q.path.as_deref())?;
    let exts = q.lang.as_deref().map(extensions).transpose()?;
    let names = match q.kind.as_deref().unwrap_or("code") {
        "code" => false,
        "path" => true,
        _ => return Err(Error::bad_request("kind is `code` or `path`")),
    };
    let n = q.n.unwrap_or(20).clamp(1, limits.results);
    let after = q.after.as_deref().map(parse_cursor).transpose()?;
    let branch = branch_of(ask, q.rev.as_deref())?;
    let tip = query::resolve(hub, ask, &branch, deadline).await?;
    let Some((covered, code)) = shards(hub, ask, CODE, &branch).await? else { return Err(indexing()) };
    let mut covers = vec![covered];
    let name_shards = if names {
        match shards(hub, ask, NAMES, &branch).await? {
            Some((walked, s)) => {
                covers.push(walked);
                Some(s)
            }
            None => return Err(indexing()),
        }
    } else {
        None
    };
    let covers: Vec<ObjectId> = covers.iter().map(|c| ObjectId::from_hex(c).map_err(|e| Error::Other(anyhow::anyhow!("{e}")))).collect::<Result<_>>()?;
    let projected = graph::ensure(hub, &ask.project, &ask.viewer, &covers, Some(deadline)).await?;
    let snapshot = projected[0];
    let behind = projected.iter().any(|p| *p != tip);
    let version = ask.policy_version;
    let narrowing = ask.viewer.only.clone();
    blocking(hub, ask.project.id, move |cx| {
        let src = &cx.src;
        let budget = Budget::new(deadline);
        let keep_lang = |p: &str| exts.is_none_or(|e| has_extension(p, e));
        let code = Opened::open(src, code, &budget)?;
        let only = narrowing.as_deref().map(|o| o.as_slice());
        let (hits, work, complete) = match name_shards {
            None => code_hits(src, &code, &terms, &dir, only, &keep_lang, &budget, &limits)?,
            Some(ns) => name_hits(&Opened::open(src, ns, &budget)?, &code, &terms, &dir, &keep_lang, &budget, &limits)?,
        };
        let files = hits.len();
        let (results, next) = page(hits, after, n);
        Ok(json!({
            "schema": "veil.search/1",
            "kind": if names { "path" } else { "code" },
            "rev": branch,
            "snapshot_id": snapshot.hex(),
            "tip_id": tip.hex(),
            "behind": behind,
            "query": text,
            "files": files,
            "complete": complete,
            "results": results,
            "truncated": next.is_some(),
            "next": next,
            "policy_version": version,
            "work": work,
        }))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
fn code_hits(
    src: &Source,
    code: &Opened,
    terms: &Terms,
    dir: &str,
    only: Option<&[String]>,
    keep_lang: &dyn Fn(&str) -> bool,
    b: &Budget,
    limits: &Limits,
) -> Result<(Vec<Hit>, usize, bool)> {
    let (docs, bytes) = match only {
        None => (code.0.iter().map(|(s, _)| s.text_docs).sum(), code.0.iter().map(|(s, _)| s.text_bytes).sum()),
        Some(o) => code.live_text_in(o, b)?,
    };
    let searchable = |d: &Doc| d.searchable() && only.is_none_or(|o| veil_core::hub::agent::within(o, &d.path));
    let df: Vec<u64> = terms.grams.iter().map(|g| code.count(g, &searchable, DF_CAP, b)).collect::<Result<_>>()?;
    let n = docs.max(0) as f64;
    let avg = if docs > 0 { (bytes as f64 / docs as f64).max(1.0) } else { 1.0 };
    let idf: Vec<f64> = df.iter().map(|d| (1.0 + (n - *d as f64 + 0.5) / (*d as f64 + 0.5)).ln()).collect();
    let keep = |d: &Doc| d.searchable() && keep_lang(&d.path);
    let mut cands = Merge::new(code, &terms.all_grams(), (dir, ""), &keep, b)?;
    let (mut read, mut read_bytes, mut complete) = (0usize, 0u64, true);
    let mut hits = Vec::new();
    while let Some(d) = cands.next(b)? {
        if read == limits.confirm_files || read_bytes + d.size > limits.confirm_bytes {
            complete = false;
            break;
        }
        b.check()?;
        read += 1;
        read_bytes += d.size;
        let Some(content) = text_of(src, &d.id)? else { continue };
        let lower = content.to_ascii_lowercase();
        let tf: Vec<u64> = (0..terms.words.len()).map(|t| terms.count(t, &lower)).collect();
        if tf.contains(&0) {
            continue;
        }
        let path = d.path.clone();
        let name = path.rsplit('/').next().unwrap_or(&path).to_ascii_lowercase();
        let len = content.len() as f64;
        let mut score = 0.0;
        for t in 0..terms.words.len() {
            let f = tf[t] as f64;
            score += idf[t] * f * (K1 + 1.0) / (f + K1 * (1.0 - B + B * len / avg));
            if terms.count(t, name.as_bytes()) > 0 {
                score += idf[t] * NAME_BOOST;
            }
        }
        let (mut matches, mut lines) = (0u64, Vec::new());
        for (no, (line, low)) in content.split(|b| *b == b'\n').zip(lower.split(|b| *b == b'\n')).enumerate() {
            if terms.any(low) {
                matches += 1;
                if lines.len() < limits.lines {
                    lines.push(json!({ "line": no + 1, "text": shown(line, limits.line_bytes).0 }));
                }
            }
        }
        let micro = (score * 1e6).round() as i64;
        hits.push(Hit {
            v: json!({ "path": path, "score": micro as f64 / 1e6, "size": d.size, "matches": matches, "lines": lines }),
            path,
            score: micro,
        });
    }
    Ok((hits, read, complete))
}

fn name_hits(
    names: &Opened,
    code: &Opened,
    terms: &Terms,
    dir: &str,
    keep_lang: &dyn Fn(&str) -> bool,
    b: &Budget,
    limits: &Limits,
) -> Result<(Vec<Hit>, usize, bool)> {
    let keep = |d: &Doc| keep_lang(&d.path);
    let mut cands = Merge::new(names, &terms.all_grams(), (dir, ""), &keep, b)?;
    let mut complete = true;
    let (mut checked, mut hits) = (0usize, Vec::new());
    while let Some(d) = cands.next(b)? {
        if checked == limits.names {
            complete = false;
            break;
        }
        checked += 1;
        b.check()?;
        let lower = d.path.to_ascii_lowercase();
        if (0..terms.words.len()).any(|t| terms.count(t, lower.as_bytes()) == 0) {
            continue;
        }
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        let at_rev = code.holds(&d.path);
        let mut score: i64 = (0..terms.words.len()).map(|t| if terms.count(t, name.as_bytes()) > 0 { 3_000_000 } else { 1_000_000 }).sum();
        if at_rev {
            score += 2_000_000;
        }
        score -= d.path.len().min(999) as i64 * 1_000;
        hits.push(Hit {
            v: json!({ "path": d.path, "score": score as f64 / 1e6, "at_rev": at_rev }),
            path: d.path.clone(),
            score,
        });
    }
    Ok((hits, checked, complete))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct GrepParams {
    pub pattern: String,
    pub rev: Option<String>,
    pub i: Option<bool>,
    pub path: Option<String>,
    pub n: Option<usize>,
    pub after: Option<String>,
}

struct GrepPage<'l> {
    limits: &'l Limits,
    deadline: Instant,
    files: Vec<Value>,
    want: usize,
    read: usize,
    sealed: usize,
    read_bytes: u64,
    bytes: usize,
    last: Option<String>,
    full: bool,
    complete: bool,
}

impl<'l> GrepPage<'l> {
    fn new(limits: &'l Limits, deadline: Instant, want: usize) -> Self {
        Self {
            limits,
            deadline,
            files: Vec::new(),
            want,
            read: 0,
            sealed: 0,
            read_bytes: 0,
            bytes: 0,
            last: None,
            full: false,
            complete: true,
        }
    }

    fn stop(&mut self, size: u64) -> bool {
        if self.files.len() == self.want
            || self.bytes >= self.limits.page_bytes
            || self.read >= self.limits.grep_files
            || size > self.limits.grep_bytes.saturating_sub(self.read_bytes)
        {
            self.full = true;
        }
        self.full
    }

    fn skip(&mut self, path: &str, flags: u8) {
        if flags & segment::SEALED != 0 {
            if !self.stop(0) {
                self.read += 1;
                self.sealed += 1;
                self.last = Some(path.to_string());
            }
        } else if flags & segment::KIND_MASK == segment::KIND_FILE {
            self.complete = false;
        }
    }

    fn examine(&mut self, path: &str, content: Option<Vec<u8>>, size: u64, pat: &Pattern) -> Result<()> {
        self.read += 1;
        self.read_bytes += size;
        self.last = Some(path.to_string());
        let Some(content) = content else {
            self.complete = false;
            return Ok(());
        };
        let (mut matches, mut long, mut lines) = (0u64, 0u64, Vec::new());
        let mut work_since_check = 0u64;
        for (no, line) in content.split_inclusive(|b| *b == b'\n').enumerate() {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            if ((no & 0xff) == 0 || work_since_check >= (1 << 24)) && Instant::now() > self.deadline {
                return Err(too_slow());
            }
            if work_since_check >= (1 << 24) {
                work_since_check = 0;
            }
            if line.len() > pat.max_line {
                long += 1;
                continue;
            }
            work_since_check = work_since_check.saturating_add((line.len() as u64).saturating_mul(pat.cost));
            if pat.regex.is_match(line) {
                matches += 1;
                if lines.len() < self.limits.grep_lines {
                    let (t, clipped) = shown(line, self.limits.line_bytes);
                    self.complete &= !clipped;
                    self.bytes += t.len();
                    lines.push(json!({ "line": no + 1, "text": t }));
                }
            }
        }
        if matches > 0 || long > 0 {
            let mut f = json!({ "path": path, "matches": matches, "lines": lines });
            if matches as usize > self.limits.grep_lines {
                self.complete = false;
                f["lines_truncated"] = json!(true);
            }
            if long > 0 {
                self.complete = false;
                f["long_lines_skipped"] = json!(long);
            }
            self.files.push(f);
        }
        Ok(())
    }
}

/// Lines matching a regular expression in a revision.
pub async fn grep(hub: &Arc<Hub>, ask: &Ask, q: GrepParams, limits: Limits) -> Result<Value> {
    let deadline = Instant::now() + limits.deadline;
    let pat_str = q.pattern.clone();
    let ignore_case = q.i.unwrap_or(false);
    let pat = tokio::task::spawn_blocking(move || Pattern::parse_cached(&pat_str, ignore_case))
        .await
        .map_err(|e| Error::Other(anyhow::anyhow!("grep pattern task: {e}")))??;
    let dir = ask.file_path(q.path.as_deref())?;
    let after = clean_path(q.after.as_deref().unwrap_or(""))?;
    let want = q.n.unwrap_or(100).clamp(1, 1_000);
    let rev = q.rev.clone().unwrap_or_else(|| ask.project.default_branch.clone());
    let resolved = query::resolve(hub, ask, &rev, deadline).await?;
    let indexed = if parse_id(&rev).is_none() {
        match shards(hub, ask, CODE, &rev).await? {
            Some((covered, s)) => {
                let covered = ObjectId::from_hex(&covered).map_err(|e| Error::Other(anyhow::anyhow!("{e}")))?;
                Some((graph::ensure(hub, &ask.project, &ask.viewer, &[covered], Some(deadline)).await?[0], s))
            }
            None => None,
        }
    } else {
        None
    };
    let (vk, project, viewer, version) = (ask.project.view(&ask.viewer).key(), ask.project.clone(), ask.viewer.clone(), ask.policy_version);
    let pattern_text = q.pattern.clone();
    blocking(hub, project.id, move |cx| {
        let mut page = GrepPage::new(&limits, deadline, want);
        let (snapshot, work) = match indexed {
            Some((snapshot, shards)) => {
                let budget = Budget::new(deadline);
                let code = Opened::open(&cx.src, shards, &budget)?;
                page.complete = !code.skipped_files(&dir, &after, &viewer, &budget)?;
                let searchable = |d: &Doc| d.searchable() && viewer.within_narrowing(&d.path);
                let mut cands = Merge::new(&code, &pat.grams, (&dir, &after), &searchable, &budget)?;
                while let Some(d) = cands.next(&budget)? {
                    if page.stop(d.size) {
                        break;
                    }
                    budget.check()?;
                    page.examine(&d.path, text_of(&cx.src, &d.id)?, d.size, &pat)?;
                }
                (snapshot, page.read as u64)
            }
            None => {
                let view = project.view(&viewer);
                let g = G::new(cx, &vk, Some(deadline));
                let t = Trees::new(&g, &view);
                let root = t.root_of(&*g.get(&resolved)?)?;
                let start = if dir.is_empty() {
                    Some((root, None))
                } else {
                    t.entry_at(root, &dir)?.map(|e| (e.id, Some(e)))
                };
                if let Some((id, entry)) = start {
                    match entry {
                        Some(e) if e.kind != EntryKind::Dir => {
                            if scan_includes(&viewer, &dir, e.kind, &after) {
                                scan_leaf(&t, &dir, &e, &mut page, &pat)?;
                            }
                        }
                        _ => scan(&t, &viewer, &dir, id, &after, &mut page, &pat, 0)?,
                    }
                }
                let w = g.work();
                (resolved, w)
            }
        };
        let next = if page.full { page.last.clone() } else { None };
        Ok(json!({
            "schema": "veil.hub-grep/1",
            "rev": rev,
            "snapshot_id": snapshot.hex(),
            "tip_id": resolved.hex(),
            "behind": snapshot != resolved,
            "pattern": pattern_text,
            "searched": page.read,
            "complete": page.complete && (!page.full || next.is_some()),
            "sealed": page.sealed,
            "files": page.files,
            "truncated": next.is_some(),
            "next": next,
            "policy_version": version,
            "work": work,
        }))
    })
    .await
}

fn scan_leaf(t: &Trees, path: &str, e: &veil_core::TreeEntry, page: &mut GrepPage, pat: &Pattern) -> Result<()> {
    let f = flags_of(e);
    if f & TEXT == 0 {
        page.skip(path, f);
        return Ok(());
    }
    if page.stop(e.size) {
        return Ok(());
    }
    let (blob, bytes) = t.content(&e.id)?;
    let text = (blob && !bytes.contains(&0) && bytes.len() as u64 <= segment::MAX_TEXT_BYTES).then_some(bytes);
    page.examine(path, text, e.size, pat)
}

fn scan_includes(viewer: &crate::perm::Viewer, path: &str, kind: EntryKind, after: &str) -> bool {
    let later = after.is_empty() || tree_cmp(path, after).is_gt();
    if kind == EntryKind::Dir {
        (later || after.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))) && viewer.toward_narrowing(path)
    } else {
        later && viewer.within_narrowing(path)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan(t: &Trees, viewer: &crate::perm::Viewer, dir: &str, id: ObjectId, after: &str, page: &mut GrepPage, pat: &Pattern, depth: usize) -> Result<()> {
    if depth > veil_core::tree::MAX_TREE_DEPTH {
        return Ok(());
    }
    let Some(tree) = t.tree(&id)? else { return Ok(()) };
    for e in &tree.entries {
        if page.full {
            return Ok(());
        }
        let p = join(dir, &e.name);
        if !scan_includes(viewer, &p, e.kind, after) {
            continue;
        }
        if e.kind == EntryKind::Dir {
            scan(t, viewer, &p, e.id, after, page, pat, depth + 1)?;
        } else {
            scan_leaf(t, &p, e, page, pat)?;
        }
    }
    Ok(())
}

pub async fn search_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<SearchParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(search(&hub, &ask, q, Limits::default()).await?))
}

pub async fn grep_route(State(hub): State<HubState>, caller: Caller, Path(p): Path<String>, Query(q): Query<GrepParams>) -> Result<Json<Value>> {
    let ask = Ask::open(&hub, &p, &caller).await?;
    Ok(Json(grep(&hub, &ask, q, Limits::default()).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grep_only_matches_real_blank_lines() {
        let limits = Limits::default();
        let mut page = GrepPage::new(&limits, Instant::now() + limits.deadline, 10);
        let pat = Pattern::parse("^$", false).unwrap();
        for (path, bytes) in [("empty", b"".as_slice()), ("one", b"x\n"), ("two", b"x\n\n")] {
            page.examine(path, Some(bytes.to_vec()), bytes.len() as u64, &pat).unwrap();
        }
        assert_eq!(page.files, [json!({"path": "two", "matches": 1, "lines": [{"line": 2, "text": ""}]})]);
        assert!(page.complete);
    }

    #[test]
    fn grep_marks_skipped_or_clipped_content_incomplete() {
        let limits = Limits { line_bytes: 4, grep_lines: 1, ..Limits::default() };
        let mut pat = Pattern::parse("x", false).unwrap();
        pat.max_line = 6;
        let page = || GrepPage::new(&limits, Instant::now() + limits.deadline, 10);
        let mut large = page();
        large.skip("large", segment::KIND_FILE);
        assert!(!large.complete);
        for content in [None, Some(b"x1234".to_vec()), Some(b"x\nx".to_vec()), Some(b"1234567".to_vec())] {
            let mut p = page();
            p.examine("file", content, 7, &pat).unwrap();
            assert!(!p.complete);
        }
        let mut exact = page();
        exact.examine("file", Some(b"x123".to_vec()), 4, &pat).unwrap();
        assert!(exact.complete);
    }

    #[test]
    fn sealed_leaves_consume_slots_and_advance_the_cursor() {
        let limits = Limits { grep_files: 2, ..Limits::default() };
        let mut page = GrepPage::new(&limits, Instant::now() + limits.deadline, 10);
        for path in ["a", "b", "c"] {
            page.skip(path, segment::SEALED);
        }
        assert!(page.full && page.complete);
        assert_eq!((page.read, page.sealed, page.read_bytes), (2, 2, 0));
        assert_eq!(page.last.as_deref(), Some("b"));
    }

    #[test]
    fn only_live_skipped_files_in_the_view_affect_coverage() {
        let mut b = segment::Builder::default();
        for (path, flags) in [
            ("a", segment::KIND_FILE),
            ("b", segment::TEXT | segment::BINARY),
            ("c", segment::SEALED),
            ("e\u{301}/nested/file", segment::KIND_FILE),
        ] {
            b.add(Doc { path: path.into(), flags, size: 0, id: ObjectId([0; 32]) }, &[]);
        }
        let mut newer = segment::Builder::default();
        newer.delete("a".into());
        let segs = [b, newer].map(|b| Arc::new(Segment::decode(&b.encode()).unwrap()));
        let opened = Opened(vec![(Shard::default(), segs.into())]);
        let budget = Budget::new(Instant::now() + Duration::from_secs(5));
        let viewer = crate::perm::Viewer::default();
        assert!(!opened.skipped_files("a", "", &viewer, &budget).unwrap());
        assert!(opened.skipped_files("b", "", &viewer, &budget).unwrap());
        assert!(!opened.skipped_files("b", "b", &viewer, &budget).unwrap());
        assert!(!opened.skipped_files("c", "", &viewer, &budget).unwrap());
        let viewer = crate::perm::Viewer { only: Some(Arc::new(vec!["é".into()])), ..viewer };
        assert!(scan_includes(&viewer, "e\u{301}/nested", EntryKind::Dir, "e\u{301}/nested/a"));
        assert!(scan_includes(&viewer, "e\u{301}/nested/file", EntryKind::File, "e\u{301}/nested/a"));
        assert!(!scan_includes(&viewer, "e\u{301}/nested/file", EntryKind::File, "e\u{301}/nested/file"));
        assert!(!scan_includes(&viewer, "b", EntryKind::File, ""));
        assert!(!opened.skipped_files("b", "", &viewer, &budget).unwrap());
        assert!(opened.skipped_files("e\u{301}", "", &viewer, &budget).unwrap());
    }
}
