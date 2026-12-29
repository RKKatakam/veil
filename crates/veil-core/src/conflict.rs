//! First-class conflicts (repository format 4).

use std::collections::BTreeSet;

use crate::{
    builder::{verify_sealing, Sealing},
    error::{Result, VeilError},
    id::ObjectId,
    object::{Conflict, ConflictTerm, EntryKind, Object, TreeEntry, Visibility},
    secrets::looks_binary,
    store::ObjectStore,
    vpath::VPath,
};

/// One term of a merge: a file version, or `None` for "no file".
pub type Term = Option<ConflictTerm>;

fn same_term(a: &Term, b: &Term) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.same(y),
        _ => false,
    }
}

/// A possibly resolved merge of file versions: `adds[0] - removes[0] + adds[1] - … + adds[n]`. Resolved when it has a single add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    pub adds: Vec<Term>,
    pub removes: Vec<Term>,
}

impl Merge {
    /// The resolved merge holding `t`.
    pub fn resolved(t: Term) -> Merge {
        Merge {
            adds: vec![t],
            removes: vec![],
        }
    }

    /// The merge a stored conflict stands for.
    pub fn of_conflict(c: Conflict) -> Merge {
        Merge {
            adds: c.adds,
            removes: c.removes,
        }
    }

    /// The merge an entry stands for: a file is resolved, a conflict entry is its conflict, and no entry (or a directory, which counts as no file in a file merge) is resolved to nothing.
    pub fn of_entry(store: &ObjectStore, e: Option<&TreeEntry>) -> Result<Merge> {
        Ok(match e {
            Some(e) if e.kind.holds_blob() => Merge::resolved(Some(ConflictTerm::of(e))),
            Some(e) if e.kind == EntryKind::Conflict => Merge::of_conflict(store.conflict(&e.id)?),
            _ => Merge::resolved(None),
        })
    }

    /// The three-way merge of `base`, `ours` and `theirs`, each itself possibly a conflict, flattened into one merge: `ours - base + theirs`. With resolved inputs this is `adds = [ours, theirs]`, `removes = [base]`.
    pub fn three_way(base: Merge, ours: Merge, theirs: Merge) -> Merge {
        let mut adds = ours.adds;
        adds.extend(base.removes);
        adds.extend(theirs.adds);
        let mut removes = ours.removes;
        removes.extend(base.adds);
        removes.extend(theirs.removes);
        Merge { adds, removes }
    }

    /// Cancel equal terms. Each base is paired with the add immediately after it
    /// for content merging. Its partner fills the cancelled add's slot, so
    /// surviving sides can reorder. A surviving "ours" stays first.
    pub fn simplify(mut self) -> Merge {
        let mut i = 0;
        while i < self.adds.len() {
            match self.removes.iter().position(|r| same_term(r, &self.adds[i])) {
                Some(j) => {
                    self.adds.swap(j + 1, i);
                    self.removes.remove(j);
                    self.adds.remove(j + 1);
                }
                None => i += 1,
            }
        }
        self
    }

    /// jj's trivial merge: the value when one add is left after cancelling equal terms, or when every side made the same change.
    pub fn trivial(&self) -> Option<Term> {
        if self.adds.len() == 1 {
            return Some(self.adds[0].clone());
        }
        let mut counts: Vec<(Term, i64)> = Vec::new();
        for (t, n) in self.adds.iter().map(|t| (t, 1)).chain(self.removes.iter().map(|t| (t, -1))) {
            match counts.iter_mut().find(|(c, _)| same_term(c, t)) {
                Some((_, c)) => *c += n,
                None => counts.push((t.clone(), n)),
            }
        }
        counts.retain(|(_, c)| *c != 0);
        match counts.as_slice() {
            [(t, 1)] => Some(t.clone()),
            [(a, ca), (b, cb)] if ca + cb == 1 => Some(if *ca > 0 { a.clone() } else { b.clone() }),
            _ => None,
        }
    }

    /// The resolved value, if any.
    pub fn as_resolved(&self) -> Option<&Term> {
        (self.adds.len() == 1).then(|| &self.adds[0])
    }

    /// The conflict this merge is, if unresolved (and within the size a conflict object may have).
    pub fn into_conflict(self) -> Result<Option<Conflict>> {
        if self.adds.len() < 2 {
            return Ok(None);
        }
        let c = Conflict {
            adds: self.adds,
            removes: self.removes,
        };
        c.validate()?;
        Ok(Some(c))
    }
}

/// Merge the executable bits of `m`'s terms on their own: the trivial merge of the bits of the present terms, else the first add's.
pub fn merged_executable(m: &Merge) -> bool {
    let bit = |t: &Term| t.as_ref().map(|t| t.executable);
    let mut counts: Vec<(Option<bool>, i64)> = Vec::new();
    for (b, n) in m.adds.iter().map(|t| (bit(t), 1)).chain(m.removes.iter().map(|t| (bit(t), -1))) {
        match counts.iter_mut().find(|(c, _)| *c == b) {
            Some((_, c)) => *c += n,
            None => counts.push((b, n)),
        }
    }
    counts.retain(|(_, c)| *c != 0);
    let first = m.adds.iter().flatten().next().is_some_and(|t| t.executable);
    match counts.as_slice() {
        [(Some(b), 1)] => *b,
        [(a, ca), (b, cb)] if ca + cb == 1 => (if *ca > 0 { *a } else { *b }).unwrap_or(first),
        _ => first,
    }
}

/// Who a materialised conflict is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    /// This reader: whatever its keys open.
    Reader,
    /// Everyone: only plaintext is shown. What a public remote shows.
    Public,
}

/// How a materialised conflict was written, so that a partly edited copy can be parsed back ([`parse_markers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Style {
    /// One side's content, no markers (modify/delete, binary content, two sides sealed for different audiences, or a stored conflict that merges cleanly). Any edit resolves the conflict.
    Whole,
    /// diffy's diff3 markers of a two-sided conflict (`<<<<<<< ours`, `||||||| original` when the base is shown, `=======`, `>>>>>>> theirs`), each `marker_len` characters long.
    Diff3 { marker_len: usize, base_shown: bool },
    /// Every side as a whole, one block (more than two sides, or a side this audience cannot read). Any edit resolves the conflict.
    Blocks { marker_len: usize },
}

/// The file checkout writes for a conflict entry.
#[derive(Clone, Debug)]
pub struct Materialized {
    pub content: Vec<u8>,
    pub executable: bool,
    /// The audience of the rendered file: never wider than any side it shows (as for a file merged from those sides). What a resolution is sealed for, unless the policy or the line narrows it.
    pub visibility: Visibility,
    /// The add whose (verified) sealing decided `visibility`, if sealed.
    pub winner: Option<usize>,
    /// Some side or base is not shown (unreadable here, or sealed for another audience than the result's).
    pub redacted: bool,
    /// Some side cannot be read by this audience at all: it cannot resolve the conflict (its edits are held back, a deletion is not one).
    pub unreadable_side: bool,
    pub style: Style,
}

struct Seen {
    /// The visibility its object really has (`None`: unverifiable, the claimed label is kept in `claimed`).
    verified: Option<Visibility>,
    claimed: Visibility,
    content: Option<Vec<u8>>,
    id: ObjectId,
}

impl Seen {
    fn vis(&self) -> &Visibility {
        self.verified.as_ref().unwrap_or(&self.claimed)
    }
}

fn see(store: &ObjectStore, t: &ConflictTerm, audience: Audience) -> Result<Seen> {
    let e = t.entry("");
    let verified = match verify_sealing(store, &e)? {
        Sealing::Verified => Some(t.visibility.clone()),
        Sealing::Relabelled(actual) => Some(actual),
        Sealing::Unverifiable => None,
    };
    let shown_to_public = matches!(verified, Some(Visibility::Public));
    let content = match audience {
        Audience::Public if !shown_to_public => None,
        _ => match store.read_blob(&t.id) {
            Ok(b) => Some(b),
            Err(err) if err.is_unreadable() || err.is_not_found() || matches!(err, VeilError::Corrupt(..)) => None,
            Err(err) => return Err(err),
        },
    };
    Ok(Seen {
        verified,
        claimed: t.visibility.clone(),
        content,
        id: t.id,
    })
}

fn shown_in(v: Option<&Visibility>, result: &Visibility) -> bool {
    match v {
        Some(Visibility::Public) => true,
        Some(v) => v == result,
        None => false,
    }
}

fn redaction_line(store: &ObjectStore, s: &Seen, audience: Audience) -> Vec<u8> {
    let why = match (audience, s.vis()) {
        (Audience::Public, _) => "this version is not public".to_string(),
        (_, _) if s.content.is_some() => {
            format!("this version is {}, another audience than this file's", s.vis().label())
        }
        (_, v) if !store.has(&s.id) => format!("this version ({}) is not in this repository", v.label()),
        (_, Visibility::Cloaked { scope }) => format!("this version is sealed for scope '{scope}' and you do not hold its key"),
        (_, v) => format!("this version ({}) cannot be read here", v.label()),
    };
    format!("(not shown: {why})\n").into_bytes()
}

fn marker_run(data: &[u8]) -> usize {
    data.split(|b| *b == b'\n')
        .filter_map(|l| {
            let c = *l.first()?;
            matches!(c, b'<' | b'|' | b'=' | b'>' | b'+' | b'-').then(|| l.iter().take_while(|x| **x == c).count())
        })
        .max()
        .unwrap_or(0)
}

fn marker_len<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> usize {
    parts.into_iter().map(marker_run).max().unwrap_or(0).max(6) + 1
}

/// Render conflict `c` for `audience`.
pub fn materialize(store: &ObjectStore, c: &Conflict, audience: Audience) -> Result<Materialized> {
    render(store, c, audience, true)
}

/// What a reader is told about a materialised conflict, without its text: everything in [`Materialized`] but the content and its layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub executable: bool,
    pub visibility: Visibility,
    pub winner: Option<usize>,
    pub redacted: bool,
    pub unreadable_side: bool,
}

/// [`materialize`]'s description of conflict `c` for `audience`, without merging the sides' text: what `vl status`, `vl ls`, `vl log` and the JSON output need. Each version is still read (whether this reader can read it decides the answers), which is linear in their size.
pub fn inspect(store: &ObjectStore, c: &Conflict, audience: Audience) -> Result<View> {
    let m = render(store, c, audience, false)?;
    Ok(View {
        executable: m.executable,
        visibility: m.visibility,
        winner: m.winner,
        redacted: m.redacted,
        unreadable_side: m.unreadable_side,
    })
}

/// [`inspect`] of conflict entry `e`.
pub fn inspect_entry(store: &ObjectStore, e: &TreeEntry, audience: Audience) -> Result<View> {
    inspect(store, &store.conflict(&e.id)?, audience)
}

fn render(store: &ObjectStore, c: &Conflict, audience: Audience, text: bool) -> Result<Materialized> {
    if c.has_special_terms() {
        if text {
            return Err(VeilError::Unsupported(
                "a conflict between a symlink and another version is never written as a file of markers; \
                 the working copy holds one side as it is (`vl resolve --ours|--theirs` picks one)"
                    .into(),
            ));
        }
        return describe_special(store, c, audience);
    }
    let adds: Vec<Option<Seen>> = c.adds.iter().map(|t| t.as_ref().map(|t| see(store, t, audience)).transpose()).collect::<Result<_>>()?;
    let removes: Vec<Option<Seen>> = c.removes.iter().map(|t| t.as_ref().map(|t| see(store, t, audience)).transpose()).collect::<Result<_>>()?;
    let executable = merged_executable(&Merge {
        adds: c.adds.clone(),
        removes: c.removes.clone(),
    });
    let unreadable_side = adds.iter().flatten().any(|s| s.content.is_none());
    if adds.iter().all(Option::is_none) {
        return Ok(Materialized {
            content: Vec::new(),
            executable,
            visibility: Visibility::Public,
            winner: None,
            redacted: false,
            unreadable_side,
            style: Style::Whole,
        });
    }

    let mut scopes: Vec<&Visibility> = Vec::new();
    for v in adds.iter().flatten().filter_map(|s| s.verified.as_ref()) {
        if matches!(v, Visibility::Cloaked { .. }) && !scopes.contains(&v) {
            scopes.push(v);
        }
    }
    if scopes.len() > 1 {
        let base_scope = removes.first().and_then(|b| b.as_ref()).and_then(|b| b.verified.clone());
        let kept = adds
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.verified.is_some() && s.verified == base_scope))
            .or_else(|| adds.iter().position(|s| s.as_ref().is_some_and(|s| matches!(s.verified, Some(Visibility::Cloaked { .. })))))
            .expect("a cloaked side exists");
        let s = adds[kept].as_ref().expect("present");
        let content = match &s.content {
            Some(b) => b.clone(),
            None => redaction_line(store, s, audience),
        };
        return Ok(Materialized {
            content,
            executable,
            visibility: s.vis().clone(),
            winner: Some(kept),
            redacted: true,
            unreadable_side,
            style: Style::Whole,
        });
    }

    let winner = adds.iter().position(|s| s.as_ref().is_some_and(|s| matches!(s.vis(), Visibility::Cloaked { .. })));
    let visibility = match winner {
        None => Visibility::Public,
        Some(w) => adds[w].as_ref().expect("present").vis().clone(),
    };
    let shown = |s: &Seen| shown_in(s.verified.as_ref(), &visibility) && s.content.is_some();
    let mut out = Materialized {
        content: Vec::new(),
        executable,
        visibility: visibility.clone(),
        winner,
        redacted: false,
        unreadable_side,
        style: Style::Whole,
    };

    if c.adds.len() == 2 && adds.iter().any(Option::is_none) {
        let s = adds.iter().flatten().next().expect("one side is present");
        out.content = match &s.content {
            Some(b) if shown(s) => b.clone(),
            _ => {
                out.redacted = true;
                redaction_line(store, s, audience)
            }
        };
        return Ok(out);
    }

    let all_shown = adds.iter().flatten().all(shown);
    let binary = adds
        .iter()
        .chain(removes.iter())
        .flatten()
        .filter(|s| shown(s))
        .any(|s| s.content.as_deref().is_some_and(looks_binary));
    if binary {
        let first = adds.iter().flatten().find(|s| shown(s));
        out.redacted = !all_shown;
        out.content = match first {
            Some(s) => s.content.clone().expect("shown"),
            None => {
                let s = adds.iter().flatten().next().expect("a side");
                redaction_line(store, s, audience)
            }
        };
        return Ok(out);
    }

    if c.adds.len() == 2 && all_shown {
        let base = removes[0].as_ref();
        let base_shown = base.is_none_or(shown);
        out.redacted = !base_shown;
        if !text {
            return Ok(out);
        }
        let (ours, theirs) = (adds[0].as_ref().expect("present"), adds[1].as_ref().expect("present"));
        let base_text: &[u8] = match base {
            Some(b) if base_shown => b.content.as_deref().expect("shown"),
            _ => &[],
        };
        let (o, t) = (ours.content.as_deref().expect("shown"), theirs.content.as_deref().expect("shown"));
        let n = marker_len([o, t, base_text]);
        let style = if base_shown {
            crate::textmerge::Style::Diff3
        } else {
            crate::textmerge::Style::Merge
        };
        match crate::textmerge::merge(base_text, o, t, n, style) {
            Ok(clean) => out.content = clean,
            Err(marked) => {
                out.content = marked;
                out.style = Style::Diff3 {
                    marker_len: n,
                    base_shown,
                };
            }
        }
        return Ok(out);
    }

    if !text {
        out.redacted = !all_shown || !removes.iter().flatten().all(shown);
        return Ok(out);
    }
    let shown_parts: Vec<&[u8]> = adds.iter().chain(removes.iter()).flatten().filter(|s| shown(s)).map(|s| s.content.as_deref().expect("shown")).collect();
    let n = marker_len(shown_parts);
    let two = c.adds.len() == 2;
    let label = |add: bool, i: usize| -> String {
        match (two, add) {
            (true, true) if i == 0 => "ours".into(),
            (true, true) => "theirs".into(),
            (true, false) => "base".into(),
            (false, true) => format!("side {} of {}", i + 1, c.adds.len()),
            (false, false) => format!("base {}", i + 1),
        }
    };
    let mut body = Vec::new();
    let section = |body: &mut Vec<u8>, marker: u8, title: &str, s: Option<&Seen>, redacted: &mut bool| {
        body.extend(std::iter::repeat_n(marker, n));
        body.push(b' ');
        body.extend_from_slice(title.as_bytes());
        body.push(b'\n');
        match s {
            None => body.extend_from_slice(b"(no file)\n"),
            Some(s) if shown(s) => {
                let b = s.content.as_deref().expect("shown");
                body.extend_from_slice(b);
                if !b.is_empty() && !b.ends_with(b"\n") {
                    body.push(b'\n');
                }
            }
            Some(s) => {
                *redacted = true;
                body.extend(redaction_line(store, s, audience));
            }
        }
    };
    let mut redacted = false;
    for (i, add) in adds.iter().enumerate() {
        let marker = if i == 0 { b'<' } else { b'=' };
        section(&mut body, marker, &label(true, i), add.as_ref(), &mut redacted);
        if let Some(r) = removes.get(i) {
            match r {
                Some(b) if !shown(b) && b.content.is_some() => {
                    redacted = true;
                }
                r => section(&mut body, b'|', &label(false, i), r.as_ref(), &mut redacted),
            }
        }
    }
    body.extend(std::iter::repeat_n(b'>', n));
    body.extend_from_slice(b" end of conflict\n");
    out.content = body;
    out.redacted = redacted;
    out.style = Style::Blocks { marker_len: n };
    Ok(out)
}

/// The side of a conflict with a symlink term (format 5) that the working copy holds, as it is: the first side present (ours, unless our side deleted it), with its index in `adds`. `None` only for a hostile conflict whose every side is "no file".
pub fn shown_side(c: &Conflict) -> Option<(usize, &crate::object::ConflictTerm)> {
    c.adds.iter().enumerate().find_map(|(i, t)| t.as_ref().map(|t| (i, t)))
}

fn describe_special(store: &ObjectStore, c: &Conflict, audience: Audience) -> Result<Materialized> {
    let Some((i, t)) = shown_side(c) else {
        return Ok(Materialized {
            content: Vec::new(),
            executable: false,
            visibility: Visibility::Public,
            winner: None,
            redacted: false,
            unreadable_side: false,
            style: Style::Whole,
        });
    };
    let s = see(store, t, audience)?;
    let mut unreadable_side = s.content.is_none();
    for other in c.adds.iter().skip(i + 1).flatten() {
        unreadable_side |= see(store, other, audience)?.content.is_none();
    }
    Ok(Materialized {
        content: Vec::new(),
        executable: t.kind == crate::object::TermKind::File && t.executable,
        visibility: s.vis().clone(),
        winner: Some(i),
        redacted: true,
        unreadable_side,
        style: Style::Whole,
    })
}

/// The materialisation of conflict entry `e` for `audience`.
pub fn materialize_entry(store: &ObjectStore, e: &TreeEntry, audience: Audience) -> Result<Materialized> {
    materialize(store, &store.conflict(&e.id)?, audience)
}

/// Is file entry `file` exactly what a public reader is shown for conflict entry `c`, with every version shown? Then an edit of that file is an edit of the conflict.
pub fn publicly_renders_as(store: &ObjectStore, c: &TreeEntry, file: &TreeEntry) -> Result<bool> {
    if !file.visibility.is_public() {
        return Ok(false);
    }
    let rendered = match store.conflict(&c.id) {
        Ok(conflict) if conflict.has_special_terms() => return Ok(false),
        Ok(conflict) => materialize(store, &conflict, Audience::Public),
        Err(e) => Err(e),
    };
    let m = match rendered {
        Ok(m) => m,
        Err(e) if e.is_unreadable() || e.is_not_found() || matches!(e, VeilError::Corrupt(..)) => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(!m.redacted && !m.unreadable_side && Object::blob_id(&m.content) == file.id && m.executable == file.executable)
}

/// Conflict entry `c` (at `path`) as the file of markers this reader is shown, sealed as the materialised file is: for trees that cannot hold a conflict entry (older formats). Refused when a version cannot be read here, which writing markers would lose.
pub fn as_marker_file(store: &ObjectStore, c: &TreeEntry, path: &VPath) -> Result<TreeEntry> {
    let conflict = store.conflict(&c.id)?;
    if conflict.has_special_terms() {
        return match shown_side(&conflict) {
            Some((_, t)) => Ok(t.entry(&c.name)),
            None => Err(VeilError::Corrupt(path.to_string(), "a conflict with no side".into())),
        };
    }
    let m = materialize(store, &conflict, Audience::Reader)?;
    if m.unreadable_side {
        return Err(VeilError::Policy(format!(
            "cannot merge {path} here: it holds a conflict with a version you cannot read; resolve it first (`vl resolve --list`)"
        )));
    }
    Ok(TreeEntry {
        name: c.name.clone(),
        kind: EntryKind::File,
        id: store.store_file(&m.content, &m.visibility)?,
        size: m.content.len() as u64,
        executable: m.executable,
        visibility: m.visibility,
    })
}

/// The bytes a reader sees for a file-like entry: a file's content (as [`ObjectStore::read_entry`]) or a conflict's materialisation for this reader.
pub fn read_file_like(store: &ObjectStore, e: &TreeEntry) -> Result<Vec<u8>> {
    match e.kind {
        EntryKind::Conflict => {
            let c = store.conflict(&e.id)?;
            if c.has_special_terms() {
                return match shown_side(&c) {
                    Some((_, t)) => store.read_entry(&t.entry(&e.name)),
                    None => Ok(Vec::new()),
                };
            }
            Ok(materialize(store, &c, Audience::Reader)?.content)
        }
        _ => store.read_entry(e),
    }
}

/// The sides of a partly edited diff3 copy: `(ours, base, theirs)`, each the copy's text outside the conflicts plus that side's section of every conflict. `None` when no conflict is left (the copy is a resolution) or the markers no longer parse (the copy is then taken as it is).
pub fn parse_markers(data: &[u8], style: &Style) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let Style::Diff3 { marker_len, base_shown } = style else {
        return None;
    };
    let mk = |c: u8, label: &[u8]| {
        let mut m = vec![c; *marker_len];
        if !label.is_empty() {
            m.push(b' ');
            m.extend_from_slice(label);
        }
        m
    };
    let (start, orig, mid, end) = (mk(b'<', b"ours"), mk(b'|', b"original"), mk(b'=', b""), mk(b'>', b"theirs"));
    #[derive(PartialEq)]
    enum At {
        Out,
        Ours,
        Base,
        Theirs,
    }
    let (mut ours, mut base, mut theirs) = (Vec::new(), Vec::new(), Vec::new());
    let mut at = At::Out;
    let mut hunks = 0;
    for line in data.split_inclusive(|b| *b == b'\n') {
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
        let next = match at {
            At::Out if bare == start.as_slice() => Some(At::Ours),
            At::Ours if *base_shown && bare == orig.as_slice() => Some(At::Base),
            At::Ours if !*base_shown && bare == mid.as_slice() => Some(At::Theirs),
            At::Base if bare == mid.as_slice() => Some(At::Theirs),
            At::Theirs if bare == end.as_slice() => {
                hunks += 1;
                Some(At::Out)
            }
            _ => None,
        };
        if let Some(n) = next {
            at = n;
            continue;
        }
        if [&start, &orig, &mid, &end].iter().any(|m| bare == m.as_slice()) {
            return None;
        }
        match at {
            At::Out => {
                ours.extend_from_slice(line);
                base.extend_from_slice(line);
                theirs.extend_from_slice(line);
            }
            At::Ours => ours.extend_from_slice(line),
            At::Base => base.extend_from_slice(line),
            At::Theirs => theirs.extend_from_slice(line),
        }
    }
    (at == At::Out && hunks > 0).then_some((ours, base, theirs))
}

/// Does `data` still hold a conflict marker line of `style`? (A copy with none left is a resolution.)
pub fn has_markers(data: &[u8], style: &Style) -> bool {
    let n = match style {
        Style::Whole => return false,
        Style::Diff3 { marker_len, .. } | Style::Blocks { marker_len } => *marker_len,
    };
    data.split(|b| *b == b'\n').any(|l| {
        l.len() >= n && matches!(l[0], b'<' | b'>') && l[..n].iter().all(|c| *c == l[0]) && l.get(n).is_none_or(|c| *c == b' ' || *c == b'\r')
    })
}

/// Paths of the conflict entries below `tree`, in order (a full walk).
pub fn conflict_paths(store: &ObjectStore, tree: &ObjectId) -> Result<Vec<VPath>> {
    Ok(crate::tree::walk_files_hiding(store, tree)?
        .0
        .into_iter()
        .filter(|(_, e)| e.kind == EntryKind::Conflict)
        .map(|(p, _)| p)
        .collect())
}

/// The conflicted paths to record on a snapshot with tree `tree` (repository format 4), given what the operation computed (`listed`: the paths a merge reported, and conflicts carried over from before), and the snapshot it was derived from (`base`: the rewritten snapshot or the first parent, `None` for none).
pub fn index_conflicts(store: &ObjectStore, tree: &ObjectId, listed: &[String], base: Option<(&ObjectId, &[String])>) -> Result<Vec<String>> {
    let is_conflict = |t: &ObjectId, p: &str| -> bool {
        VPath::new(p)
            .ok()
            .and_then(|p| crate::tree::lookup(store, t, &p).ok().flatten())
            .is_some_and(|e| e.kind == EntryKind::Conflict)
    };
    let mut now: BTreeSet<String> = BTreeSet::new();
    let mut was: BTreeSet<String> = BTreeSet::new();
    match base {
        Some((bt, blist)) => {
            for p in blist {
                if is_conflict(bt, p) {
                    was.insert(p.clone());
                }
            }
            now = was.clone();
            for c in crate::tree::diff_trees_hiding(store, Some(bt), Some(tree))?.0 {
                let p = c.path.to_string();
                if c.old.as_ref().is_some_and(|e| e.kind == EntryKind::Conflict) {
                    was.insert(p.clone());
                }
                match &c.new {
                    Some(e) if e.kind == EntryKind::Conflict => {
                        now.insert(p);
                    }
                    _ => {
                        now.remove(&p);
                    }
                }
            }
        }
        None => now.extend(conflict_paths(store, tree)?.into_iter().map(|p| p.to_string())),
    }
    for p in listed {
        if now.contains(p) {
            continue;
        }
        if is_conflict(tree, p) || !was.contains(p) {
            now.insert(p.clone());
        }
    }
    Ok(now.into_iter().collect())
}

/// Store `m` as a conflict entry named `name` when unresolved, or the file it resolves to (`None`: no file).
pub fn entry_for(store: &ObjectStore, name: &str, m: Merge) -> Result<Option<TreeEntry>> {
    if let Some(t) = m.as_resolved() {
        return Ok(t.as_ref().map(|t| t.entry(name)));
    }
    let c = m.into_conflict()?.expect("unresolved");
    Ok(Some(TreeEntry::conflict(name, store.put_conflict(&c)?)))
}

/// Ids a conflict object references, for walkers over raw objects.
pub fn referenced_ids(raw_obj: &Object) -> Vec<ObjectId> {
    match raw_obj {
        Object::Conflict(c) => c.referenced_ids(),
        _ => Vec::new(),
    }
}

/// The version of a conflict `vl resolve` keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The first side: the version of the change merged into (`@-` for a `vl merge`, the new parent for a rebase).
    Ours,
    /// The other side of a two-sided conflict.
    Theirs,
    /// The base of a two-sided conflict.
    Base,
    /// Side `n` (1-based) of a conflict of any number of sides.
    Side(usize),
}

impl Pick {
    /// The version of `c` this picks (`None`: no file).
    pub fn term(self, c: &Conflict) -> Result<Term> {
        let sides = c.adds.len();
        match self {
            Pick::Ours => Ok(c.adds[0].clone()),
            Pick::Theirs if sides == 2 => Ok(c.adds[1].clone()),
            Pick::Base if c.removes.len() == 1 => Ok(c.removes[0].clone()),
            Pick::Side(n) if (1..=sides).contains(&n) => Ok(c.adds[n - 1].clone()),
            Pick::Side(n) => Err(VeilError::repo(format!("there is no side {n}: this conflict has {sides} sides"))),
            Pick::Theirs | Pick::Base => Err(VeilError::repo(format!(
                "this conflict has {sides} sides and {} bases; pick one with `--side N`",
                c.removes.len()
            ))),
        }
    }
}

/// `tree` with the entry at `path` replaced by `entry` (removed for `None`; directories left empty disappear, missing ones are created).
pub fn set_entry(store: &ObjectStore, tree: &ObjectId, path: &VPath, entry: Option<TreeEntry>) -> Result<ObjectId> {
    let comps: Vec<&str> = path.components().collect();
    let Some((last, dirs)) = comps.split_last() else {
        return Err(VeilError::InvalidPath("the root is not a file".into()));
    };
    let mut chain: Vec<crate::object::Tree> = vec![(*store.tree_object(tree)?).clone()];
    for d in dirs {
        let next = match chain.last().expect("non-empty").get(d) {
            Some(e) if e.kind == EntryKind::Dir => (*store.tree_object(&e.id)?).clone(),
            None if entry.is_some() => crate::object::Tree::default(),
            None => return Ok(*tree),
            Some(_) => return Err(VeilError::NotFound(path.to_string())),
        };
        chain.push(next);
    }
    crate::tree::rebuild_path(store, chain, dirs, last, entry)
}

impl crate::repo::Repo {
    /// `vl resolve PATHS --ours|--theirs|--base|--side N`: replace each conflict entry at or below `paths` in the working copy of `ws` by the version `pick` names, exactly as that version is recorded (its sealing, its executable bit; "no file" removes the path). No content is read or sealed, so a version keeps its audience: choosing a side sealed for a scope keeps it sealed for that scope. Returns the resolved paths. The caller checks the result out.
    pub fn resolve_conflicts(&mut self, ws: &str, paths: &[VPath], pick: Pick) -> Result<Vec<VPath>> {
        let mut tx = self.transaction("resolve conflicts")?;
        let wc_id = tx.view.workspace(ws)?.wc;
        let wc = tx.repo().snapshot(&wc_id)?;
        let store = tx.repo().store.clone();
        let under = |p: &VPath| paths.iter().any(|f| p.starts_with(f));
        let found: Vec<VPath> = conflict_paths(&store, &wc.tree)?.into_iter().filter(|p| under(p)).collect();
        if found.is_empty() {
            let names: Vec<&str> = paths.iter().map(|p| p.as_str()).collect();
            let marked: Vec<&String> = wc.conflicts.iter().filter(|c| VPath::new(c).is_ok_and(|p| under(&p))).collect();
            return Err(VeilError::repo(match marked.is_empty() {
                true => format!("no conflict at {} in the working copy (`vl resolve --list` lists them)", names.join(", ")),
                false => format!(
                    "{} holds a conflict recorded as markers in the file (by a merge in an older repository format): edit the file to resolve it",
                    marked.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                ),
            }));
        }
        let mut tree = wc.tree;
        for p in &found {
            let e = crate::tree::lookup(&store, &tree, p)?.expect("found above");
            let c = store.conflict(&e.id)?;
            let chosen = pick.term(&c).map_err(|err| VeilError::repo(format!("{p}: {err}")))?;
            if let Some(t) = &chosen {
                if store.is_partial() && !store.has_main(&t.id) {
                    let raw = store.get_raw(&t.id)?;
                    store.put_raw(&t.id, &raw)?;
                }
            }
            tree = set_entry(&store, &tree, p, chosen.map(|t| t.entry(&e.name)))?;
        }
        let mut new = (*wc).clone();
        new.tree = tree;
        new.predecessors = vec![wc_id];
        new.timestamp = crate::now_millis();
        tx.rewrite(wc_id, new)?;
        let what = match pick {
            Pick::Ours => "ours".to_string(),
            Pick::Theirs => "theirs".to_string(),
            Pick::Base => "base".to_string(),
            Pick::Side(n) => format!("side {n}"),
        };
        let names: Vec<&str> = found.iter().map(|p| p.as_str()).collect();
        tx.set_description(format!("resolve {} ({what})", names.join(" ")));
        tx.commit()?;
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(n: u8) -> Term {
        Some(ConflictTerm {
            kind: crate::object::TermKind::File,
            id: ObjectId([n; 32]),
            size: 0,
            executable: false,
            visibility: Visibility::Public,
        })
    }

    fn m3(base: Term, ours: Term, theirs: Term) -> Merge {
        Merge {
            adds: vec![ours, theirs],
            removes: vec![base],
        }
    }

    #[test]
    fn three_way_of_resolved_terms() {
        let m = Merge::three_way(Merge::resolved(t(1)), Merge::resolved(t(2)), Merge::resolved(t(3)));
        assert_eq!(m, m3(t(1), t(2), t(3)));
        assert_eq!(m.clone().simplify(), m);
        assert_eq!(m.trivial(), None);
    }

    #[test]
    fn trivial_cases() {
        assert_eq!(m3(t(1), t(1), t(3)).trivial(), Some(t(3)));
        assert_eq!(m3(t(1), t(2), t(1)).trivial(), Some(t(2)));
        assert_eq!(m3(t(1), t(2), t(2)).trivial(), Some(t(2)), "both sides made the same change");
        assert_eq!(m3(None, t(2), t(2)).trivial(), Some(t(2)));
        assert_eq!(m3(t(1), None, None).trivial(), Some(None), "deleted on both sides");
        assert_eq!(m3(t(1), None, t(1)).trivial(), Some(None));
        assert_eq!(m3(t(1), None, t(3)).trivial(), None, "modify/delete");
    }

    #[test]
    fn simplify_preserves_base_pairings() {
        let m = Merge {
            adds: vec![t(2), t(3), t(4)],
            removes: vec![t(1), t(2)],
        }
        .simplify();
        assert_eq!(m.adds, vec![t(4), t(3)]);
        assert_eq!(m.removes, vec![t(1)]);

        let m = Merge {
            adds: vec![t(1), t(2), t(3), t(4)],
            removes: vec![t(5), t(6), t(2)],
        }
        .simplify();
        assert_eq!(m.adds, vec![t(1), t(4), t(3)]);
        assert_eq!(m.removes, vec![t(5), t(6)]);
    }

    #[test]
    fn merge_keeps_a_symlink_conflict_when_the_other_side_edits_a_different_file() {
        use crate::{merge::merge_trees, object::Tree, MemoryBackend, Repo};
        let repo = Repo::init(std::sync::Arc::new(MemoryBackend::new()), None, "user").unwrap();
        let store = repo.store();
        let file = |name, contents: &[u8]| TreeEntry {
            kind: EntryKind::File,
            size: contents.len() as u64,
            ..TreeEntry::dir(name, store.store_file(contents, &Visibility::Public).unwrap())
        };
        let tree = |x, y| store.put_tree(&Tree { entries: vec![x, y] }).unwrap();
        let x = file("x", b"base");
        let y = file("y", b"other");
        let link = TreeEntry { kind: EntryKind::Symlink, ..file("x", b"y") };
        let conflict = Conflict {
            adds: vec![Some(ConflictTerm::of(&link)), Some(ConflictTerm::of(&file("x", b"changed")))],
            removes: vec![Some(ConflictTerm::of(&x))],
        };
        let c = TreeEntry::conflict("x", store.put_conflict(&conflict).unwrap());
        let edit = file("y", b"edited");
        let base = tree(x.clone(), y.clone());
        let outcome = merge_trees(store, Some(base), tree(c.clone(), y), tree(x, edit.clone())).unwrap();
        assert_eq!(outcome.tree, tree(c, edit));
    }

    #[test]
    fn rebasing_a_conflict_onto_its_resolution_resolves_it() {
        let c = m3(t(1), t(2), t(3));
        let m = Merge::three_way(Merge::resolved(t(2)), Merge::resolved(t(3)), c).simplify();
        assert_eq!(m.trivial(), Some(t(3)));
        let c = m3(t(1), t(2), t(3));
        let m = Merge::three_way(Merge::resolved(t(2)), Merge::resolved(t(4)), c).simplify();
        assert_eq!(m.trivial(), None);
        assert_eq!(m, m3(t(1), t(4), t(3)));
        let m2 = Merge::three_way(Merge::resolved(t(4)), Merge::resolved(t(2)), Merge::of_conflict(m.into_conflict().unwrap().unwrap())).simplify();
        assert_eq!(m2, m3(t(1), t(2), t(3)));
    }

    #[test]
    fn merging_two_conflicts_flattens() {
        let a = m3(t(1), t(2), t(3));
        let b = m3(t(1), t(2), t(4));
        let m = Merge::three_way(Merge::resolved(t(2)), a, b).simplify();
        assert_eq!(m.adds.len(), 3, "{m:?}");
        assert_eq!(m.trivial(), None);
        let c = m.clone().into_conflict().unwrap().unwrap();
        assert_eq!(c.removes.len(), 2);
        let a = m3(t(1), t(2), t(3));
        let m = Merge::three_way(Merge::resolved(t(2)), a.clone(), a.clone()).simplify();
        assert_eq!(m.trivial(), None);
        assert_eq!(m.adds.len(), 3);
    }

    #[test]
    fn executable_bits_merge_on_their_own() {
        let x = |n: u8, e: bool| {
            Some(ConflictTerm {
                executable: e,
                ..t(n).unwrap()
            })
        };
        assert!(merged_executable(&m3(x(1, false), x(2, false), x(3, true))));
        assert!(!merged_executable(&m3(x(1, true), x(2, false), x(3, true))));
        assert!(merged_executable(&m3(x(1, false), x(2, true), x(3, false))));
    }

    #[test]
    fn markers_parse_back_into_sides() {
        let base = b"a\nb\nc\nd\n";
        let ours = b"a\nB1\nc\nd\n";
        let theirs = b"a\nB2\nc\nD\n";
        let marked = diffy::MergeOptions::new()
            .set_conflict_style(diffy::ConflictStyle::Diff3)
            .merge_bytes(base, ours, theirs)
            .unwrap_err();
        let style = Style::Diff3 {
            marker_len: 7,
            base_shown: true,
        };
        let (o, b, t) = parse_markers(&marked, &style).unwrap();
        assert_eq!(o, b"a\nB1\nc\nD\n");
        assert_eq!(b, b"a\nb\nc\nD\n");
        assert_eq!(t, b"a\nB2\nc\nD\n");
        let edited = [b"top\n".as_slice(), &marked].concat();
        let (o, _, t) = parse_markers(&edited, &style).unwrap();
        assert!(o.starts_with(b"top\n") && t.starts_with(b"top\n"));
        assert!(parse_markers(b"a\nB\nc\nD\n", &style).is_none());
        assert!(!has_markers(b"a\nB\nc\nD\n", &style));
        assert!(has_markers(&marked, &style));
        let broken = [marked.as_slice(), b">>>>>>> theirs\n"].concat();
        assert!(parse_markers(&broken, &style).is_none());
    }

    #[test]
    fn hidden_base_parses_with_an_empty_base() {
        let marked = diffy::MergeOptions::new()
            .set_conflict_style(diffy::ConflictStyle::Merge)
            .merge_bytes(b"", b"x\n", b"y\n")
            .unwrap_err();
        let style = Style::Diff3 {
            marker_len: 7,
            base_shown: false,
        };
        let (o, b, t) = parse_markers(&marked, &style).unwrap();
        assert_eq!((o.as_slice(), b.as_slice(), t.as_slice()), (b"x\n".as_slice(), b"".as_slice(), b"y\n".as_slice()));
    }

    #[test]
    fn marker_length_grows_past_marker_like_content() {
        assert_eq!(marker_len([b"a\n".as_slice()]), 7);
        assert_eq!(marker_len([b"=======\n".as_slice()]), 8);
        assert_eq!(marker_len([b"x <<<<<<<<<< y\n".as_slice()]), 7, "only line starts count");
    }
}
