//! Diff hunks of one text file, and the file with a chosen subset of them applied: the pure logic under `vl split -i` and `vl squash -i` (`crate::selection` does the trees, sealing and audiences).

use std::{collections::BTreeSet, ops::Range};

/// What a line of a hunk is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Context,
    Removed,
    Added,
}

impl LineKind {
    /// The unified-diff prefix: ` `, `-` or `+`.
    pub fn prefix(self) -> char {
        match self {
            LineKind::Context => ' ',
            LineKind::Removed => '-',
            LineKind::Added => '+',
        }
    }
}

/// One line of a hunk, with its line break (none for a last line without one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub kind: LineKind,
    pub text: String,
}

/// A run of changed lines inside a hunk: the smallest unit a selection can take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// 0-based index, in the old text, of the first line it replaces (where it inserts, if it removes nothing).
    pub old_at: usize,
    /// How many old lines it removes.
    pub old_len: usize,
    /// 0-based index, in the new text, of the first line it adds.
    pub new_at: usize,
    /// The lines it adds, with their line breaks.
    pub added: Vec<String>,
    /// Its lines in [`Hunk::lines`]: `lines[first..end]`.
    pub first: usize,
    pub end: usize,
}

/// One hunk, as `vl diff` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk {
    /// The `@@ -old_start,old_lines +new_start,new_lines @@` header (1-based, as in a unified diff and in `vl diff --json`).
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<Line>,
    /// Its runs of changed lines, in order (at least one).
    pub blocks: Vec<Block>,
}

/// The hunks between two versions of a text file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextDiff {
    pub hunks: Vec<Hunk>,
}

/// A block, named by its hunk and its place in the hunk (both 0-based).
pub type BlockId = (usize, usize);

impl TextDiff {
    /// Every block, in order.
    pub fn all_blocks(&self) -> BTreeSet<BlockId> {
        self.hunks
            .iter()
            .enumerate()
            .flat_map(|(h, hunk)| (0..hunk.blocks.len()).map(move |b| (h, b)))
            .collect()
    }

    /// No hunks: the two texts are equal.
    pub fn is_empty(&self) -> bool {
        self.hunks.is_empty()
    }
}

/// The lines of `text`, each with its line break (`\n`, so `\r\n` keeps its `\r`); a last line without one is a line too. This is how `diffy` splits lines, so block positions index into it.
pub fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

// Visit runs of edits as zero-based ranges in the hunk, old file and new file.
fn visit_blocks(h: &diffy::Hunk<'_, str>, mut emit: impl FnMut(Range<usize>, Range<usize>, Range<usize>)) {
    let start = |r: diffy::HunkRange| if r.is_empty() { r.start() } else { r.start() - 1 };
    let (mut old, mut new) = (start(h.old_range()), start(h.new_range()));
    let mut i = 0;
    while i < h.lines().len() {
        if matches!(h.lines()[i], diffy::Line::Context(_)) {
            old += 1;
            new += 1;
            i += 1;
            continue;
        }
        let (first, old_at, new_at) = (i, old, new);
        while let Some(line) = h.lines().get(i) {
            match line {
                diffy::Line::Context(_) => break,
                diffy::Line::Delete(_) => old += 1,
                diffy::Line::Insert(_) => new += 1,
            }
            i += 1;
        }
        emit(first..i, old_at..old, new_at..new);
    }
}

/// The hunks from `old` to `new` (see the module documentation).
pub fn diff_text(old: &str, new: &str) -> TextDiff {
    let mut scratch = String::new();
    let patch = crate::textmerge::create_patch(old, new, &mut scratch);
    let hunks = patch
        .hunks()
        .iter()
        .map(|h| {
            let (or, nr) = (h.old_range(), h.new_range());
            let lines: Vec<_> = h.lines().iter().map(|l| {
                let (kind, text) = match l {
                    diffy::Line::Context(s) => (LineKind::Context, *s),
                    diffy::Line::Delete(s) => (LineKind::Removed, *s),
                    diffy::Line::Insert(s) => (LineKind::Added, *s),
                };
                Line { kind, text: text.to_string() }
            }).collect();
            let mut blocks = Vec::new();
            visit_blocks(h, |span, old, new| {
                blocks.push(Block {
                    old_at: old.start,
                    old_len: old.len(),
                    new_at: new.start,
                    added: lines[span.clone()].iter().filter(|l| l.kind == LineKind::Added).map(|l| l.text.clone()).collect(),
                    first: span.start,
                    end: span.end,
                });
            });
            Hunk {
                old_start: or.start(),
                old_lines: or.len(),
                new_start: nr.start(),
                new_lines: nr.len(),
                lines,
                blocks,
            }
        })
        .collect();
    TextDiff { hunks }
}

/// The blocks of [`diff_text`] as positions only, `(old_at, old_len, new_at, new_len)`, 0-based, in order, without copying a line: what mapping lines from `old` to `new` needs (the server's PR anchors).
pub fn blocks(old: &str, new: &str) -> Vec<(usize, usize, usize, usize)> {
    let mut scratch = String::new();
    let patch = crate::textmerge::create_patch(old, new, &mut scratch);
    let mut out = Vec::new();
    for h in patch.hunks() {
        visit_blocks(h, |_, old, new| out.push((old.start, old.len(), new.start, new.len())));
    }
    out
}

/// `old` with the blocks `take` chooses applied (see the module documentation). `diff` must be [`diff_text`] of `old` and some new text.
pub fn apply(old: &str, diff: &TextDiff, take: impl Fn(BlockId) -> bool) -> String {
    let old_lines = lines(old);
    let mut out = String::with_capacity(old.len());
    let mut at = 0;
    for (h, hunk) in diff.hunks.iter().enumerate() {
        for (b, block) in hunk.blocks.iter().enumerate() {
            let start = block.old_at.min(old_lines.len());
            for l in &old_lines[at.min(start)..start] {
                out.push_str(l);
            }
            let end = (block.old_at + block.old_len).min(old_lines.len());
            if take((h, b)) {
                for l in &block.added {
                    out.push_str(l);
                }
            } else {
                for l in &old_lines[start..end] {
                    out.push_str(l);
                }
            }
            at = end;
        }
    }
    for l in &old_lines[at.min(old_lines.len())..] {
        out.push_str(l);
    }
    out
}

/// The lines to show for block `b` of `hunk` on its own (`s` in the picker): the block with up to three lines of context on each side, and its `@@` header.
pub fn block_view(hunk: &Hunk, b: usize) -> (String, &[Line]) {
    let block = &hunk.blocks[b];
    let ctx = |i: usize| hunk.lines.get(i).is_some_and(|l| l.kind == LineKind::Context);
    let mut start = block.first;
    while start > 0 && block.first - start < 3 && ctx(start - 1) {
        start -= 1;
    }
    let mut end = block.end;
    while end < hunk.lines.len() && end - block.end < 3 && ctx(end) {
        end += 1;
    }
    let before = block.first - start;
    let shown = &hunk.lines[start..end];
    let old_n = shown.iter().filter(|l| l.kind != LineKind::Added).count();
    let new_n = shown.iter().filter(|l| l.kind != LineKind::Removed).count();
    let old_s = block.old_at - before;
    let new_s = block.new_at - before;
    let one = |s: usize, n: usize| if n > 0 { s + 1 } else { s };
    (format!("@@ -{},{} +{},{} @@", one(old_s, old_n), old_n, one(new_s, new_n), new_n), shown)
}

#[cfg(test)]
mod tests {
    #[test]
    fn blocks_are_diff_texts_positions() {
        assert_eq!(blocks("", "x\n"), [(0, 0, 0, 1)]);
        assert_eq!(blocks("x\ny\n", ""), [(0, 2, 0, 0)]);
        assert_eq!(blocks("a\nb\nc\n", "a\nB\nc\nd\n"), [(1, 1, 1, 1), (3, 0, 3, 1)]);
        let cases = [("a\nb\nc\n", "a\nB\nc\nd\n"), ("", "x\n"), ("x\ny\n", ""), ("a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n", "A\nb\nc\nd\ne\nf\ng\nh\ni\nJ\nk\n")];
        for (old, new) in cases {
            let want: Vec<(usize, usize, usize, usize)> =
                diff_text(old, new).hunks.iter().flat_map(|h| h.blocks.iter().map(|b| (b.old_at, b.old_len, b.new_at, b.added.len()))).collect();
            assert_eq!(super::blocks(old, new), want, "{old:?} -> {new:?}");
        }
    }

    use super::*;

    fn all(d: &TextDiff) -> impl Fn(BlockId) -> bool + '_ {
        let s = d.all_blocks();
        move |id| s.contains(&id)
    }

    #[test]
    fn hunks_match_vl_diff_and_split_into_blocks() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n";
        let new = "1\nTWO\n3\n4\n5\nSIX\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\nextra\n";
        let d = diff_text(old, new);
        assert_eq!(d.hunks.len(), 2, "the edits at 2 and 6 share a hunk; the append is its own");
        assert_eq!(d.hunks[0].blocks.len(), 2);
        assert_eq!(d.hunks[1].blocks.len(), 1);
        let p = diffy::create_patch(old, new);
        for (h, ph) in d.hunks.iter().zip(p.hunks()) {
            assert_eq!((h.old_start, h.old_lines), (ph.old_range().start(), ph.old_range().len()));
            assert_eq!((h.new_start, h.new_lines), (ph.new_range().start(), ph.new_range().len()));
        }
        assert_eq!(apply(old, &d, all(&d)), new);
        assert_eq!(apply(old, &d, |_| false), old);
        assert_eq!(apply(old, &d, |id| id == (0, 1)), old.replacen("\n6\n", "\nSIX\n", 1));
        assert_eq!(apply(old, &d, |id| id.0 == 1), format!("{old}extra\n"));
        let (header, lines) = block_view(&d.hunks[0], 1);
        assert_eq!(header, "@@ -3,7 +3,7 @@");
        assert_eq!(lines.iter().filter(|l| l.kind != LineKind::Context).count(), 2);
    }

    #[test]
    fn line_breaks_survive_exactly() {
        for (old, new) in [
            ("a\r\nb\r\n", "a\r\nB\r\n"),
            ("a\nb", "a\nb\n"),
            ("a\nb\n", "a\nb"),
            ("", "x"),
            ("x", ""),
            ("x\ny", "y\nx"),
        ] {
            let d = diff_text(old, new);
            assert_eq!(apply(old, &d, all(&d)), new, "{old:?} → {new:?}");
            assert_eq!(apply(old, &d, |_| false), old);
        }
    }
}
