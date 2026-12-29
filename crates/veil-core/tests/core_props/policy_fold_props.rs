
use proptest::prelude::*;
use veil_core::{
    policy::{save_accepted, weakens, working_copy_policy, Classification, Policy, Tier, POLICY_FILE},
    vpath::VPath,
    MemoryBackend, StorageBackend,
};

const PATTERNS: &[&str] = &[
    "notes/**",
    "notes/",
    "notes/private.md",
    "*.md",
    ".env",
    "*.pem",
    "a/",
    "a/x",
    "**",
    "b/*.txt",
    "secrets/",
    ".git",
    "keys/id_rsa",
];

const TIERS: &[&str] = &["public", "public!", "cloak team", "cloak ops", "isolate", "ignore"];

const PATHS: &[(&str, bool)] = &[
    ("notes/private.md", false),
    ("notes/a.md", false),
    ("notes/.env", false),
    ("notes/secrets/k.pem", false),
    ("a/x", false),
    ("a/x/k.pem", false),
    ("a/y.md", false),
    (".env", false),
    ("b/c.txt", false),
    ("b/k.pem", false),
    ("k.pem", false),
    ("keys/id_rsa", false),
    ("README.md", false),
    ("secrets/.env.db", false),
    ("a/secrets/x.md", false),
    (".git/config", false),
    ("sub/.git", false),
    ("notes/.git/HEAD", false),
    ("notes", true),
    ("a", true),
    ("a/x", true),
    ("secrets", true),
];

fn rule() -> impl Strategy<Value = String> {
    (0..PATTERNS.len(), 0..TIERS.len()).prop_map(|(p, t)| format!("{} {}", PATTERNS[p], TIERS[t]))
}

#[derive(Clone, Debug)]
enum Edit {
    Insert(usize, String),
    Remove(usize),
    Move(usize, usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<usize>(), rule()).prop_map(|(i, r)| Edit::Insert(i, r)),
        any::<usize>().prop_map(Edit::Remove),
        (any::<usize>(), any::<usize>()).prop_map(|(a, b)| Edit::Move(a, b)),
    ]
}

fn apply(mut lines: Vec<String>, edits: &[Edit]) -> Vec<String> {
    for e in edits {
        match e {
            Edit::Insert(i, r) => {
                let i = i % (lines.len() + 1);
                lines.insert(i, r.clone());
            }
            Edit::Remove(i) if !lines.is_empty() => {
                let i = i % lines.len();
                lines.remove(i);
            }
            Edit::Move(a, b) if !lines.is_empty() => {
                let l = lines.remove(a % lines.len());
                lines.insert(b % (lines.len() + 1), l);
            }
            _ => {}
        }
    }
    lines
}

fn text(lines: &[String]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn classify(p: &Policy, path: &str, dir: bool) -> Classification {
    p.classify(&VPath::new(path).unwrap(), dir)
}

fn snapshot(accepted: &str, parent: &str, current: &str) -> (Policy, String) {
    let local = MemoryBackend::new();
    let fs = MemoryBackend::new();
    save_accepted(&local, accepted.as_bytes()).unwrap();
    fs.write(&VPath::new(POLICY_FILE).unwrap(), current.as_bytes()).unwrap();
    let wp = working_copy_policy(&local, &fs, Some(Some(parent.as_bytes()))).unwrap();
    let pin = wp.accept.map_or_else(|| accepted.to_string(), |t| String::from_utf8(t).unwrap());
    (wp.policy, pin)
}

fn check(a: &[String], pending: &[Edit], mine: &[Edit]) -> Result<(), TestCaseError> {
    let p = apply(a.to_vec(), pending);
    let c = apply(p.clone(), mine);
    let (at, pt, ct) = (text(a), text(&p), text(&c));
    let (effective, pin) = snapshot(&at, &pt, &ct);
    let (acc, cur, new) = (Policy::parse(&at), Policy::parse(&ct), Policy::parse(&pin));
    for &(path, dir) in PATHS {
        let (ka, kc, kn) = (classify(&acc, path, dir), classify(&cur, path, dir), classify(&new, path, dir));
        prop_assert!(
            !(weakens(&ka, &kn) && weakens(&kc, &kn)),
            "{path}: the new accepted policy says {:?}, weaker than both the accepted {:?} and the member's {:?}\n\
             accepted:\n{at}pending:\n{pt}member:\n{ct}new accepted:\n{pin}",
            kn.tier,
            ka.tier,
            kc.tier
        );
        let ke = effective.classify(&VPath::new(path).unwrap(), dir);
        if p == c {
            prop_assert!(!weakens(&ka, &kn) && !weakens(&ka, &ke), "{path}: pending-only change applied: {pt}");
        }
        prop_assert!(
            !(weakens(&ka, &ke) && weakens(&kc, &ke)),
            "{path}: the snapshot applies {:?}\naccepted:\n{at}pending:\n{pt}member:\n{ct}",
            ke.tier
        );
    }
    let lines = |policy: &Policy| policy.rules().iter().filter(|r| !r.builtin).map(|r| r.to_line()).collect::<Vec<_>>();
    let (la, lp, lc) = (lines(&acc), lines(&Policy::parse(&pt)), lines(&cur));
    let pinned = lines(&new);
    for l in &pinned {
        let added_by_member = lc.iter().filter(|x| *x == l).count() > lp.iter().filter(|x| *x == l).count();
        let protective = lc.contains(l) && (l.ends_with(" isolate") || l.ends_with(" ignore"));
        prop_assert!(
            la.contains(l) || added_by_member || protective,
            "'{l}' came from the pending change\naccepted:\n{at}pending:\n{pt}member:\n{ct}new accepted:\n{pin}"
        );
    }
    let (_, again) = snapshot(&pin, &pt, &ct);
    let after = lines(&Policy::parse(&again));
    if after != pinned {
        // A second snapshot can take the current file only when the pending
        // change is settled or the remaining changes cannot weaken protection.
        prop_assert_eq!(&after, &lc, "second snapshot changed the pin: {} then {}", pin, again);
        if lp != pinned {
            for &(path, dir) in PATHS {
                prop_assert!(
                    !weakens(&classify(&new, path, dir), &classify(&cur, path, dir)),
                    "{path}: second snapshot weakened the pin: {pin} then {again}"
                );
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 1000,
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_folded_edit_is_never_weaker_than_both_policies(
        a in prop::collection::vec(rule(), 0..6),
        pending in prop::collection::vec(edit(), 1..4),
        mine in prop::collection::vec(edit(), 1..4),
    ) {
        check(&a, &pending, &mine)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn a_pending_exposure_is_not_accepted_by_an_unrelated_edit(
        stem in "[a-z]{1,10}",
        wildcard in any::<bool>(),
        mine in prop::collection::vec("[a-z]{1,8}", 0..4),
    ) {
        // The member changes only unrelated notes, or makes no effective change.
        let path = format!("{stem}.pem");
        let pattern = if wildcard { "*.pem" } else { &path };
        let pending = format!("{pattern} public!\n");
        prop_assert_eq!(classify(&Policy::parse(&pending), &path, false).tier, Tier::Public);
        let mut current = pending.clone();
        for note in mine {
            current.push_str(&format!("notes/{note} isolate\n"));
        }
        let mut pin = String::new();
        for _ in 0..2 {
            let (effective, next) = snapshot(&pin, &pending, &current);
            prop_assert_eq!(classify(&effective, &path, false).tier, Tier::Isolated);
            prop_assert_eq!(classify(&Policy::parse(&next), &path, false).tier, Tier::Isolated);
            pin = next;
        }
    }
}

#[test]
fn everyday_edits_during_a_pending_change_are_folded() {
    let cases = [
        (
            "notes/private.md isolate\n",
            "notes/private.md isolate\n.env public!\n",
            "notes/** public\nnotes/private.md isolate\n.env public!\n",
            "notes/** public\nnotes/private.md isolate\n",
        ),
        ("", ".env public!\n", ".env public!\n.envrc public!\n", ".envrc public!\n"),
        (
            "a/ isolate\nb/ public!\n",
            "a/ isolate\nb/ public!\n.env public!\n",
            "a/ isolate\nsecrets/ cloak\nb/ public!\n.env public!\n",
            "a/ isolate\nsecrets/ cloak\nb/ public!\n",
        ),
        ("a/ isolate\nb/ cloak\n", "a/ isolate\nb/ cloak\n.env public!\n", "b/ cloak\n.env public!\n", "b/ cloak\n"),
    ];
    for (a, p, c, want) in cases {
        let (_, pin) = snapshot(a, p, c);
        assert!(Policy::parse(&pin).same_rules(&Policy::parse(want)), "accepted {a:?}, pending {p:?}, member {c:?}: got\n{pin}");
    }
}

