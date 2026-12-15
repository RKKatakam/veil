
use crate::adversarial_support;

use std::{path::Path, process::Stdio};

use adversarial_support::*;
use serde_json::Value;

fn json(env: &Env, cwd: &Path, args: &[&str]) -> Value {
    serde_json::from_str(&env.stdout("alice", cwd, args)).unwrap()
}

fn with_env(env: &Env, cwd: &Path, vars: &[(&str, &str)], args: &[&str]) -> std::process::Output {
    let mut c = env.cmd("alice", cwd, args);
    for (k, v) in vars {
        c.env(k, v);
    }
    c.stdin(Stdio::null()).output().unwrap()
}

const AGENT: &[(&str, &str)] = &[
    ("VEIL_AGENT", "claude-code/2.3"),
    ("VEIL_AGENT_TASK", "TASK-5521 add the handler"),
    ("VEIL_AGENT_PROMPT_REF", "transcript:7f3a"),
    ("VEIL_AGENT_RUN", "run-41"),
];

#[test]
fn an_agents_commits_carry_its_attribution_from_vls_environment() {
    let env = Env::new();
    let proj = env.project("alice", "p", &[("README", "hi\n")]);
    write(&proj, "src/api.rs", "fn handler() {}\n");
    let out = with_env(&env, &proj, AGENT, &["commit", "-m", "api handler"]);
    assert!(out.status.success(), "{}", text(&out));
    write(&proj, "notes.txt", "a person's notes\n");
    env.ok("alice", &proj, &["commit", "-m", "notes"]);

    let log = json(&env, &proj, &["log", "--json", "--agent", "claude-*"]);
    let entries = log["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{log}");
    assert_eq!(entries[0]["description"], "api handler");
    assert_eq!(entries[0]["agent"]["agent"], "claude-code/2.3");
    assert_eq!(entries[0]["agent"]["task"], "TASK-5521 add the handler");
    assert_eq!(entries[0]["agent"]["prompt"], "transcript:7f3a");
    assert_eq!(entries[0]["agent"]["run"], "run-41");
    let by_revset = json(&env, &proj, &["log", "--json", "-r", "agent(claude-code/2.3)"]);
    assert_eq!(by_revset["entries"].as_array().unwrap().len(), 1, "{by_revset}");
    let none = json(&env, &proj, &["log", "--json", "--agent", "codex*"]);
    assert!(none["entries"].as_array().unwrap().is_empty(), "{none}");
    let all = json(&env, &proj, &["log", "--json"]);
    let notes = all["entries"].as_array().unwrap().iter().find(|e| e["description"] == "notes").unwrap().clone();
    assert!(notes.get("agent").is_none(), "{notes}");
    let text_log = env.stdout("alice", &proj, &["log", "--agent", "claude-*"]);
    assert!(text_log.contains("agent: claude-code/2.3 · task: TASK-5521 add the handler · run: run-41"), "{text_log}");
    let show = env.stdout("alice", &proj, &["show", entries[0]["snapshot_id"].as_str().unwrap()]);
    assert!(show.contains("Agent     : claude-code/2.3") && show.contains("Task      : TASK-5521") && show.contains("Prompt    : transcript:7f3a"), "{show}");
}

#[test]
fn hostile_attribution_in_the_environment_is_refused_without_echoing_it() {
    let env = Env::new();
    let proj = env.project("alice", "p", &[("README", "hi\n")]);
    write(&proj, "x.txt", "x\n");
    let long = "t".repeat(5 * 1024);
    let wide = "a".repeat(129);
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![("VEIL_AGENT", "evil\u{1b}[2J\u{1b}]8;;https://x\u{7}")],
        vec![("VEIL_AGENT", "ok"), ("VEIL_AGENT_TASK", "task \u{1b}[31m red")],
        vec![("VEIL_AGENT", "ok"), ("VEIL_AGENT_TASK", &long)],
        vec![("VEIL_AGENT", "ok"), ("VEIL_AGENT_RUN", "run with spaces")],
        vec![("VEIL_AGENT", &wide)],
        vec![("VEIL_AGENT_TASK", "a task without an agent")],
    ];
    for vars in cases {
        let out = with_env(&env, &proj, &vars, &["commit", "-m", "hostile"]);
        let t = text(&out);
        assert!(!out.status.success(), "{vars:?}: accepted:\n{t}");
        assert!(t.contains("VEIL_AGENT"), "{vars:?}: the refusal names no variable: {t}");
        assert!(!t.contains('\u{1b}'), "{vars:?}: the refusal echoes an escape");
        assert!(!t.contains(&"t".repeat(100)), "{vars:?}: the refusal echoes the value");
    }
    let log = env.stdout("alice", &proj, &["log"]);
    assert!(!log.contains("hostile"), "a refused commit was recorded:\n{log}");
}
