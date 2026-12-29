
#[path = "../adversarial_support/mod.rs"]
mod adversarial_support;

#[cfg(target_os = "linux")]
mod confine_cli;
#[cfg(target_os = "linux")]
mod mount_cli;
mod ws_sandbox_cli;
mod ws_sparse_cli;
#[cfg(target_os = "linux")]
mod ws_socket_cli;

use std::{os::unix::fs::MetadataExt, path::Path};

use adversarial_support::Env;

fn exec(env: &Env, proj: &Path, args: &[&str]) -> String {
    let mut all = vec!["ws", "exec", "agent"];
    all.extend_from_slice(args);
    env.ok("alice", proj, &all)
}

fn paths(env: &Env, proj: &Path, rev: &str) -> Vec<String> {
    env.stdout("alice", proj, &["files", "-r", rev])
        .lines()
        .filter_map(|l| l.split_whitespace().rfind(|t| *t != "*").map(str::to_string))
        .collect()
}

fn ino(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().ino()
}
