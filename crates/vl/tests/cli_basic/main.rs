
#[path = "../adversarial_support/mod.rs"]
mod adversarial_support;

mod cli;
mod cli_polish;
mod doctor_lock_cli;
mod fsck;
mod gc;
mod json_cli;
mod materialise_cli;
mod round4_messages_cli;
mod tiers_cli;
mod upgrade_cli;
mod version;
mod working_copy_cli;

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn alice_command(home: &Path, cwd: &Path, args: &[&str]) -> Command {
    adversarial_support::command(home, "alice", cwd, args)
}

fn vl(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    alice_command(home, cwd, args).output().unwrap()
}

fn snapshot_dir(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            snapshot_dir(&e.path(), out);
        } else {
            out.push((e.path(), std::fs::read(e.path()).unwrap()));
        }
    }
    out.sort();
}
