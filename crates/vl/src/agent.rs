//! Agent attribution (`Snapshot::agent`) comes **only from this `vl`
//! process's own arguments and environment**, never from anything in the
//! repository, the working copy or a sandbox.
//!
//! * `VEIL_AGENT`, `VEIL_AGENT_TASK`, `VEIL_AGENT_PROMPT_REF` and
//!   `VEIL_AGENT_RUN`, for an agent (or harness) that drives `vl` itself:
//!   every snapshot the command creates carries them.
//! * `vl ws exec NAME --agent A [--task T] [--prompt-ref R] [--run ID]`: the
//!   recorded snapshot carries them (the flags win over the environment).
//!   A command inside the sandbox cannot reach the repository at all, so
//!   whatever it sets in its own environment never reaches a snapshot.
//!
//! The workspace socket (S8) stamps through [`current`] too, ignoring any
//! attribution its caller sends.

use std::sync::Mutex;

use anyhow::{bail, Result};
use clap::Args;
use veil_core::object::Attribution;

/// `vl ws exec`'s attribution flags.
#[derive(Args, Debug, Clone, Default)]
pub struct AgentArgs {
    /// Record the run as made by this agent (e.g. "claude-code opus-5.5"); also $VEIL_AGENT.
    #[arg(long, value_name = "AGENT")]
    pub agent: Option<String>,
    /// The agent's task: an id or title (with --agent); also $VEIL_AGENT_TASK.
    #[arg(long, value_name = "TASK", requires = "agent")]
    pub task: Option<String>,
    /// A reference to the agent's prompt: a URL, transcript id or digest (with --agent); also $VEIL_AGENT_PROMPT_REF.
    #[arg(long, value_name = "REF", requires = "agent")]
    pub prompt_ref: Option<String>,
    /// The harness's run or session id (with --agent); also $VEIL_AGENT_RUN.
    #[arg(long, value_name = "ID", requires = "agent")]
    pub run: Option<String>,
}

enum Source {
    Environment,
    Fixed(Option<Attribution>),
}

static SOURCE: Mutex<Source> = Mutex::new(Source::Environment);

fn checked(agent: String, task: Option<String>, prompt: Option<String>, run: Option<String>, source: &str) -> Result<Attribution> {
    let a = Attribution {
        agent,
        task: task.filter(|t| !t.is_empty()),
        prompt: prompt.filter(|p| !p.is_empty()),
        run: run.filter(|r| !r.is_empty()),
    };
    if let Err(why) = a.validate() {
        bail!("{source}: {why}");
    }
    Ok(a)
}

fn from_args(args: &AgentArgs) -> Result<Option<Attribution>> {
    args.agent.as_ref().map(|agent| {
        checked(agent.clone(), args.task.clone(), args.prompt_ref.clone(), args.run.clone(), "--agent")
    }).transpose()
}

/// Validate the run before opening the repository. Opening may independently
/// record local edits, so use only valid inherited attribution for those.
pub fn prepare_override(args: &AgentArgs) -> Result<()> {
    if from_args(args)?.is_some() {
        *SOURCE.lock().unwrap_or_else(|e| e.into_inner()) = Source::Fixed(from_env().unwrap_or(None));
    }
    Ok(())
}

/// Activate the run's attribution once the repository is open.
pub fn set_from_args(args: &AgentArgs) -> Result<()> {
    if let Some(a) = from_args(args)? {
        *SOURCE.lock().unwrap_or_else(|e| e.into_inner()) = Source::Fixed(Some(a));
    }
    Ok(())
}

fn env(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(v) if v.is_empty() => Ok(None),
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("${name} is not valid UTF-8"),
    }
}

/// This process's attribution: `vl ws exec`'s flags, else the
/// environment, else none.
pub fn current() -> Result<Option<Attribution>> {
    match &*SOURCE.lock().unwrap_or_else(|e| e.into_inner()) {
        Source::Environment => from_env(),
        Source::Fixed(a) => Ok(a.clone()),
    }
}

fn from_env() -> Result<Option<Attribution>> {
    let Some(agent) = env("VEIL_AGENT")? else {
        for other in ["VEIL_AGENT_TASK", "VEIL_AGENT_PROMPT_REF", "VEIL_AGENT_RUN"] {
            if env(other)?.is_some() {
                bail!("${other} is set without $VEIL_AGENT");
            }
        }
        return Ok(None);
    };
    checked(agent, env("VEIL_AGENT_TASK")?, env("VEIL_AGENT_PROMPT_REF")?, env("VEIL_AGENT_RUN")?, "$VEIL_AGENT").map(Some)
}

/// Propagate [`current`] to a child `vl` process, clearing any stale `VEIL_AGENT*` variables from the outer environment so CLI flags always win.
pub fn apply_to_command(cmd: &mut std::process::Command) -> Result<()> {
    for k in ["VEIL_AGENT", "VEIL_AGENT_TASK", "VEIL_AGENT_PROMPT_REF", "VEIL_AGENT_RUN"] {
        cmd.env_remove(k);
    }
    if let Some(a) = current()? {
        cmd.env("VEIL_AGENT", &a.agent);
        if let Some(t) = &a.task {
            cmd.env("VEIL_AGENT_TASK", t);
        }
        if let Some(p) = &a.prompt {
            cmd.env("VEIL_AGENT_PROMPT_REF", p);
        }
        if let Some(r) = &a.run {
            cmd.env("VEIL_AGENT_RUN", r);
        }
    }
    Ok(())
}
