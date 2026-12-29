//! Person-to-person secret shares (`docs/HUB.md` §13.17): `vl secret share PATH --with PERSON`, `vl secret unshare PATH --from PERSON`, `vl secret shares`, and the background pass that keeps them up to date.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use veil_core::{
    identity::parse_public_identity,
    policy::{valid_principal_name, Policy, Tier, SYNCED_SECRETS_POLICY},
    secret_share::{shareable, ShareInfo, SharePut, ShareRecord, ShareTarget, MAX_SHARE_BYTES},
    StorageBackend, VPath,
};

use crate::{
    api,
    ctx::{load_identity, Ctx},
    hub::{self, Client},
    hub_keys::{local_states, person_devices, How},
    render::{bold, dim, fmt_time, green, safe, warn, warn_untrusted, yellow},
};

pub const SHARE_SCHEMA: &str = "veil.secret.share/1";
pub const SHARES_SCHEMA: &str = "veil.secret.shares/1";

const STATE_FILE: &str = ".veil/local/secret-shares.json";
const STATE_LOCK: &str = ".veil/local/secret-shares.lock";
const HELD_DIR: &str = ".veil/local/secret-shares-held";

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    received: BTreeMap<String, ShareRecord>,
    /// Persisted before writing a delivery, until its receipt is durable. Keep
    /// the previous receipt too so an interrupted update can safely be retried.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending: BTreeMap<String, ShareRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    seen: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    made: BTreeMap<String, Made>,
    #[serde(flatten)]
    unknown: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Made {
    /// `secret_share::share_id` of (project, path, sharer, recipient).
    id: String,
    /// The last version this clone sealed.
    version: u64,
}

fn state_key(sharer: &str, path: &str) -> String {
    format!("{sharer}\u{0}{path}")
}

fn made_key(path: &str, recipient: &str) -> String {
    format!("{path}\u{0}{recipient}")
}

fn load_state(ctx: &Ctx) -> Result<State> {
    let path = ctx.root.join(STATE_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
        Err(e) => return Err(e).with_context(|| format!("checking {STATE_FILE}")),
        Ok(m) if !m.is_file() => bail!("{STATE_FILE} must be a regular file"),
        Ok(_) => {}
    }
    let bytes = ctx.fs.read(&VPath::new(STATE_FILE)?).with_context(|| format!("reading {STATE_FILE}"))?;
    serde_json::from_slice(&bytes).with_context(|| format!("reading {STATE_FILE}"))
}

fn with_state<T>(ctx: &Ctx, f: impl FnOnce(&mut State) -> T) -> Result<T> {
    let lock_path = ctx.root.join(STATE_LOCK);
    if let Some(dir) = lock_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: a valid descriptor; released when `lock` is closed.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!("locking {}: {}", lock_path.display(), std::io::Error::last_os_error());
        }
    }
    let mut st = load_state(ctx)?;
    let out = f(&mut st);
    ctx.fs.write(&VPath::new(STATE_FILE)?, &serde_json::to_vec(&st)?)?;
    drop(lock);
    Ok(out)
}

/// Does this clone take part in shares (it made or received one)? Then the background pass runs here even without a key of its own.
pub fn takes_part(ctx: &Ctx) -> bool {
    VPath::new(STATE_FILE).is_ok_and(|p| ctx.fs.exists(&p).unwrap_or(false))
}

fn client(ctx: &Ctx) -> Result<(Client, String)> {
    let (client, _) = crate::hub_cmd::client_for(ctx, "origin")?;
    let me = hub::signed_in_servers()?
        .into_iter()
        .find(|(a, _)| *a == client.url.authority)
        .map(|(_, p)| p)
        .ok_or_else(|| anyhow!("this device is not signed in to {} (`vl login`)", client.url.authority))?;
    Ok((client, me))
}

fn project_id(ctx: &Ctx) -> Result<String> {
    ctx.repo.keys().project_id().filter(|_| ctx.repo.keys().anchor().is_some_and(|a| !a.is_empty())).ok_or_else(|| {
        anyhow!(
            "this device does not trust this project's key rings yet: compare the project's fingerprint with an admin, \
             then run `vl identity confirm FINGERPRINT` here (`vl pull` shows the one the server claims)"
        )
    })
}

type Recipient = (Vec<(String, String)>, Vec<String>);

fn recipient_devices(ctx: &Ctx, client: &Client, person: &str, confirm: &[String]) -> Result<Recipient> {
    let pd = person_devices(ctx, client, &[person.to_string()], confirm)?.pop().ok_or_else(|| anyhow!("no devices"))?;
    if let Some(e) = pd.lookup_error {
        return Err(e).with_context(|| format!("listing devices for {}", safe(person)));
    }
    let rings = local_states(ctx);
    let mut ok = Vec::new();
    for (id, how) in &pd.confirmed {
        let Ok(p) = parse_public_identity(id) else { continue };
        let member = p.member_id();
        let revoked = rings.iter().any(|st| {
            !st.members.contains_key(&member)
                && (st.ever_members.contains(&member) || p.signing_hex().is_some_and(|k| st.ever_signers.contains_key(&k)))
        });
        if revoked && !matches!(how, How::Ring(_) | How::Fingerprint) {
            continue;
        }
        ok.push((member, id.clone()));
    }
    let unconfirmed = pd
        .devices
        .identities
        .iter()
        .filter(|i| !ok.iter().any(|(_, x)| x == *i))
        .filter_map(|i| hub::fingerprint(i))
        .collect();
    Ok((ok, unconfirmed))
}

fn find<'a>(shares: &'a [ShareInfo], me: &str, path: &str, recipient: &str) -> Option<&'a ShareInfo> {
    shares.iter().find(|s| s.sharer == me && s.path == path && s.recipient == recipient)
}

#[derive(Serialize)]
struct ShareDoc {
    schema: &'static str,
    path: String,
    recipient: String,
    version: u64,
    /// `shared`, `unshared`.
    action: &'static str,
    /// Fingerprints of the recipient's devices this version is sealed for.
    devices: Vec<String>,
    /// Their listed devices nobody confirmed: not sealed for.
    unconfirmed: Vec<String>,
}

/// `vl secret share PATH --with PERSON [--confirm FINGERPRINT]`.
pub fn share(ctx: &mut Ctx, path: &str, with: &str, confirm: &[String], json: bool) -> Result<()> {
    let (client, me) = client(ctx)?;
    let identity = load_identity()?;
    if with == me {
        bail!("share it with someone else: you are {me}");
    }
    if !valid_principal_name(with) {
        bail!("'{}' is not a person's name (lowercase letters, digits, '-', '_', '.')", safe(with));
    }
    let vp = ctx.repo_path(path)?;
    secret_path(ctx, vp.as_str()).map_err(|e| anyhow!(e))?;
    let content = ctx.fs.read_opt(&vp)?.ok_or_else(|| anyhow!("there is no file {} in the working copy", safe(vp.as_str())))?;
    if content.len() > MAX_SHARE_BYTES {
        bail!("{} is {} bytes; a share carries at most {} KiB", safe(vp.as_str()), content.len(), MAX_SHARE_BYTES >> 10);
    }
    let project = project_id(ctx)?;
    let (devices, unconfirmed) = recipient_devices(ctx, &client, with, confirm)?;
    if devices.is_empty() {
        print_unconfirmed(with, vp.as_str(), &unconfirmed, json);
        bail!(
            "no device of {} is confirmed: nothing was shared. Compare a fingerprint above with what `vl identity show` \
             prints on their device, then run this again with `--confirm FINGERPRINT`",
            safe(with)
        );
    }
    load_state(ctx)?;
    let mut ids: Vec<String> = devices.iter().map(|(m, _)| m.clone()).collect();
    ids.push(identity.public_hex());
    let mut version = 0;
    for attempt in 0..8u64 {
        let expect = find(&client.shares()?, &me, vp.as_str(), with).map_or(0, |s| s.version);
        let target = ShareTarget {
            project: &project,
            path: vp.as_str(),
            sharer: &me,
            recipient: with,
            version: expect + 1,
        };
        let record = ShareRecord::seal(&identity, &target, veil_core::now_millis(), &content, &ids)?;
        match client.put_share(&SharePut { expect, reshare: true, record })? {
            Ok(()) => {
                version = expect + 1;
                break;
            }
            Err(_) if attempt < 7 => std::thread::sleep(std::time::Duration::from_millis(20 + attempt * 40)),
            Err(why) => bail!("the share kept changing on the server: {why}"),
        }
    }
    let id = veil_core::secret_share::share_id(&project, vp.as_str(), &me, with);
    with_state(ctx, |st| {
        let m = st.made.entry(made_key(vp.as_str(), with)).or_insert(Made { id, version });
        m.version = m.version.max(version);
    })?;
    ctx.repo.record_outside_view(
        format!("share secret {} with {with}", vp.as_str()),
        format!(
            "shares are not part of the operation log, and {with} may have received it already: end it with \
             `vl secret unshare {} --from {with}`",
            vp.as_str()
        ),
    )?;
    let fps: Vec<String> = devices.iter().filter_map(|(_, i)| hub::fingerprint(i)).collect();
    if json {
        return api::emit_json(&ShareDoc {
            schema: SHARE_SCHEMA,
            path: vp.as_str().to_string(),
            recipient: with.to_string(),
            version,
            action: "shared",
            devices: fps,
            unconfirmed,
        });
    }
    println!(
        "Shared {} with {} (version {version}, {} device{})",
        bold(&safe(vp.as_str())),
        bold(&safe(with)),
        fps.len(),
        if fps.len() == 1 { "" } else { "s" }
    );
    println!(
        "  {} only {}'s confirmed devices and yours can open it; admins see that it is shared, never what it holds",
        dim("note:"),
        safe(with)
    );
    println!(
        "  {} run this again to send a new version; devices they add receive this one automatically, until you unshare it",
        dim("note:")
    );
    print_unconfirmed(with, vp.as_str(), &unconfirmed, false);
    Ok(())
}

fn print_unconfirmed(person: &str, path: &str, fps: &[String], stderr: bool) {
    for fp in fps {
        let advice = format!(
            "  {} confirm {}'s device: {}\n        compare it with `vl identity show` on their device, then: vl secret share {} --with {} --confirm {fp}",
            yellow("keys:"), safe(person), bold(fp), safe(path), safe(person)
        );
        if stderr {
            eprintln!("{advice}");
        } else {
            println!("{advice}");
        }
    }
}

/// `vl secret unshare PATH --from PERSON`.
pub fn unshare(ctx: &mut Ctx, path: &str, from: &str, json: bool) -> Result<()> {
    let (client, me) = client(ctx)?;
    let vp = ctx.repo_path(path)?;
    let key = made_key(vp.as_str(), from);
    let observed = load_state(ctx)?.made.remove(&key);
    let info = client.remove_share(vp.as_str(), from)?;
    if info.active || info.unshared_at.is_none() || info.sharer != me || info.recipient != from || info.path != vp.as_str() {
        bail!("the server did not confirm that this share ended");
    }
    if let Some(old) = observed {
        with_state(ctx, |st| {
            if st.made.get(&key).is_some_and(|m| m.id == old.id && m.version == old.version && m.version < info.version) {
                st.made.remove(&key);
            }
        })?;
    }
    ctx.repo.record_outside_view(
        format!("unshare secret {} from {from}", vp.as_str()),
        format!("shares are not part of the operation log; share it again with `vl secret share {} --with {from}`", vp.as_str()),
    )?;
    if json {
        return api::emit_json(&ShareDoc {
            schema: SHARE_SCHEMA,
            path: info.path,
            recipient: info.recipient,
            version: info.version,
            action: "unshared",
            devices: vec![],
            unconfirmed: vec![],
        });
    }
    println!("Unshared {} from {}", bold(&safe(vp.as_str())), bold(&safe(from)));
    println!(
        "  {} {} keeps what they already received (an unshare cannot take that back) and gets no later version. \
         Rotate the secret if that matters",
        yellow("note:"),
        safe(from)
    );
    Ok(())
}

#[derive(Serialize)]
struct SharesDoc {
    schema: &'static str,
    shares: Vec<ShareItem>,
}

#[derive(Serialize)]
struct ShareItem {
    path: String,
    sharer: String,
    recipient: String,
    version: u64,
    created_at: i64,
    updated_at: i64,
    unshared_at: Option<i64>,
    active: bool,
    paused: Option<String>,
}

/// `vl secret shares`: the shares you make and receive (admins: every share of the project), never their content. Delivers what is new for you first.
pub fn list(ctx: &mut Ctx, json: bool) -> Result<()> {
    let (client, me) = client(ctx)?;
    let shares = client.shares()?;
    refresh_recipient_rings(ctx, &client, &me, &shares)?;
    let notes = receive(ctx, &me, &shares);
    let items: Vec<ShareItem> = shares
        .into_iter()
        .map(|s| ShareItem {
            path: s.path,
            sharer: s.sharer,
            recipient: s.recipient,
            version: s.version,
            created_at: s.created_at,
            updated_at: s.updated_at,
            unshared_at: s.unshared_at,
            active: s.active,
            paused: s.paused,
        })
        .collect();
    if json {
        for n in &notes {
            eprintln!("{} {}", dim("shares:"), safe(n));
        }
        return api::emit_json(&SharesDoc { schema: SHARES_SCHEMA, shares: items });
    }
    for n in &notes {
        println!("{} {}", dim("shares:"), safe(n));
    }
    if items.is_empty() {
        println!("No secret shares");
    }
    for s in &items {
        let state = match (&s.unshared_at, &s.paused) {
            (Some(t), _) => dim(&format!("ended {}", fmt_time(*t))),
            (None, Some(why)) => yellow(&format!("paused: {}", safe(why))),
            (None, None) => green("active"),
        };
        println!(
            "{}  {} → {}  version {}  since {}  {state}",
            bold(&safe(&s.path)),
            safe(&s.sharer),
            safe(&s.recipient),
            s.version,
            fmt_time(s.created_at)
        );
    }
    Ok(())
}

/// After `vl pull` from a server: deliver what is new for this device.
pub fn after_pull(ctx: &mut Ctx, client: &Client) {
    let Some(me) = hub::signed_in_servers().ok().and_then(|v| v.into_iter().find(|(a, _)| *a == client.url.authority)).map(|(_, p)| p) else {
        return;
    };
    match client.shares() {
        Ok(shares) => {
            for n in receive(ctx, &me, &shares) {
                println!("  {} {}", dim("shares:"), safe(&n));
            }
        }
        Err(e) => warn(&format!("secret shares not checked: {e:#}")),
    }
}

/// The background pass (`vl share-keys`): keep the shares this clone made sealed for their recipients' current confirmed devices, then deliver what is new for this device. What it did, one line each.
pub fn pass(ctx: &mut Ctx, client: &Client) -> Result<Vec<String>> {
    let Some(me) = hub::signed_in_servers()?.into_iter().find(|(a, _)| *a == client.url.authority).map(|(_, p)| p) else {
        return Ok(vec![]);
    };
    let made = load_state(ctx)?.made;
    let shares = client.shares()?;
    let mut out = Vec::new();
    if !made.is_empty() {
        out.extend(rewrap(ctx, client, &me, made, &shares)?);
    }
    refresh_recipient_rings(ctx, client, &me, &shares)?;
    out.extend(receive(ctx, &me, &shares));
    if !shares.is_empty() && !takes_part(ctx) {
        with_state(ctx, |_| ())?;
    }
    Ok(out)
}

fn refresh_recipient_rings(ctx: &Ctx, client: &Client, me: &str, shares: &[ShareInfo]) -> Result<()> {
    if shares.iter().any(|s| s.recipient == me && s.active) {
        if let Ok(server_rings) = client.rings() {
            for w in crate::hub_keys::merge_server_rings(ctx.repo.keys(), &client.url, server_rings)? {
                warn_untrusted(&w);
            }
        }
    }
    Ok(())
}

fn rewrap(ctx: &mut Ctx, client: &Client, me: &str, made_now: BTreeMap<String, Made>, shares: &[ShareInfo]) -> Result<Vec<String>> {
    let identity = load_identity()?;
    let project = project_id(ctx)?;
    let mut out = Vec::new();
    for (key, made) in made_now {
        let Some((path, recipient)) = key.split_once('\u{0}') else { continue };
        let label = format!("share of {path} with {recipient}");
        let Some(s) = find(shares, me, path, recipient) else { continue };
        if s.version < made.version {
            continue;
        }
        if s.unshared_at.is_some() || !s.active || s.version > made.version {
            let why = match (&s.unshared_at, &s.paused) {
                (Some(_), _) => "ended".to_string(),
                (None, Some(p)) => format!("paused ({p})"),
                _ => "shared again from elsewhere".to_string(),
            };
            let gone = with_state(ctx, |st| match st.made.get(&key) {
                Some(m) if m.version == made.version => st.made.remove(&key).is_some(),
                _ => false,
            })?;
            if gone {
                out.push(format!("{label}: {why}; this clone no longer keeps it sealed for their devices (`vl secret share` starts it again)"));
            }
            continue;
        }
        let Some(rec) = s.record.as_ref().filter(|r| r.version == made.version && r.signer == identity.verifying_hex()) else { continue };
        let ours = rec.sharer == me && rec.recipient == recipient && rec.path == path && rec.project == project;
        if rec.verify().is_err() || !ours || veil_core::secret_share::share_id(&project, path, me, recipient) != made.id {
            continue;
        }
        let mut want: BTreeSet<String> = match recipient_devices(ctx, client, recipient, &[]) {
            Ok((d, _)) => d.into_iter().map(|(m, _)| m).collect(),
            Err(e) => {
                out.push(format!("{label}: not sealed for their devices again ({e:#})"));
                continue;
            }
        };
        want.insert(identity.public_hex());
        if want == rec.devices().into_iter().collect::<BTreeSet<_>>() {
            continue;
        }
        let Ok(content) = rec.open(&identity) else { continue };
        let target = ShareTarget {
            project: &project,
            path,
            sharer: me,
            recipient,
            version: made.version + 1,
        };
        let ids: Vec<String> = want.into_iter().collect();
        let record = ShareRecord::seal(&identity, &target, veil_core::now_millis(), &content, &ids)?;
        if let Ok(()) = client.put_share(&SharePut {
            expect: made.version,
            reshare: false,
            record,
        })? {
            with_state(ctx, |st| {
                if let Some(m) = st.made.get_mut(&key).filter(|m| m.version == made.version) {
                    m.version += 1;
                }
            })?;
            out.push(format!("{label}: version {} (sealed again for their devices)", made.version + 1));
        }
    }
    Ok(out)
}

fn secret_path(ctx: &Ctx, path: &str) -> std::result::Result<VPath, String> {
    let named = shareable(&Policy::parse(SYNCED_SECRETS_POLICY), path);
    if named.is_ok() {
        return named;
    }
    match ctx.repo.effective_policy(&*ctx.fs) {
        Ok(p) => shareable(&p, path).map_err(|_| named.unwrap_err()),
        Err(_) => named,
    }
}

fn would_record(ctx: &Ctx, policy: Option<&Policy>, path: &VPath) -> bool {
    let Some(policy) = policy else { return true };
    match policy.classify(path, false).tier {
        Tier::Cloaked(s) => ctx.repo.keys().is_member(&s),
        Tier::Isolated | Tier::Ignored => false,
        Tier::Public => true,
    }
}

fn receive(ctx: &mut Ctx, me: &str, shares: &[ShareInfo]) -> Vec<String> {
    let mine: Vec<&ShareInfo> = shares.iter().filter(|s| s.recipient == me && s.active).collect();
    if mine.is_empty() {
        return vec![];
    }
    let identity = match load_identity() {
        Ok(i) => i,
        Err(e) => return vec![format!("not received: {e:#}")],
    };
    let project = match project_id(ctx) {
        Ok(p) => p,
        Err(e) => return vec![format!("{} secret share(s) for you not received: {e:#}", mine.len())],
    };
    let _wc = match ctx.lock_dir(None) {
        Ok(lock) => lock,
        Err(e) => return vec![format!("not received: {e:#}")],
    };
    let state = match load_state(ctx) {
        Ok(st) => st,
        Err(e) => return vec![format!("not received: {e:#}")],
    };
    let rings = local_states(ctx);
    let policy = ctx.repo.effective_policy(&*ctx.fs).ok();
    let only = ctx.repo.config().remotes.get("origin").and_then(|r| r.only.clone());
    let mut seen_now: Vec<(String, u64)> = Vec::new();
    let mut written: Vec<(String, ShareRecord)> = Vec::new();
    let mut out = Vec::new();
    for s in mine {
        let Some(rec) = &s.record else { continue };
        let from = format!("{} from {}", rec.path, s.sharer);
        let bound = rec.recipient == me && rec.sharer == s.sharer && rec.path == s.path && rec.project == project;
        if rec.verify().is_err() || !bound {
            warn_untrusted(&format!("secret share {from}: refused, it is not a valid share for you in this project"));
            continue;
        }
        let by_sharer = rings
            .iter()
            .any(|st| st.members.values().any(|m| m.name == rec.sharer && m.signing_key.as_deref() == Some(rec.signer.as_str())));
        if !by_sharer {
            warn_untrusted(&format!(
                "secret share {from}: refused, it is not signed by a device the project's key rings record as {}'s",
                rec.sharer
            ));
            continue;
        }
        let key = state_key(&rec.sharer, &rec.path);
        let last = state.received.get(&key).cloned();
        let pending = state.pending.get(&key);
        if last.as_ref() == Some(rec) {
            continue;
        }
        let seen = state.seen.get(&key).copied().unwrap_or(0)
            .max(last.as_ref().map_or(0, |l| l.version))
            .max(pending.map_or(0, |r| r.version));
        if rec.version < seen || last.as_ref().is_some_and(|l| l.version >= rec.version) {
            warn_untrusted(&format!("secret share {from}: refused version {}, older than the one received", rec.version));
            continue;
        }
        if rec.version > seen {
            seen_now.push((key.clone(), rec.version));
        }
        let vp = match secret_path(ctx, &rec.path) {
            Ok(vp) => vp,
            Err(e) => {
                out.push(format!("{from}: not written ({e})"));
                continue;
            }
        };
        if only.as_deref().is_some_and(|o| !(vp.as_str().starts_with(o) && vp.as_str().as_bytes().get(o.len()) == Some(&b'/'))) {
            out.push(format!("{from}: not written (outside this clone's directory)"));
            continue;
        }
        let content = match rec.open(&identity) {
            Ok(c) => c,
            Err(_) => {
                out.push(format!("{from}: not sealed for this device yet (it is once {}'s device sees it confirmed)", rec.sharer));
                continue;
            }
        };
        let current = match std::fs::symlink_metadata(ctx.root.join(vp.as_str())) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Ok(m) if m.file_type().is_file() => match ctx.fs.read_opt(&vp) {
                Ok(Some(c)) => Some(c),
                _ => {
                    out.push(format!("{from}: not written: your {} cannot be read", rec.path));
                    continue;
                }
            },
            Ok(_) => {
                out.push(format!("{from}: not written: your {} is not a regular file (a link, a folder, …)", rec.path));
                continue;
            }
            Err(e) => {
                out.push(format!("{from}: not written ({e})"));
                continue;
            }
        };
        let previous = |c: &[u8]| {
            pending.into_iter().chain(last.as_ref()).any(|r| r.open(&identity).is_ok_and(|bytes| bytes == c))
        };
        let write = match &current {
            None => true,
            Some(c) if *c == content => false,
            Some(c) if previous(c) => true,
            Some(_) => {
                out.push(format!("{from}: version {} not written over your own {}", rec.version, rec.path));
                continue;
            }
        };
        if write {
            if would_record(ctx, policy.as_ref(), &vp) {
                out.push(format!(
                    "{from}: not written: this device holds the key of its folder's secrets, so it would record the copy \
                     for everyone who may see that folder"
                ));
                continue;
            }
            if let Err(e) = deliver(ctx, &key, rec, &vp, &content, current.as_deref()) {
                out.push(format!("{from}: not written ({e})"));
                continue;
            }
            out.push(format!("received {from} (version {}): it stays on this device", rec.version));
        }
        written.push((key, rec.clone()));
    }
    if !seen_now.is_empty() || !written.is_empty() {
        let r = with_state(ctx, |st| {
            for (k, v) in seen_now {
                let e = st.seen.entry(k).or_insert(0);
                *e = (*e).max(v);
            }
            for (k, rec) in written {
                if st.received.get(&k).is_none_or(|l| l.version < rec.version) {
                    if st.pending.get(&k).is_some_and(|r| r.version <= rec.version) {
                        st.pending.remove(&k);
                    }
                    st.received.insert(k, rec);
                }
            }
        });
        if let Err(e) = r {
            out.push(format!("could not remember the shares received: {e:#}"));
        }
    }
    out
}

/// The caller holds the working-copy lock through the receipt update. If the
/// process stops between writes, the next delivery can compare both versions
/// and the next snapshot already knows to protect this path.
fn deliver(ctx: &Ctx, key: &str, rec: &ShareRecord, vp: &VPath, content: &[u8], current: Option<&[u8]>) -> Result<()> {
    let old = with_state(ctx, |st| st.pending.insert(key.to_string(), rec.clone()))?;
    match current {
        None if ctx.fs.create_new_secret(vp, content)? => return Ok(()),
        Some(previous) if ctx.fs.read(vp)? == previous => return Ok(ctx.fs.write_secret(vp, content, false)?),
        _ => {}
    }
    // An unrelated file appeared before we could write. We know no delivery
    // happened. An I/O error above is ambiguous, so it keeps the pending copy.
    with_state(ctx, |st| {
        if st.pending.get(key) == Some(rec) {
            match old {
                Some(previous) => st.pending.insert(key.to_string(), previous),
                None => st.pending.remove(key),
            };
        }
    })?;
    bail!("the file changed during delivery")
}

/// Under the working-copy lock, protect untracked deliveries before recording.
/// A failure must stop the snapshot, including when the state cannot be read.
pub fn hold_back_received(ctx: &Ctx) -> Result<()> {
    let st = load_state(ctx)?;
    if st.received.is_empty() && st.pending.is_empty() {
        return Ok(());
    }
    let policy = ctx.repo.effective_policy(&*ctx.fs).ok();
    let tree = ctx.repo.snapshot(&ctx.wc()?)?.tree;
    for rec in st.pending.values().chain(st.received.values()) {
        let vp = VPath::new(&rec.path)?;
        if vp.as_str().split('/').any(veil_core::object::is_reserved_name) {
            bail!("invalid path in {STATE_FILE}");
        }
        if !would_record(ctx, policy.as_ref(), &vp) {
            continue;
        }
        match std::fs::symlink_metadata(ctx.root.join(vp.as_str())) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_file() => continue,
            Ok(_) => {}
        }
        if veil_core::tree::lookup(ctx.repo.store(), &tree, &vp)?.is_some() {
            continue;
        }
        let id = veil_core::secret_share::share_id(&rec.project, &rec.path, &rec.sharer, &rec.recipient);
        let mut held = String::new();
        let moved = (|| -> Result<()> {
            let data = ctx.fs.read_opt(&vp)?.ok_or_else(|| anyhow!("gone"))?;
            let mut n = 0u32;
            loop {
                held = match n {
                    0 => format!("{HELD_DIR}/{id}"),
                    _ => format!("{HELD_DIR}/{id}-{n}"),
                };
                if ctx.fs.create_new_secret(&VPath::new(&held)?, &data)? {
                    break;
                }
                n += 1;
            }
            if ctx.fs.read(&vp)? != data {
                bail!("the file changed while moving it to {held}");
            }
            ctx.fs.remove_file(&vp)?;
            let key = state_key(&rec.sharer, &rec.path);
            with_state(ctx, |st| {
                if st.pending.get(&key).is_some_and(|r| r.version <= rec.version) {
                    st.pending.remove(&key);
                }
                if st.received.get(&key).is_some_and(|r| r.version <= rec.version) {
                    st.received.remove(&key);
                }
            })?;
            Ok(())
        })();
        moved.with_context(|| format!("{}: could not move the copy shared by {} out of the working copy", safe(&rec.path), safe(&rec.sharer)))?;
        warn(&format!(
            "{}: the copy {} shared with you was moved to {held}: this device now holds the key of its folder's secrets \
             and would record it for everyone who may see that folder",
            safe(&rec.path),
            safe(&rec.sharer)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::Arc};
    use veil_core::{DiskBackend, Identity, Repo};

    fn clone_context(root: &std::path::Path, bob: &Identity) -> Ctx {
        let repo = Repo::init_for_clone(Arc::new(DiskBackend::new(root)), Some(bob.clone()), "bob").unwrap();
        let mut ctx = Ctx::open_policy_preview(Some(root), false).unwrap();
        ctx.repo = repo;
        ctx
    }

    #[test]
    fn invalid_share_state_blocks_updates_and_recording_without_replacing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = clone_context(tmp.path(), &Identity::generate("bob"));
        let path = tmp.path().join(STATE_FILE);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{broken").unwrap();
        assert!(with_state(&ctx, |_| ()).is_err());
        assert!(ctx.snapshot().is_err());
        assert_eq!(fs::read(path).unwrap(), b"{broken");
    }

    #[test]
    fn delivery_requires_durable_intent_and_pending_copies_are_held_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let bob = Identity::generate("bob");
        let mut ctx = clone_context(root, &bob);
        let policy = SYNCED_SECRETS_POLICY.as_bytes();
        fs::write(root.join(".veilpolicy"), policy).unwrap();
        veil_core::policy::save_accepted(&*ctx.fs, policy).unwrap();
        let target = ShareTarget {
            project: "0123456789abcdef0123456789abcdef",
            path: ".env",
            sharer: "alice",
            recipient: "bob",
            version: 1,
        };
        let data = b"KEY=1\n";
        let rec = ShareRecord::seal(&Identity::generate("alice"), &target, 1, data, &[bob.public_hex()]).unwrap();
        let key = state_key("alice", ".env");
        let vp = VPath::new(".env").unwrap();
        let lock = root.join(STATE_LOCK);
        fs::create_dir_all(&lock).unwrap();
        assert!(deliver(&ctx, &key, &rec, &vp, data, None).is_err());
        assert!(!root.join(".env").exists());
        fs::remove_dir(lock).unwrap();

        fs::write(root.join(".env"), b"my own edit").unwrap();
        assert!(deliver(&ctx, &key, &rec, &vp, data, None).is_err());
        assert_eq!(ctx.fs.read(&vp).unwrap(), b"my own edit");
        assert!(load_state(&ctx).unwrap().pending.is_empty());
        fs::remove_file(root.join(".env")).unwrap();
        deliver(&ctx, &key, &rec, &vp, data, None).unwrap();
        // Simulate stopping before the receipt is saved, then gaining the key.
        assert_eq!(load_state(&ctx).unwrap().pending.get(&key), Some(&rec));
        ctx.repo.keys().create_scope("team").unwrap();
        fs::write(root.join(".env"), b"edited copy").unwrap();
        fs::write(root.join(HELD_DIR), b"obstruction").unwrap();
        let before = ctx.wc().unwrap();
        assert!(ctx.snapshot().is_err());
        assert_eq!(ctx.wc().unwrap(), before);
        assert_eq!(ctx.fs.read(&vp).unwrap(), b"edited copy");

        fs::remove_file(root.join(HELD_DIR)).unwrap();
        hold_back_received(&ctx).unwrap();
        let held = fs::read_dir(root.join(HELD_DIR)).unwrap().next().unwrap().unwrap();
        assert_eq!(fs::read(held.path()).unwrap(), b"edited copy");
        assert!(!root.join(".env").exists());
        assert!(load_state(&ctx).unwrap().pending.is_empty());
    }
}
