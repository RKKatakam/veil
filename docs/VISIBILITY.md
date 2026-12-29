# Who can see what: Veil's permission model

> **Status:** decided by the owner on 2026-11-05. Milestone S1 of the server builds it (2026-11-06), and S2 finishes its secrets (invites, a key per folder, keys shared in the background, device removal): see "As built" below.
>
> **This document is the source of truth.** Where `ARCHITECTURE.md`, `HUB.md`, a guide or an older design doc disagrees with it, this document wins, and the other one needs updating. **Keep it this simple:** it is the ordinary permission model everyone already knows.

## The model

1. **You create a project, and you are its admin.** Everything in it is **private**: only admins can see it.
2. **Admins create groups** (`finance`, `ops`, `security`) and **add people** to them.
3. **Admins decide who may manage each group,** that is, who may add or remove its people. Example: carol manages `finance`.
4. **Admins give a group, or one person, access to a folder or file.** Example: `finance` can see `billing/`.
5. **`public`** folders can be seen by **everyone on Earth**.

That's all. Nobody sees anything they weren't given, and making something public is always a deliberate step.

### Publish a policy

Start in a new project directory with the [local Hub](../README.md#quick-start)
running. This example assumes the account `alice` and project `acme` are
available. If you already pushed `main` to `origin`, skip the first block.

```sh
vl init
vl login veil://127.0.0.1:8443 --name alice --ca ~/veil-hub/self-signed-cert.pem
vl remote add origin veil://127.0.0.1:8443/acme
vl commit -m "Initial project"
vl tag set main -r @-
vl push                               # creates the private project with you as admin
```

Create the group on the Hub. Granting access to a path edits the local
`.veilpolicy`. Commit and push it on the default branch before asking
the Hub which rule applies.

```sh
vl group create finance
vl access src/ public
vl access src/billing/ finance
vl commit -m "Restrict billing and publish the rest of src"
vl push
vl access src/billing/
```

**The last matching access line wins.** Put broad rules first and
exceptions below them. The two lines above produce this order in
`.veilpolicy`.

```text
src/          public
src/billing/  finance
```

Only admins and `finance` can read `src/billing/`. Reversing the lines
would make that folder public too.

On a Hub that Bob can reach and whose certificate he trusts, run
`vl invite bob --to finance` and send him the one-time link privately.
Bob runs `vl join -` and pastes the link. The loopback address above
works only on the Hub machine.

## Two things Veil does automatically

- **Shared secrets are encrypted.** The default policy seals dotenv files and Terraform state on your device. For example, a confirmed device with the `finance` folder key can open `src/billing/.env`. The server sees only the ciphertext of the file.
- **Personal SSH keys stay on your machine.** Veil always isolates `id_rsa`, `id_dsa`, `id_ecdsa` and `id_ed25519`. Other credentials such as `*.pem`, `*.key` and `.netrc` are isolated by default.

The secret scanner also stops anything that looks like a password or token from being committed in an ordinary file.

## Who can do what

| Role | Can |
|---|---|
| **Admin** (the creator, and anyone they make admin) | See everything; create and delete groups; choose group managers; give and take away access to any folder; make things public; add and remove admins (never the last) |
| **Group manager** | Add and remove people in the groups they manage |
| **Member of a group** | See the folders their groups were given (plus anything public) |
| **Anyone on Earth** | See `public` folders only |
| **An agent** | Exactly what the person running it can see, or less if it's given less |

**Every change is checked:** only admins can change who can see a folder, and only a group's managers or admins can change its people. The server checks this on every push, so nobody can give themselves access by editing `.veilpolicy`.

## Agents and secrets

- **One secret, many readers.** An API key is stored once. Everyone with access to it, people and agents, uses that same key. **Nobody makes new API keys for agents.**
- **Agents on your computer** (`vl ws exec`) see what you see, including secrets you have access to. If an agent writes a secret into some other file, Veil refuses to commit it and removes it after the run.
- **A cloud machine or CI server** is added like a person. Give it the groups it needs; every agent on it shares that access. Veil creates the machine's identity automatically.
- **Over SSH** (planned): borrow your laptop's access for a session, like `ssh -A`, without storing secrets on the remote machine.
- **Isolation (built on Linux; macOS to come):** each agent's `vl ws exec` runs in an isolated view of the machine. It sees the project at its real path and the computer's tools read-only; your `~/.ssh`, personal keys and other projects are hidden; CPU, memory and time are limited. See `docs/OVERVIEW.md`.
- **The limit:** an agent that's given a secret can use it while it runs. Give risky agents test keys.

## Hidden changes (embargoes)

Some changes must reach some people now, and the public later. A security fix is the typical case.

```sh
vl merge fix --into main --embargo-for security distro-partners --until +7d
vl push
```

The push sends the fix to the Hub **before release**. The Hub stores the
code and message in plain text on a hidden branch. Project admins and
members of the named groups can see that branch, subject to folder access.
Other readers cannot see the fix or work built on it. Secret files remain
encrypted. With the default `team` scope, if the client cannot confirm a
server group named `team`, it holds the embargoed branch back locally.

The Hub attempts release at the deadline. To request early release, run
`vl embargo release ID` and push the staged release. A protected target
can still require approval. Until then the fix stays hidden. Once it lands,
the branch's ordinary folder permissions apply.

## Who can see a PR

- **A PR is visible only to people who can see every file it touches.** There is no partial view, because the title and comments describe the change.
- **An embargoed PR doesn't exist** for anyone outside its groups: no title, no count, no placeholder.
- **The same check applies everywhere:** search, notifications, counts, the API, agents and CI.

## What is encrypted: secrets only

**The only thing Veil encrypts is secret files:** `.env`, `.env.*`, keys and similar files (owner, 2026-11-06, firmly). **Nothing else is encrypted:**
- code, in any folder;
- embargoed changes and hidden PRs;
- change descriptions, tag and branch names, release notes;
- agent attribution;
- PRs, reviews and comments.

All of that is plain text, protected by the server's permissions.

Everyone who can read the project sees ordinary branch names, even when
their files are hidden. Use neutral names such as task ids. The Hub hides
unreleased embargo branch names from readers outside the embargo.

**Not exceptions:** HTTPS (TLS) between `vl` and the server protects the network connection, and a device's own private key may be protected at rest by a passphrase or the OS keychain. Neither encrypts project data.

## Veil always works through its server

**Veil is server-centric, not Git and not offline-first** (owner, 2026-11-05).
- The `vl` client is always connected to the Veil server (the Hub).
- **The server stores the code and checks every permission.**
- **Restricted folders like `billing/` are plain text on the server,** and the server only gives them to the people and groups with access.
- **There are no plain-file remotes** (SFTP, shared drives) and no offline mode, so no other way of enforcing access is needed.
- **Encryption is used only for secrets** (`.env`, keys).

## What the server sees

| Reader | Public code | Private code | Shared secret contents | Unreleased code on the Hub | Personal SSH keys |
|---|---|---|---|---|---|
| Anonymous reader | Yes | No | No | No | No |
| People and agents | Yes | With folder access | Decrypted on a device holding the key | With embargo and folder access | No |
| Hub operator | Plain text | Plain text | Ciphertext only | Plain text | Never uploaded |

## As built (milestone S1, 2026-11-06)

What the server and `vl` do today; `docs/HUB.md` §13 has the details.

- **`.veilpolicy` access lines** are `PATH  public` and `PATH  group-or-person…`, with **the last matching line winning**. Paths are folders or files from the project root (a line with `*` or `?` grants nothing on the server). Anything no line matches is private to admins.
  See [Publish a policy](#publish-a-policy) for a full example. Use
  [`vl group`](reference/group.md) to manage membership and choose managers,
  and [`vl admin`](reference/admin.md) to add or remove project admins.
- **Folder access means read and write; `public` means read for everyone on Earth.** Writing a public folder needs a named group or person (`src/  public devs`).
- **Folders under access lines are plain text** in snapshots and on the server. The server's check is what protects them, on every request: clone, pull, the fetch API and every listing. Nobody receives a file, or a name, from a folder they cannot see.
- **History without access:** you do not see the folder's files or names in any snapshot, and a change that touched only such folders is not in your history at all. A change that touched both shows only your part (and its description). That such a change also touched folders you cannot see is not secret (you may notice it, as when you cannot land it yourself: only someone who sees all of it can); what it changed there, and where, is. Every snapshot you receive carries a signature that verifies: its author's, or the server's on the part it left out.
- **Only admins change access.** The server refuses a push that changes access lines, on any branch, unless an admin made it; the authority is the policy accepted on the default branch, never a label inside a snapshot. Names bind to the project's group first, also when the group is created after the line, so nobody gains access by signing up under a group's name.
- **Managers** add and remove other people in their groups, never themselves.
- **Secrets** (`HUB.md` §13.11, §13.12):
  - new repositories encrypt `.env`, `.env.*`, `.envrc` and Terraform state on the device and sync them; only devices holding the key open them;
  - **each access line naming a group or person has its own key** for shared secrets. Admins also hold that key. With no matching access line, or a line naming only `public`, `cloak rule` uses the admins' `team` key. Making a folder public never gives anonymous readers the key.
  - existing repositories switch only with `vl upgrade --sync-secrets`, which lists the files first; a project from S1 (one key for every secret) moves to a key per folder only with an admin's `vl upgrade --rule-keys`, which lists every secret and who will hold its key first;
  - **a hacked server can never hand out a key.** Keys go only to **confirmed devices**: a person's first device is confirmed by an **invite** (`vl invite alice --to finance` prints a one-time link, valid 7 days, whose secret the server never sees; alice runs `vl join -` and pastes it) or by the admin comparing its fingerprint with them (`vl group add … --confirm 4F2A-…`), and their later devices by the person from a device they already use (`vl identity confirm`). The key ring itself checks every device it receives, by signatures the server cannot make; the server's lists are never enough. **Every key ring belongs to one project,** and a device trusts a project's keys only once it knows the project's fingerprint from outside the server (the invite link carries it; otherwise the person compares it with an admin, or with another of their devices, and runs `vl identity confirm` in the clone), so a hacked server can hand out neither another project's keys nor keys of its own;
  - **keys are shared in the background:** a teammate's device that holds a key gives it to a newly confirmed device within seconds of its next `vl` command; an admin's `vl group add` still grants it at once. A manager's addition, or anything the server does on its own, gives folder access but no key;
  - **removing someone rotates only the keys they lose** (an admin's `vl group remove`; a manager's says it did not rotate and asks an admin). **A lost device** is removed with `vl identity remove FINGERPRINT`: by its person, everywhere (it can no longer sign in); by an admin, from their project only. Either way the project's keys it held rotate.
- **A member shares one of their secret files with another member, without an admin** (`vl secret share billing/.env --with bob`): a copy of that one file, sealed for bob's confirmed devices only, which opens nothing else of `billing/`; admins see that it is shared (who, what path, when), never what it holds; `vl secret unshare` stops later versions, not what bob already received (`HUB.md` §13.17).
- **Anyone on Earth** (not signed in) receives `public` folders only, and does not see a project with nothing public.
- **Removing access takes effect at the very next request, on every server** (S4, `HUB.md` §13.14). Servers keep sessions and permissions in memory for speed, but every request checks them against access epochs that each access change renews in the database, so no server ever answers from a decision that change made stale. Removal stops new fetches; bytes already on a machine stay readable there, at any path naming them (`HUB.md` §13.28).
- **PRs** (S21, `HUB.md` §13.24): a PR exists only for people who can see every file any of its revisions touched, in lists, counts, search and every answer; its id (`pr-4f2a9c1b`, random) answers "no such PR" to everyone else. What they are shown of it is computed from their own history. Reviews are signed by the reviewer's device and stop counting when the files change.
- **Read grants** (S5, `HUB.md` §13.16): with the tips, the server signs what each person may read, so caches can check it without asking. Taking access away voids them at the server's next request; at a regional cache (S9, `HUB.md` §13.18) within about a second, 5 at most (owner-approved), and a cache that cannot hear the server stops serving.

## For the design: open technical questions (not product questions)

- **What history shows** someone without access to a folder: proposed, they don't see its files or even their names. Snapshot signatures must still verify (a per-viewer projection served by the server).
- **The authority:** the server enforces access from the accepted `.veilpolicy` and its own group and admin records, by path, never from labels inside a snapshot.
- **What the client keeps locally:** a cache of what the user may see. Fetch on demand from the server comes from the scale plan.
- **Existing repositories:**
  - `.env` files start syncing (encrypted) only after an explicit upgrade step that lists them;
  - a repository written before format 8 (when `vl` could still encrypt descriptions, tags, embargoes and folders) is upgraded only if it holds none of that; otherwise `vl upgrade` refuses and names each thing (`docs/FORMAT.md`). Nothing is ever made public, decrypted or dropped silently.
- **Commands:** `vl access` decides who sees a folder. `vl cloak` seals secret files only (it refuses anything else); a `cloak` line in `.veilpolicy` on a path that is not a secret file keeps that path on the device (`isolate`), with a warning. `vl isolate` and `vl expose` write plain `isolate` and `public` rules.
