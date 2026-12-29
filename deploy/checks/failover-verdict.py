#!/usr/bin/env python3
"""The failover gate's verdict (deploy/gates.sh `gate_failover`), from a
results directory: failover-run.txt and failover-after.txt (what the gate
did), failover-check.txt (deploy/checks/failover.sql) and failover.json
(the benchmark's own numbers). Prints a Markdown table (the gates keep
it as failover-verdict.md); exits 1 when a
check fails, 0 when every one passes.

    python3 deploy/checks/failover-verdict.py RESULTS_DIR

"Exactly once" is judged from both sides. The database: the landing
queue (every ticket the servers accepted), the landing records (each
landed change and the snapshot it became) and `main`'s first-parent line
in the derived graph (failover-line.txt, deploy/checks/failover-line.sql).
The agents: the benchmark's per-change log (failover.landings.jsonl), one
line for each `landed` answer (ticket, change, the landed snapshots) and
one for each submit that failed (the error, and the ticket when the server
gave one). Every change an agent was told landed must be on `main`'s line
exactly once, under the ticket it was told (the `landed` snapshot ids are
the caller's projection, not `main`'s ids, so they are not compared); every
change on the line that a ticket landed and no agent was told about must
be explained by a failed submit: by its ticket when the failure carried
one, otherwise by counting (one submit that got no answer, a broken
connection or a timeout, can have landed at most one change, so such
changes may not outnumber the failed submits without a ticket).
"""
import json
import pathlib
import re
import sys

PAUSE_TARGET_MS = 2000  # phase-4-agent-scale.md §7: at most 2 s of stall


def kv(path):
    out = {}
    if path.exists():
        for line in path.read_text().splitlines():
            for sep in ("|", "="):
                if sep in line:
                    k, v = line.split(sep, 1)
                    out[k.strip()] = v.strip()
                    break
    return out


# A change id as the API writes it (veil-core `ChangeId`: 32 letters k-z,
# z = 0 ... k = f) and as the derived graph stores it (hex): both to hex.
REVERSE_HEX = str.maketrans("zyxwvutsrqponmlk", "0123456789abcdef")


def change_hex(c):
    c = str(c).strip().lower()
    return c.translate(REVERSE_HEX) if c and all("k" <= ch <= "z" for ch in c) else c


def answers(d):
    """The agents' side: {change: [ticket]}, the
    tickets of failed submits, and the number of failed submits without
    one; None when the log is missing."""
    path = d / "failover.landings.jsonl"
    if not path.exists():
        return None
    told, failed_tickets, failed_blind, bad = {}, set(), 0, 0
    for line in path.read_text().splitlines():
        try:
            v = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(v, dict):
            bad += 1
        elif isinstance(v.get("failed"), str) and v["failed"]:
            if v.get("ticket"):
                failed_tickets.add(str(v["ticket"]))
            else:
                failed_blind += 1
        elif v.get("change") and v.get("ticket") and isinstance(v.get("landed"), list) and v["landed"]:
            # `landed` holds snapshot ids as the caller sees them (its
            # projection), not the ids on `main`: the ticket is compared.
            told.setdefault(change_hex(v["change"]), []).append(str(v.get("ticket") or ""))
        else:
            bad += 1
    return told, failed_tickets, failed_blind, bad


def main_line(d):
    """The database's side: `main`'s first-parent line, [(snapshot,
    change, [tickets])], tip first; None when the dump is missing."""
    path = d / "failover-line.txt"
    if not path.exists():
        return None
    out = []
    for line in path.read_text().splitlines():
        f = line.split("|")
        if len(f) != 4 or f[0] != str(len(out)) or not f[1]:
            return None
        if out and not out[-1][1]:  # Only the virtual root may be absent from the graph.
            return None
        out.append((f[1], change_hex(f[2]), f[3].split(",") if f[3] else []))
    return out


def num(d, k):
    v = d.get(k, "")
    return int(v) if re.fullmatch(r"[0-9]+", v) else None


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    d = pathlib.Path(sys.argv[1])
    run, after, chk = kv(d / "failover-run.txt"), kv(d / "failover-after.txt"), kv(d / "failover-check.txt")
    tool = {}
    try:
        runs = json.loads((d / "failover.json").read_text())["runs"]
        if isinstance(runs, list) and len(runs) == 1 and isinstance(runs[0], dict):
            tool = runs[0]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    rows, ok = [], True

    def row(name, value, passed, why):
        nonlocal ok
        mark = "n/a" if passed is None else ("pass" if passed else "**FAIL**")
        if passed is False:
            ok = False
        rows.append(f"| {name} | {value} | {mark} | {why} |")

    if not chk:
        print("failover: no failover-check.txt in", d, file=sys.stderr)
        return 1
    ops, errors = tool.get("ops"), tool.get("errors")
    measured = type(ops) in (int, float) and ops > 0 and ops % 1 == 0 and type(errors) is int and errors >= 0
    row("benchmark result", f"{ops} operations, {errors} errors", measured,
        "one measured run in failover.json")
    t0, stop, stopped = (num(run, k) for k in ("t0_us", "stop_us", "stopped_by_us"))
    row("stop confirmed", f"{stop} to {stopped}", None not in (t0, stop, stopped) and 0 < t0 <= stop <= stopped
        and run.get("how") in ("stop", "kill") and (num(run, "holder_server") or 0) > 0,
        "database clock before load, before stop and after shutdown")
    row("unfinished after settling", after.get("unfinished_after_settling", "?"),
        num(after, "unfinished_after_settling") == 0, "all tickets must settle")
    holder = run.get("holder_server", "?")
    before, after_l = run.get("lease_before", ""), after.get("lease_after", "")
    hb = re.fullmatch(r"([^\s;]+) epoch ([0-9]+)", before)
    ha = re.fullmatch(r"([^\s;]+) epoch ([0-9]+)", after_l)
    row("lease holder before / after", f"`{before or '–'}` / `{after_l or '–'}`", bool(hb and ha and hb[1] != ha[1] and int(ha[2]) > int(hb[2])),
        f"server {holder} held it and was stopped ({run.get('how', '?')}); another server must hold it after")
    row("tip of `main` derived", after.get("tip_derived", "?"), after.get("tip_derived") == "t",
        "the history checks below walk the derived graph")
    for k, why in [
        ("unfinished", "tickets still queued or merging after settling: lost in the queue"),
        ("landed_without_record", "landed tickets whose change has no landing record"),
        ("recorded_not_on_main", "recorded landings that are not on `main`'s first-parent line: lost"),
        ("change_twice_on_main", "extra copies of a change id on `main`'s line: landed twice"),
        ("landed_twice", "one landed snapshot recorded as made from two changes"),
        ("main_without_ticket", "snapshots on `main`, after its first landing, that no ticket landed"),
        ("main_not_derived", "snapshots on `main`'s line, above its root, missing from the graph"),
    ]:
        v = num(chk, k)
        row(k, "–" if v is None else v, v == 0, why)
    landed = num(chk, "tickets_landed")
    changes = num(chk, "landed_changes")
    main_n, setup = num(chk, "main_snapshots"), num(chk, "setup_snapshots")
    tickets = num(chk, "tickets")
    counts = [num(chk, k) for k in ("tickets_landed", "tickets_conflict", "tickets_rejected", "unfinished")]
    row("complete ticket counts", tickets, num(chk, "projects") == 1 and None not in counts and tickets == sum(counts),
        "one project and every ticket accounted for")
    row("tickets landed / their changes", f"{landed} / {changes}", landed is not None and landed == changes, "accepted tickets that landed, and the changes they carried")
    row("history counts present", f"{main_n} / {setup}", None not in (main_n, setup, changes), "main and setup snapshots")
    if None not in (main_n, setup, changes):
        row("snapshots on `main` = set-up + changes landed", f"{main_n} = {setup} + {main_n - setup}", main_n - setup == changes,
            "every landed change once on `main`, nothing else")
    row("tickets conflict / rejected", f"{chk.get('tickets_conflict', '–')} / {chk.get('tickets_rejected', '–')}", None,
        "answered, not landed (an agent then submits again, as a new ticket)")
    # The agents' answers against `main`'s line, change by change.
    ans, line = answers(d), main_line(d)
    row("the per-change log and `main`'s line", "present" if ans is not None and line else "missing",
        ans is not None and bool(line), "failover.landings.jsonl (the tool) and failover-line.txt (the database)")
    if ans is not None and line:
        told, failed_tickets, failed_blind, bad = ans
        row("complete first-parent line", len(line),
            len(line) == main_n == len({snap for snap, _, _ in line})
            and sum(bool(tickets) for _, _, tickets in line) == changes
            and all(len(tickets) <= 1 and all(tickets) for _, _, tickets in line),
            "one contiguous row per snapshot and one row per landed change")
        on_main = {}
        for snap, change, tickets in line:
            on_main.setdefault(change, []).append((snap, tickets))
        n_told = sum(len(v) for v in told.values())
        row("measured successes covered by the log", n_told, measured and ops <= n_told,
            "the log also contains warm-up landings")
        row("answers `landed` / failed submits (with a ticket, without)",
            f"{n_told} / {len(failed_tickets) + failed_blind} ({len(failed_tickets)}, {failed_blind})", None,
            "from the start of the run, warm-up included")
        row("unreadable lines in the log", bad, bad == 0, "every line is an answer or a failure")
        twice_told = sum(len(v) - 1 for v in told.values())
        row("changes answered `landed` twice", twice_told, twice_told == 0, "one answer per submit, one submit per change")
        missing = [c for c in told if c not in on_main]
        row("told landed, not on `main`", len(missing), not missing,
            "a change an agent was told had landed and is not on `main`'s first-parent line: lost" +
            (f" (e.g. `{missing[0]}`)" if missing else ""))
        doubled = [c for c in told if len(on_main.get(c, [])) > 1]
        row("told landed, on `main` more than once", len(doubled), not doubled,
            "landed twice" + (f" (e.g. `{doubled[0]}`)" if doubled else ""))
        elsewhere = [c for c, v in told.items() if len(on_main.get(c, [])) == 1 and not all(t and t in on_main[c][0][1] for t in v)]
        row("told landed under another ticket", len(elsewhere), not elsewhere,
            "the ticket the agent was answered is the one that landed the change on `main`" + (f" (e.g. `{elsewhere[0]}`)" if elsewhere else ""))
        untold = [(c, tickets) for _, c, tickets in line if tickets and c not in told]
        by_ticket = sum(1 for _, tickets in untold if failed_tickets & set(tickets))
        blind = len(untold) - by_ticket
        row("landed, no agent told: explained by a failed submit's ticket / left ≤ failed submits without a ticket",
            f"{len(untold)}: {by_ticket} / {blind} ≤ {failed_blind}", blind <= failed_blind,
            "a submit that got no answer (a broken connection, a timeout) may have landed one change; nothing else lands untold")
    if measured and landed is not None:
        row("the tool's landings (measured window) ≤ the database's", f"{ops} ≤ {landed}", ops <= landed,
            f"the difference includes warm-up and lost answers, with {errors} errors")
    at_shutdown = num(run, "landed_at_shutdown")
    row("progress after confirmed shutdown", f"{at_shutdown} to {landed}",
        at_shutdown is not None and landed is not None and landed > at_shutdown,
        "exclude requests drained by the stopped server")
    first = num(chk, "first_landing_after_stop_ms")
    gap = num(chk, "longest_gap_after_stop_ms")
    normal = num(chk, "longest_gap_before_stop_ms")
    after_n = num(chk, "landings_after_stop")
    # Failing over means landing again: with no landing after the stop
    # there is no pause to measure, and the lease moving proves nothing.
    row("landings before / after the stop", f"{chk.get('landings_before_stop', '–')} / {chk.get('landings_after_stop', '–')}",
        after_n is not None and after_n > 0 and (num(chk, "landings_before_stop") or 0) > 0
        and after_n + num(chk, "landings_before_stop") == landed, "every landing timed relative to the stop command")
    row("first landing after the stop", "–" if first is None else f"{first} ms", first is not None and first <= PAUSE_TARGET_MS, "from the stop command on the database's clock")
    row("longest pause in landings after the stop", "–" if gap is None else f"{gap} ms", gap is not None and gap <= PAUSE_TARGET_MS,
        f"target at most {PAUSE_TARGET_MS} ms (phase 4 §7); the longest in the 30 s before: {normal} ms")
    print("| Check | Value | | What it shows |")
    print("|---|---|---|---|")
    print("\n".join(rows))
    print()
    print("failover:", "every check passed" if ok else "A CHECK FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
