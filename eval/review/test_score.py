"""Scorer regressions using only tuning cases and synthetic reports."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import score


HERE = Path(__file__).resolve().parent
CONTROL = "ctrl-sec1800"
BUG = "catch-2470"
CASES = {}
for line in (HERE / "cases.jsonl").read_text().splitlines():
    row = json.loads(line)
    if row["split"] == "tuning" and row["id"] in (CONTROL, BUG):
        CASES[row["id"]] = row


class Reports(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()

    def write(self, name, content):
        path = self.reports / name
        path.write_text(content)
        return path

    def test_clean_verdict_and_malformed_input(self):
        for content in ("No issues found.", "Summary: No issues found.",
                        "Summary: 0 blocking, 0 nits, 0 pre-existing", "[]",
                        '{"findings":[]}', '{"no_findings":true}'):
            with self.subTest(report=content):
                path = self.write("report.txt", content)
                self.assertEqual(score.load_findings_file(path, CONTROL), ([], {CONTROL}))
        for content in ("", "review failed", "{}", "[null]", "{bad json", '{"findings":null}',
                        '{"no_findings":true}\n{"bad"', '{"file":"a.rs","line":"oops"}'):
            with self.subTest(report=content), self.assertRaises(ValueError):
                score.load_findings_file(self.write("report.txt", content), CONTROL)

    def test_json_shapes_aliases_and_stage_expansion(self):
        clean = {"case": CONTROL, "no_findings": True}
        nested = {"id": BUG, "findings": [{"file": "a.rs:5", "stages": ["raw", "verified"]}]}
        for content in (json.dumps([clean, nested]), "\n".join(map(json.dumps, [clean, nested]))):
            rows, seen = score.load_findings_file(self.write("all.jsonl", content), None)
            self.assertEqual(seen, {CONTROL, BUG})
            self.assertEqual([(r["case_id"], r["line"], r["stage"]) for r in rows],
                             [(BUG, 5, "raw"), (BUG, 5, "verified")])
        for key in ("case_id", "case", "id"):
            path = self.write("one.json", json.dumps({key: CONTROL, "findings": []}))
            self.assertEqual(score.load_findings_file(path, None), ([], {CONTROL}))

    def test_directory_rejects_conflicting_ids(self):
        for report in ({"case": BUG, "no_findings": True},
                       {"case_id": CONTROL, "findings": [{"id": BUG, "file": "x.rs"}]},
                       {"case": CONTROL, "id": BUG, "findings": []}):
            self.write(f"{CONTROL}.json", json.dumps(report))
            with self.subTest(report=report), self.assertRaisesRegex(ValueError, "conflicting"):
                score.load_all_findings(self.reports, CASES, None)

    def test_nonblocking_sections_and_labels(self):
        for label in ("Nits", "Pre-existing", "Out of scope (trusted)", "Out-of-scope"):
            text = f"## {label}\n- test.rs:7 style\n## Blocking findings\n- test.rs:9 broken"
            items = score.parse_markdown_findings(text, CONTROL)
            self.assertEqual([score.is_blocking(f) for f in items], [False, True])
        text = "Nits (≤5):\n- test.rs:8 style\n## Final\n- test.rs:9 bug"
        self.assertEqual([score.is_blocking(f) for f in score.parse_markdown_findings(text, CONTROL)], [False, True])
        for label in ("out of scope", "out-of-scope", "pre_existing", "nit"):
            items = score.parse_markdown_findings(f"- [{label}] a.rs:7 note", CONTROL)
            self.assertFalse(score.is_blocking(items[0]))
            self.assertFalse(score.is_blocking({"severity": label}))

    def test_symbols_alone_require_manual_review(self):
        finding = {"file": "store.rs", "line": 875, "description":
                   "Adding a debug log for ObjectStore::read_packed and has_main in reload_packs "
                   "would help investigate a missing pack"}
        result = score.score_subset([CASES[BUG]], {BUG: [finding]}, 50)
        self.assertEqual(result["per_case"][BUG]["status"], "AMBIGUOUS")
        self.assertEqual(len(result["ambiguous_rows"]), 1)

    def test_mixed_stages_use_only_final_for_both_kinds(self):
        match = {"file": "store.rs", "line": 875, "description": CASES[BUG]["answer_key"]}
        reports = {BUG: [match], CONTROL: [match]}
        untagged = score.score_subset(list(CASES.values()), reports, 50)
        self.assertEqual((untagged["bug_found"], untagged["ctrl_flagged"]), (1, 1))
        for findings in reports.values():
            findings.append({"stage": "final", "severity": "nit", "description": "style"})
        overall = score.score_subset(list(CASES.values()), reports, 50)
        final = score.score_subset(list(CASES.values()), reports, 50, "final")
        self.assertEqual(overall, final)
        self.assertEqual((overall["bug_found"], overall["ctrl_flagged"]), (0, 0))

    def run_cli(self, *args):
        return subprocess.run([sys.executable, HERE / "score.py", "--findings", self.reports,
                               "-v", *args], text=True, capture_output=True)

    def test_coverage_excludes_invalid_and_missing_controls(self):
        path = self.write(f"{CONTROL}.md", "")
        result = self.run_cli("--case", CONTROL, "--only-present")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("INVALID", result.stdout)
        self.assertNotIn("CLEAN", result.stdout)
        path.unlink()
        result = self.run_cli("--case", CONTROL)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MISSING", result.stdout)
        self.assertNotIn("CLEAN", result.stdout)

    def test_directory_reads_only_selected_split(self):
        cases = self.root / "cases.jsonl"
        other = {**CASES[CONTROL], "id": "other", "split": "test"}
        cases.write_text("\n".join(map(json.dumps, [*CASES.values(), other])))
        self.write(f"{CONTROL}.md", "No issues found.")
        self.write("other.json", '{"line":"unknown","file":"a.rs"}')
        result = self.run_cli("--cases", cases, "--split", "tuning", "--only-present")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1/1", result.stdout)
        self.assertIn("CLEAN", result.stdout)
        result = self.run_cli("--cases", cases, "--split", "tuning", "--case", "other")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("INVALID", result.stdout)

    def test_score_saved_report_without_skill_or_checkout(self):
        path = self.write("report.md", "No issues found.")
        result = subprocess.run(["bash", HERE / "run.sh", CONTROL, "--quiet-prompt", "--findings", path],
                                env={**os.environ, "SKILL_FILE": str(self.root / "absent")},
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CLEAN", result.stdout)

    def test_runner_hides_case_and_discards_failed_output(self):
        scripts = self.root / "eval" / "review"
        scripts.mkdir(parents=True)
        for name in ("run.sh", "cases.jsonl", "score.py"):
            shutil.copy(HERE / name, scripts)
        skill = self.root / "skill"
        skill.write_text("Review the diff.")
        git = self.root / "git"
        git.write_text("""#!/bin/bash
set -eu
shift 2
case "$1 $2" in
    'worktree add') mkdir "$5" ;;
    'worktree remove') rmdir "$4" ;;
    'log --oneline'|'diff --stat') ;;
    *) exit 1 ;;
esac
""")
        git.chmod(0o755)
        path = self.reports / f"{CONTROL}.md"
        prompt = self.root / "prompt"
        cmd = ["bash", scripts / "run.sh", CONTROL, "--findings", path, "--prompt-out", prompt, "--cmd"]
        env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "SKILL_FILE": str(skill)}
        result = subprocess.run([*cmd, "cat >/dev/null; echo 'No issues found.'; exit 1"], env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(path.exists())
        self.assertNotIn(CONTROL, prompt.read_text())
        self.assertEqual(list((self.root / ".scratch").iterdir()), [])
        self.assertEqual(list(self.reports.iterdir()), [])

        path.write_text("No issues found.")
        result = subprocess.run([*cmd, "cat >/dev/null; exit 1"], env=env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(path.exists())
        previous, = self.reports.iterdir()
        self.assertIn(str(previous), result.stderr)
        self.assertEqual(previous.read_text(), "No issues found.")
        aggregate = self.run_cli("--case", CONTROL)
        self.assertNotEqual(aggregate.returncode, 0)
        self.assertIn("MISSING", aggregate.stdout)
        self.assertNotIn("CLEAN", aggregate.stdout)


if __name__ == "__main__":
    unittest.main()
