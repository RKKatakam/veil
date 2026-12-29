# Regression notes

The previous log is available with `git show c75ac931:docs/BUGS.md`. These
entries track fixes since the simplification pass. The tests named below
are active unless they require a separate integration environment.

| ID | Symptom | Fix and regression coverage |
|---|---|---|
| BUG-2945 | A failed clone could remove files created in the destination during transfer. | Reserve metadata exclusively and preserve unrelated files and resumable checkouts. See `cli_basic/cli_polish.rs`. |
| BUG-2946 | Workspace startup swept unrelated directories with similar names. | Check the generated name, owner, permissions and contents. Remove only recognized socket entries. See `ws_socket.rs`. |
| BUG-2947 | An interrupted upgrade could resume to an unsupported format. | Validate the journal and effective target before writing. Retain the journal on refusal. See `upgrade.rs`. |
| BUG-2948 | A long access path could consume the whitespace before the first grantee. | Require a separator and round-trip the new line. See `cli_security/access_cli.rs`. |
| BUG-2949 | Secret migration previews could snapshot edits or finish a pending checkout. | Use a read-only preview and keep changes off disk. See `cli_basic/upgrade_cli.rs`. |
| BUG-2950 | Some JSON commands emitted no error document outside a repository. | Keep the runtime output mode consistent with the command definition. See `cli_basic/json_cli.rs`. |
| BUG-2951 | A zero-sized database pool panicked and a one-slot request pool could starve the notification listener. | Validate pool sizes before connecting. See `db.rs` and `lib.rs` in the server. |
| BUG-2952 | Doctor rejected repository formats that the CLI could open. | Use the same format and thin-marker checks. See `cli_basic/doctor_lock_cli.rs`. |
| BUG-2953 | Historical fixture generation reported success for missing writer tests. | Register the writers, verify the test names and check their output. See `core_format/format_compat.rs` and `fixtures/generate.sh`. |
| BUG-2954 | Maintenance could unlink a good loose object based on a damaged pack's index. | Verify the packed copy before deletion. See `maintenance.rs`. |
| BUG-2955 | A refused submission could suppress review checks for later changes in the batch. | Require valid review coverage for each protected landing. See `server_hub/landing_bisect.rs`. |
| BUG-2956 | Concurrent passkey starts could exceed the pending limit or return a server error instead of a retry delay. | Reserve a slot transactionally and roll back a refused start. See `server_hub/web.rs`. |
| BUG-2957 | Deployment cleanup could select resources belonging to another run. | Match generated names by resource kind and check ownership before teardown. See the offline provider tests in `deploy/do/test` and `deploy/gcp/test`. |
