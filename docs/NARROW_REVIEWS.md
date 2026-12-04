# Narrow reviews

Use the installed 0.2.0b1 wheel. The two narrow commands retain the earlier request formats.

# Declared two-role evidence review

This separate mode compares the supplied ZIP and SQLite against declarations for a selected run, attempt or job. It verifies the *declared* fields, not actual job/attempt identity, origin, or effect. For an existing request, run `risu-probe-evidence evidence-review --format text --explain < request.json` in its trusted private working directory. Default JSON omits raw inputs. The shape below uses placeholders; do not use them as real declarations.

```json
{
  "level": "run",
  "target": {"provider": "example", "repository": 101, "run": 102},
  "offline": true,
  "entries": [
    {"role": "zip", "file": "report.zip", "record": {"digest": "REPLACE_WITH_EXISTING_SHA256", "kind": "declared", "scope": {"provider": "example", "repository": 101, "run": 102}}},
    {"role": "sqlite", "file": "coverage.db", "record": {"digest": "REPLACE_WITH_EXISTING_SHA256", "kind": "declared", "scope": {"provider": "example", "repository": 101, "run": 102}}}
  ]
}
```

Use actual independently retained declarations. Digest values are 64 lowercase hex characters. For attempt scope, include `attempt` in both target and declared scopes; for job scope include `attempt` and `job`. Exactly one entry for each role is required for MATCH. A missing role, unsupported file or format, or incomplete declaration prevents MATCH. Use distinct regular local files; do not follow symbolic links or use live databases. 0 = limited agreement, 1 = explicit difference, 2 = incomplete/invalid, 3 = internal error. Actual generation, authentication, effect and live consistency remain UNKNOWN. No retry authorization.

Limits: request 32 KiB; each local evidence file 64 MiB, ZIP 2048 entries, 128 MiB total uncompressed, 32 MiB per member, ratio 1000; actual parsing may stop earlier under time/memory/schema limits. Local file names must be simple ASCII leaves of up to 200 characters starting with a letter or digit. No ZIP extraction. See SECURITY for inherited limits and trust assumptions.


## Artifact request

```sh
risu-probe-evidence artifact-review --format text --explain < request.json
```

## Real offline review
Use a trusted private working directory, separate from live database files. Obtain the saved GitHub artifact record and its original ZIP via your authorized provider workflow; never send credentials to RISU. Preserve original bytes. Obtain the expected record hash from an independent trusted channel where possible; hashing a file just downloaded pins that copy only, not its independence or authenticity. Use the original provider archive digest and target IDs from your independently selected run/artifact. Do not regenerate the record or alter expected hashes to turn a difference into MATCH. The record format requires `id`, `size_in_bytes`, `digest` prefixed `sha256:`, `workflow_run.id`, `workflow_run.repository_id`. Save the record, archive and separately retained comparison DB as distinct regular files (simple local names starting with an ASCII letter/digit). If you extract a comparison from the same archive, it is only a byte-membership demonstration, not an independent source. Do not extract untrusted archives indiscriminately. Copy [artifact-request.example.json](examples/artifact-request.example.json), replacing every synthetic value with actual independently selected values. Save the request privately (0600); run from the directory containing the named files. Do not pass private values on argv; stdin request files still contain sensitive metadata. Default output is JSON; `--explain` appends fixed hints; `--format text --explain` is for humans. Keep JSON for agents. No automatic retry or other action is authorized.

0 limited MATCH: supplied record pin, identity, ZIP and exact member, comparison bytes, supported SQLite format agree. 1 DIFFER: explicit discrepancy. 2 UNKNOWN/invalid: unavailable, unsupported or incomplete. 3 internal/supervision failure: no verdict established. Shell pipelines/`set -e` may conceal/stop on these expected nonzero exits. Capture the CLI exit explicitly; do not treat 2 as a successful verification. Check diagnostics before deciding whether a new review is appropriate.

Limits: stdin and saved record 32 KiB; artifact ZIP, target member and comparator 8 MiB each; parser has separate ZIP limits 2048 entries, 128 MiB total uncompressed, 32 MiB per member, ratio 1000. ZIP stored/deflate restricted subset, no ambiguous names/links. WAL, sidecars, unsupported SQLite schema are not semantically verified. No conversion of original to force a pass. Supervisor 25 s wall, 16 KiB child output, per-process 768 MiB address space, CPU 12/13 s (parser 3 s), 256 descriptors, no core/file writes. Not aggregate containment or a security sandbox; trusted local directory, no atomic multi-file snapshot, no defense against parent SIGKILL or escaped process groups. Do not use as an execution certificate. Static analysis and YAML are excluded from this beta.
