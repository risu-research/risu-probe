# RISU Probe Evidence

Review a task's expected Git changes and required CI evidence together.

A code change can match the requested patch while its CI archive belongs to a different commit. A correct archive can also arrive without the database needed by the next task. RISU checks the selected commit, exact changed paths and file bytes, each pinned artifact record, its ZIP and named SQLite member, the comparison copy and the declared commit for every required artifact. The report separates discrepancies from missing evidence.

```sh
risu-probe-evidence review --format text < request.json
```

Use a single pinned plan for repeated reviews. Add a pinned previous observation to the request to see which verdicts changed. Current evidence is read again on every review.

## Install and try

Use the bundled wheel on Linux with CPython 3.13, SQLite and `/usr/bin/git`. The demo uses generated data and ordinary local Git commits. See the bundle's `docs/QUICKSTART.md` for installation, plan/request examples and the demo.

| Exit | Result | Meaning |
| --- | --- | --- |
| 0 | MATCH | All required checks in the stated scope agree. |
| 1 | DIFFER | At least one checked value differs. |
| 2 | UNKNOWN | A required check is incomplete, unsupported or unavailable, or input is invalid. |
| 3 | UNKNOWN | Internal or supervision failure. |

The supported scope covers changed Git tree references and required blobs, supplied record and byte agreement, a restricted SQLite/ZIP subset, and declared commit IDs. It leaves whole-tree integrity, source authentication, actual execution and live state unknown. Use trusted, stable local inputs. A caller must obtain expected changes and artifact record pins independently of the evidence being evaluated. The prior record is an observation, not an authorization. See `docs/FORMAT.md` and `docs/SECURITY.md` for exact limits and trust assumptions.

For narrower reviews, `artifact-review` and `evidence-review` remain available. The CLI reads private JSON from stdin. Default reports omit paths and identifiers; `review --record` deliberately includes the plan digest for private retention. No required third-party Python dependencies. Apache-2.0.
