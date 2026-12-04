# 0.2.0b1 — beta candidate

- One task review combines expected Git changes, all required artifact evidence and each artifact's declared commit.
- Pinned plans are reusable. Optional previous observations show verdict changes without reusing past results.
- Changed-tree traversal reads changed references and required blobs, with independent Git object hash checks.
- The existing artifact and declared-evidence review interfaces retain their earlier result schemas. Doctor uses v2 with Git executable availability and task-review readiness.
- A one-command offline demo shows the original commit, another commit with the same changes, a missing comparison and the restored copy.

The beta targets Linux CPython 3.13 and trusted local inputs. See FORMAT for precise supported scope. No network, live collection or automatic execution.
