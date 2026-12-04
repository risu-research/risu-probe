# Quickstart

## Try the demo

On Linux with CPython 3.13, SQLite, venv/ensurepip and `/usr/bin/git`, unpack the bundle and run:

```sh
python3.13 demo.py
```

The demo installs the included wheel offline in a temporary environment. It creates two Git commits with identical changes, one synthetic artifact record, a ZIP and a database. It reviews the original commit, a different commit, a missing copy and the restored copy. Add `--details` for the actual JSON reports. The temporary environment and fixtures are removed on normal completion and handled failures.

## Install the product

From the unpacked full beta bundle:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index --no-deps ./risu_probe_evidence-0.2.0b1-py3-none-any.whl
risu-probe-evidence doctor --format text
```

Alternatively, use a preinstalled uv on the supported runtime:

```sh
uv tool install --offline --no-index --python 3.13 ./risu_probe_evidence-0.2.0b1-py3-none-any.whl
```

Doctor reports the runtime profile and presence of the expected Git executable. It does not inspect your evidence.

## Review your own task

Create a private stable working directory. Put the ordinary local repository in a directory such as `repo`; place saved GitHub artifact object JSON, ZIPs and the comparison database copies beside it. Prepare the expected changed paths, parent commit, file modes and SHA-256 of the expected before/after file bytes from the task specification or independently retained reference. Obtain the expected artifact IDs and original record/archive pins from retained records. A CI record may become available only after execution; this is a pinned **review** plan, not a proof that the plan existed before execution.

Copy [plan.example.json](examples/plan.example.json) to `plan.json` and [request.example.json](examples/request.example.json) to `request.json`. Replace every example ID, digest and path. Use the exact original record bytes and member path. The example values are placeholders; they do not represent evidence. Compute the plan file hash after editing, and retain it independently of the arriving bundle. Populate the request with this expected pin and selected full commit ID. Request names are simple filenames relative to the private directory. For a missing artifact, omit its binding; for a missing comparison, omit its `comparison_file` field. Keep all required slots in the plan.

```sh
risu-probe-evidence review --format text < request.json
```

Default JSON is available by omitting `--format text`. Read the individual checks and the overall result. A differing result identifies a disagreement; an incomplete result asks for more evidence or a supported format.

## Compare with an earlier review

With the same request **without** a `previous` field, save a private observation. Use a new output filename, distinct from all input files.

```sh
umask 077
risu-probe-evidence review --record < request.json > observation.json
sha256sum observation.json
```

Keep the original observation and its expected hash independently. Later, add `"previous": {"file": "observation.json", "sha256": "<expected SHA-256>"}` to the request. Use the same pinned plan. Run `review` again. The output separates the current verdict from prior-record comparability and lists the verdict transitions. `--record` deliberately includes the plan digest and is private. A prior result is never a cache of current evidence.

See [FORMAT](FORMAT.md) for precise meanings and input constraints, and [SECURITY](SECURITY.md) for the local trust boundary. Narrow `artifact-review` and `evidence-review` commands retain the earlier JSON interfaces; their schemas are described in [NARROW_REVIEWS](NARROW_REVIEWS.md).
