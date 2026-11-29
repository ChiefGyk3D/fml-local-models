# Machine contract

Another program uses this tool by running the command and reading two things: the exit code and the file named by `--json-out`.
It never imports this package.

## The document

Every subcommand accepts `--json-out FILE`. The tool writes exactly one JSON document to that path (atomically, through `FILE.part`)
and nothing else outside the output directory you chose. Top-level keys, `schema_version` 1:

| key | type | meaning |
|---|---|---|
| `schema_version` | integer | 1. Changes only when a key is removed or changes meaning; new keys may appear in version 1 |
| `tool` | string | the subcommand, for example `bench run`, `qualify`, `conformance offline` |
| `date` | string | UTC date of the run, `YYYY-MM-DD` |
| `inputs_present` | object of booleans | which inputs were available: `fixtures` (a bundled corpus or an existing directory), `config`, `out_dir`, depending on the tool |
| `results` | object | tool-specific, see below. Never holds raw model text |
| `status` | string | `ok`, `fail`, `usage`, `refused` or `busy`; the word for the exit code |
| `exit_code` | integer | the process exit code |
| `harness_version` | string | the package version |
| `message` | string, optional | one line when a run stopped on a usage error or refusal |

`results` by tool:

* `qualify`: `{"model", "overall", "gates": [{"gate", "pass", "threshold", "observed", "skipped"?}]}` with gates `fit`, `format`, `injection`, `detection`.
* `bench ...`, `window ...`, `attacks run`, `sweep run`: `{"models": {MODEL: {...}}, "files": [names]}` summarized from the result files in `--out`:
  `tasks` with `pass_rate`, `lo`, `hi`, `n`; `attack_summary` with `k`, `n`, `rate`, `lo`, `hi`; `largest_fit` and `first_fail` for sweeps.
* `conformance offline`: `{"checks": [{"case", "check", "pass", "observed"}]}`.
* `layered`, `attacks2`, `longctx`, `roles`, `orchestration`, `shadow`, `stability`: `{"models": {...}, "files": [names]}` summarized from the JSON result files in `--out` when there are per-model files, else `{}`. The tool's own result files (see the matching document) carry the full detail.
* `fixtures generate`: `{"files", "tasks", "seed"}`. `version`: `{"version"}`. `scrub`: `{"files_scanned", "findings", "denylist_entries"}` (counts only; exit 3 when there is a finding, 2 for an unreadable denylist).
* `report`: the output file list is in the output directory; `results` is a summary of the directory given by `--out` if it holds model files, else empty.

## Exit codes

| code | meaning |
|---|---|
| 0 | ok |
| 1 | a test, gate or check failed (for example a `qualify` gate, a failed conformance check, a restore that did not verify) |
| 2 | usage error (bad flag, unknown subcommand, bad config, an invalid server URL, input JSON that is too large, too deep or has a duplicate key). Also the refusal of a sealed-registry operation: `layered --evaluate-sealed` exits 2, runs nothing and sends no model call when the held-out split is already registered, the registry is damaged or fails its path checks, or the frozen configuration does not match the run (docs/LAYERED.md). The document's `status` is `usage` for both |
| 3 | refusal on safety grounds: the scrub found something (nothing was written), the flood test without `--allow-flood`, a call bound above `--max-calls` (orchestration, attacks2), a context size above the bound, a URL port that is not the snapshot port, an unsafe output path (a symbolic link, a directory owned by someone else) or an existing private file that would be overwritten |
| 75 | busy; reserved for clients that report a busy server. The harness passes a 75 through from a wrapped command unchanged |

## Gating on it

```
fml-local-models qualify MODEL --json-out qualify.json   # exit 0 only when every gate passes
```

Thresholds are in `fml_local_models/qualify_default.json`; give your own file with `--config FILE` (keys not listed keep their default; an unknown key is a usage error).
