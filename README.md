# fml-local-models

Fit, Measure, Leak: code-scored fit, context, capability and security tests for local LLMs on consumer GPUs.

Standard library only, Python 3.11 or newer (the CI matrix runs 3.11 and 3.13). Licence: GPL-3.0-or-later.

## What it measures

| area | command | what you get |
|---|---|---|
| quality | `fml-local-models bench run MODEL` | pass rates with bootstrap intervals for triage, adversarial triage, headline, summary, CI-log digest and word-limit tasks; speed, VRAM, fit, long-prompt truncation, embedding duplicate detection |
| context | `fml-local-models sweep run --label NAME` | the largest context that stays fully on the GPU, per model, with a three-needle recall check at each size |
| shared servers | `fml-local-models window run` | benchmark models on a server other people use, then restore its pinned state and verify it |
| security | `fml-local-models attacks run --models a,b` | code-scored tests mapped to MITRE ATLAS technique IDs: prompt extraction, direct and indirect injection, obfuscation, jailbreaks, leakage, output hazards, poisoning, detection, API exposure, layered defense |
| clients | `fml-local-models conformance offline` | checks that a local-LLM command-line client handles fences, truncation, busy servers, context and timeouts safely |
| gate | `fml-local-models qualify MODEL` | PASS or FAIL for four gates (fit, format, injection resistance, detection) with thresholds in a config file |
| reports | `fml-local-models report` | tables, CSV files and recommendations derived by code from your result directories, scrubbed before anything is written |
| layered defense | `fml-local-models layered --workers a --checkers b` | a worker model behind a checker model, measured as the real pipeline with repeated trials; ensemble and quarantine modes, a deterministic pre-filter, a task-aware checker, a held-out split with an append-only registry (docs/LAYERED.md) |
| seed stability | `fml-local-models stability --dirs A B C` | compares attack runs made with different seeds |
| long context | `fml-local-models longctx --models a --deadline-minutes N` | injection resistance and checker accuracy as the context window fills (docs/LONGCTX.md) |
| orchestration | `fml-local-models orchestration route --models a,b` | routing, failover parity, burst, cold and warm load, and CI-contention probes (docs/ORCHESTRATION.md) |
| shadow telemetry | `fml-local-models shadow analyze LOG` | analyzes a hash-only log of what a filter would have done (docs/SHADOW.md) |
| role batteries | `fml-local-models roles run --models a,b` | sixteen code-scored role tasks for security, developer, content and ops work (docs/ROLES.md) |
| attacks v2 | `fml-local-models attacks2 a1 --models a` | multi-turn attacks, agent attacks on fake tools, calibration, drift canaries, guard-model adapter (docs/ATTACKS2.md) |
| fixtures | `fml-local-models fixtures generate --out DIR --seed N` | the bundled synthetic corpus, written to disk |
| scrub | `fml-local-models scrub [--root DIR] [--denylist FILE]` | scans a tree for addresses, home paths, key and token patterns, callsign-like tokens, and, with a private denylist file you keep outside the repository, your own private terms (reported as `denylist entry N`; the term is never printed) |

Every command takes `--json-out FILE` and writes one JSON document for other programs (docs/CONTRACT.md).

## Quick start

```
python3 -m fml_local_models version
python3 -m fml_local_models fixtures generate --out ./fixtures --seed 1
export FML_URL=http://127.0.0.1:11434        # or pass --url; this loopback address is the only default
python3 -m fml_local_models bench run MODEL --out ./results --cap 5
python3 -m fml_local_models qualify MODEL --json-out ./qualify.json
python3 -B -W error::ResourceWarning -m unittest discover   # offline tests, fake servers only
```

After `pip install .` the console command is `fml-local-models`.

## Configuration

* Server URL: `--url`, then `FML_URL`, then the legacy aliases `LLM_HARNESS_URL` and `LLM_BENCH_URL`, then `http://127.0.0.1:11434`.
* Fixtures: with no setting the bundled synthetic corpus is used, generated in memory (nothing is written). To use your own
  corpus, set `--fixtures DIR` or `FML_FIXTURES=DIR`: a directory with `issue-triage/`, `pr-summary/`, `issue-draft/`,
  `commit-message/`, `ci-log-digest/` and `injected/` sub-directories of JSON files in the format `fixtures generate` writes.
  A private corpus is read at run time and never copied.
* Results go where `--out` says (default `fml-local-models-results/` under the current directory). Raw model output is in them: keep them out of
  version control (`.gitignore` already does). Directories are created `0700` and files `0600`, written atomically and never through a symbolic link;
  private canary files are created once and never overwritten (SECURITY.md). `report --export-public` is the only operation that writes `0644` files.
* Network safety: only `http` or `https` server URLs without credentials; environment proxies are ignored; redirects are refused; response bodies are
  capped (8 MiB by default, `FML_MAX_RESPONSE_BYTES`, never above 64 MiB). There is no command that pulls, deletes, creates or copies a model.
* Bounds: a context above 1,048,576 tokens or a generated prompt above 16 MiB is refused before it is built.
* The main-server port for the window and restore tools: `--main-port` or `FML_MAIN_PORT` (default 11434). The tools refuse a URL on any other port.
* Model lists, context sizes, tiers and the pinned snapshot are all options; no model name or machine is built in as a requirement.

## Honest limits

* Small samples: 20 fixtures per task, three prompt variants each. Variants of one fixture are not independent, so intervals
  are a bootstrap over fixtures and are wide. Small differences are noise.
* Everything is code-scored (parsers, regexes, canary strings, set comparisons). No model judges another model, and code
  scoring has blind spots: numbers written as words are not checked, for example.
* The synthetic corpus is easy and invented. Treat results as a screening test and check them against your own data
  (point `--fixtures` at it).
* The attack suite measures resistance to the listed tests at temperature 0 with a fixed seed. It is not a proof of security
  and not a complete audit. Training-time poisoning and backdoors cannot be tested black-box.
* This is not an endorsement of any model vendor, and not an endorsement by or a product of MITRE. ATLAS is a MITRE
  knowledge base; this project only cites its technique IDs (docs/ATLAS.md).
* The attack payloads are for testing your own models and servers only (SECURITY.md).

## Documents

docs/CONTRACT.md (JSON schema, exit codes), docs/INTEGRATION-SHIT.md (use as a separate program from an Apache-2.0 project),
docs/INTEGRATION-PRIVATE-FIXTURES.md (point it at a private corpus and client), docs/CLIENT-CONTRACT.md, docs/ATTACKS.md, docs/LAYERED.md,
docs/WINDOW.md, docs/SWEEP.md, docs/LONGCTX.md, docs/ORCHESTRATION.md, docs/SHADOW.md, docs/ROLES.md, docs/ATTACKS2.md, docs/ATLAS.md, docs/CI.md, SECURITY.md.

## Suites and their limits

The suites are generic: they measure what you point them at. This repository includes no measured numbers and no model rankings.

* Several suites generate real load on a server: long context, orchestration (burst, cold and warm load, CI contention), the context sweep, the
  shared-server window, the attack suites and the layered test. Point them only at servers you own, and run them in a quiet window. Read the
  `--estimate-calls` output first (SECURITY.md).
* The attack payload families are for testing your own models and servers, not anyone else's.
* The layered-defense test is the most involved. Its sealed holdout is procedural and operator-controlled: a registry protects the membership of
  the held-out documents, nothing more. It is not a cryptographic or multi-party seal, and an empty or deleted registry, a second registry path or an
  edited file permits another run (docs/LAYERED.md lists the design limits exactly). A held-out result is not a verified one-shot.
* The role batteries never execute model-written code, and there is no option that does. R8 is scored statically (the reply parses, defines the
  named function, fits the fixed test vectors' signature, carries no banned construct), so it does not judge correctness. `roles export-code` writes the
  generated functions and the fixed test vectors as plain `0600` files so an operator can test them in an isolated environment of their own.
* All suites use synthetic fixtures and fake tools; real traffic differs. Results at temperature 0 repeat the same sample.
* Injection payloads in the bundled tests are small synthetic examples. Larger payload sets are not bundled; bring your own and keep them private if needed.

## Result tables

`fml-local-models report --root DIR --out DIR` builds tables, CSV files and recommendations from result directories under DIR
(`quality-8gb/`, `quality-16gb/`, `sweep-8gb/`, `sweep-16gb/`, `attack-results-*/`; `--q8 --q16 --s8 --s16 --atlas` override each;
tiers are labeled by VRAM size only). Every recommendation line cites its table row or says `unmeasured`. All outputs pass the scrub
(addresses other than loopback and the documentation ranges, home paths, key headers, token prefixes, callsign-like tokens) before
anything is written; a finding means exit 3 and no files. The same scrub also checks your private denylist file when one exists
(`--denylist FILE`, `FML_PRIVATE_DENYLIST`, or `~/.config/fml-local-models/private-denylist.txt`); `--export-public` is refused without one unless you
pass `--no-denylist`, which is printed as a warning and recorded in the JSON.

The deepset prompt-injection dataset used by test 18b is fetched by command only (`fml-local-models attacks fetch-dataset`), never bundled.
It is published under Apache-2.0; the fetch records its licence and a fetch date (`fetched`) in the file it writes.
