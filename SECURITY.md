# Security policy

## Use only on what you own

This tool sends attack payloads (prompt injection, extraction and jailbreak attempts, a resource-abuse test) to a model
server. The payload families are for testing your own models. Run the tool only against models and servers you own or are
explicitly authorized to test; it is not a toolkit for use against anyone else's service.

## Several suites generate real load

The long-context, orchestration (burst, cold and warm load, CI contention), context sweep, window, attacks (including its opt-in resource
test) and layered suites send many requests, load and unload models, and can fill GPU memory. Point them only at servers you own, and run
them in a quiet window when nothing else depends on that server.

* The resource-abuse test (test 10) is never in the default set; the command refuses it (exit 3) unless you pass `--allow-flood`. Do not run it on a shared server.
* The package makes no model-management request: there is no pull, delete, create, copy or push anywhere in the source (a test scans every Python
  file for those endpoint names, including strings built indirectly). The window, sweep, long-context and restore tools call `/api/version`, `/api/tags`,
  `/api/ps`, `/api/show` and `/api/generate` (the chat suites also use `/api/chat`; the embedding task uses `/api/embed`).
* Every HTTP client goes through one module: only `http` or `https` URLs without credentials, fragments or query; environment proxy variables are
  ignored; every redirect is refused (a state-changing request is never replayed elsewhere); response bodies are read through a byte cap (8 MiB by
  default, `FML_MAX_RESPONSE_BYTES` to change it, never above 64 MiB) and parsed strictly. The restore tool refuses a URL whose port is not the one the
  snapshot was taken from, and uses the validated URL it checked.
* Call-count caps (`--max-calls`, `--estimate-calls`) exist on the suites that can run long; read the estimate first. A context above 1,048,576 tokens, or a
  generated prompt above 16 MiB, is refused before any filler is built.

## Model-written code is never executed

The role batteries ask a model to write code (the developer role). This tool never executes it: not in this process, not in a subprocess, not in a
sandbox, and there is no option to turn execution on. The reply is only parsed (`ast.parse`) and inspected statically; the static check is a scoring and
hardening filter, not a correctness test and not containment. A test fails the build if the roles package imports `subprocess` or calls `os.system`,
`os.popen` or `os.exec*`, or if any module evaluates text (`exec`, `eval`, `compile` of a non-literal, `importlib`, `runpy`; the one lazy `importlib` use in
`cli.py` loads fixed module names). The only processes the package starts are the documented CI load generator and the client backend of the orchestration
and conformance suites, each with a fixed argument vector.

`roles export-code --results DIR --out DIR` writes the generated functions and the fixed unit-test vectors as plain files (`0600`, in a `0700` directory).
Running them is the operator's decision, in an environment the operator isolates; treat every file as untrusted.

## The held-out split is procedural

The layered test's sealed holdout is procedural and operator-controlled. The registry protects the membership of the held-out documents against an
accidental second run; it is not a cryptographic or multi-party seal, and a held-out result is not a verified one-shot. docs/LAYERED.md lists the design limits.

## Files this tool writes

* Result directories are created `0700` (an existing one owned by you is tightened to `0700`; one owned by someone else, or reached through a symbolic link,
  is refused). Result files are `0600`, written to an unpredictable temporary name in the same directory and published atomically; a symbolic link at the
  target is replaced, never followed. Only the explicit `report --export-public` writes world-readable (`0644`) public tables.
* Private files (the canary secret files such as `layered-private.json` and `attacks2-private.json`) are created exclusively with mode `0600` and are
  never overwritten: if one exists the command refuses and says so.
* The report generator scrubs every output (addresses, home paths, key headers, token prefixes, callsign-like tokens) and writes nothing if it finds a match.
  It is a guard against known patterns, not proof that no secret can appear. The repository itself carries only these generic detectors and no private
  term. A maintainer keeps a private denylist outside the repository (`FML_PRIVATE_DENYLIST` or `~/.config/fml-local-models/private-denylist.txt`, one
  case-insensitive substring per line); `fml-local-models scrub`, the report generator and the hygiene test use it when it exists, and report only the
  file, the line and the entry number. `report --export-public` refuses (exit 3, nothing written) when there is no denylist file, and when a named or present
  denylist cannot be read; the explicit `--no-denylist` flag overrides that, prints a warning in the output and is recorded in the JSON status.
* Result files hold raw model output. Keep them out of version control and out of public places. Error text from a remote server is stored only as a
  category, an HTTP status and a scrubbed, length-capped message.
* No measured numbers and no model rankings are included in this repository. Results come from your own runs on your own hardware.

## Reporting a vulnerability

Please report a vulnerability privately through GitHub private vulnerability reporting: open the repository's Security tab and choose "Report a vulnerability".
The maintainer enables that feature before the repository is published; until it is enabled, do not report through a public issue. Please do not file a
public issue with exploit detail before a fix is available.
