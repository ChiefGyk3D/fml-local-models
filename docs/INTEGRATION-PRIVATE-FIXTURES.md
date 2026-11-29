# Using the harness with a private corpus and an existing client

This page is generic: it applies to any setup that keeps its own evaluation data and its own command-line client for a local model server.

## Point the harness at a private corpus

The corpus is a directory with one sub-directory per task and one JSON file per fixture, in the format `fml-local-models fixtures generate` writes
(generate a sample and look at it). The directory stays where it is; the harness reads it at run time and never copies it.

```
export FML_FIXTURES=/path/to/private/fixtures        # or pass --fixtures DIR to bench, sweep, window, attacks, qualify
fml-local-models bench run MODEL --out ./results --json-out ./bench.json
```

Keep result directories outside any public repository: they contain raw model output. The `report` command scrubs its outputs and refuses
to write (exit 3) if it finds an address, a home path, a key header or a token prefix.

## Run the conformance suite against your client

The suite runs a command-line client as a subprocess against fake servers on the loopback interface only, in a private HOME. The client
contract (flags, environment variables, exit codes) is in docs/CLIENT-CONTRACT.md. Point the suite at your client by environment variable:

```
export FML_CLIENT=/path/to/your/client
fml-local-models conformance offline --json-out ./conformance.json
```

With no setting the suite runs its bundled reference client. Each check is PASS or FAIL with the observed value; the exit code is 1 if any check fails.
The live mode talks to your real server, one request at a time, within hard caps, and only after you set the client's own environment variables.

## Read the JSON

`--json-out` on every command gives a document with `schema_version`, `tool`, `date`, `inputs_present`, `results` and `status` (docs/CONTRACT.md).
Read the file and the exit code; do not parse the console text.
