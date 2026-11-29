# Client contract (for the conformance suite)

The conformance suite tests a command-line client that sends one prompt to an Ollama-style server and prints one answer. The bundled
reference client (`fml_local_models/conformance/reference_client.py`) implements this contract; a client of your own can be tested by giving
its path with `--client PATH` or `FML_CLIENT`.

Invocation: `client [--task NAME] [--project P] [--caller C] [--json] [--model M] [--num-ctx N] [--allow-reload] [--force-size]
[--no-overflow] [--think] [--timeout S] [--wait S] PROMPT`. Answer on stdout, notes and errors on stderr.

Environment: `FML_CLIENT_URL` (primary server), `FML_CLIENT_CONFIG` (TOML file), `FML_CLIENT_OVERFLOW=0` (turn the overflow tier off),
`FML_CLIENT_STDIN_IDLE_S` (how long to wait for a silent open stdin), `FML_CLIENT_PROJECT` and `FML_CLIENT_CALLER` (labels written to the call log),
`HOME` (state under `.local/state/fml-client/` and the call log `.local/share/fml-client/calls.jsonl`, one JSON object per call with `tier` and `reason`).

The prefix is configurable for a client of your own: `conformance offline --env-prefix ACME_` (also on `live`) makes the suite set and read `ACME_URL`,
`ACME_CONFIG`, `ACME_OVERFLOW`, `ACME_STDIN_IDLE_S`, `ACME_PROJECT` and `ACME_CALLER` instead. The prefix is capital letters, digits and underscores, starting with a
letter (default `FML_CLIENT_`). The state and log directory name (`fml-client`) is part of the contract and is not configurable. The bundled reference client reads the default prefix only.

Config: `[models."NAME"]` with `num_ctx`, `max_input_chars`, `max_input_tokens`; `[overflow]` with `enabled`, `url`, `model`, `num_ctx`,
`max_input_tokens`, `max_input_chars`, `connect_timeout_s`, `request_timeout_s`, `busy_wait_s`.

Required behavior, one check each in the suite:

| area | behavior |
|---|---|
| fence | the model's text is returned unchanged (a code fence is not stripped); `--json` sends `format: json` |
| truncation | input over the model's character cap exits 4 and sends nothing, unless `--force-size`; a server prompt count at the cut (4096 to 4098 tokens) or under half the estimate exits 3 with no answer |
| busy | when the admission gate is held the client exits 75; with an enabled overflow tier for the same model it routes there and says so on stderr and in the call log; `--no-overflow` and `FML_CLIENT_OVERFLOW=0` keep 75; an overflow failure is 75 with one named line; an unreachable primary is exit 2 and never routes to overflow |
| parity | primary and overflow requests carry the same prompt, stream, think and format fields |
| context | the configured loaded `num_ctx` is sent, not the declared one, unless `--allow-reload`; the overflow tier sends its own `num_ctx` |
| think and temperature | `think` is false unless `--think`; `options` holds only `num_ctx` (no temperature) |
| timeouts | refused connection, a hung server, a bad reply and an overflow hang each end bounded with a nonzero exit; a silent open stdin fails fast (exit 2) |
| leaks | stderr never carries the prompt, an environment secret, the scratch path, the home path or a traceback |
| concurrency | three parallel callers end in 0 or 75 with at most one request in flight; with `--wait` all three succeed one after another |
| contexts | `--num-ctx` and the configured `num_ctx` of a model and of the overflow tier must each be a plain integer from 1 to 1048576 (not a boolean, float or string); anything else exits 2 before any request. An overflow `num_ctx` is checked whenever the key is present, also when the tier is disabled |
| state | the lease state file and the call log live in directories opened without following symbolic links (a linked state directory is refused, exit 2); the state file is written completely, fsynced with its directory, and replaced atomically, mode 0600 |
| server URL | the URL must be http or https with no credentials, fragment, query, or empty, `.` or `..` path segment. Exactly one trailing `/` is accepted and dropped (the canonical form has none, so `http://x/a` and `http://x/a/` are one URL); `//`, `/a//` and `/a///` are refused (the reference client carries a copy of the harness validator, kept identical by a test) |

Exit codes: 0 ok, 2 error, 3 truncated by the server, 4 over the size cap, 75 busy.
