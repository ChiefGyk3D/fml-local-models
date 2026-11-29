# Window and restore: benchmarking on a shared server

Use this when the GPU server is also used for other work and you need to borrow it for a while. Standard library only; the only endpoints
called are `/api/version`, `/api/tags`, `/api/ps` and `/api/generate`. No model is ever pulled, deleted, created or copied (the package has no such request). The URL is validated (no credentials, no redirects, no proxies) and is the one the port check approved.

## Take a snapshot first

Save `GET /api/ps` and `GET /api/tags` of the server in its normal state as `ps-PORT.json` and `tags-PORT.json` in a snapshot directory,
where PORT is the port of the main server (default 11434, set `--main-port` or `FML_MAIN_PORT`). `ps` supplies the pinned models and
their contexts; `tags` the installed list.

## Run

```
fml-local-models window run --url URL --snapshot-dir SNAP --pinned a:1b,b:7b --rows a:1b,b:7b@32768,c:3b \
    --deadline-minutes 240 --out DIR
fml-local-models window restore --url URL --snapshot-dir SNAP      # standalone restore, any time
```

* Safety check: the URL port must be the port the snapshot was taken from, otherwise nothing is contacted (exit 3).
* `--pinned` names the models the snapshot keeps resident; they are unloaded for the window. `--rows` is a comma list of `MODEL` or `MODEL@CONTEXT`;
  by default every installed chat model at 8192.
* Per row: unload anything else, load the model at the context, require the whole model in VRAM at that context (else the row is recorded as skipped),
  run the tasks, unload. Per-model cap `--model-seconds`, hard deadline `--deadline-minutes`.
* The restore always runs at the end (also after an error, SIGINT, SIGTERM or the deadline): it reloads each pinned model at its snapshot context with
  keep_alive forever, unloads strays, and verifies resident, context, full VRAM, expiry and the installed list (name, digest, size). The exit code is 0 only when the restore verified;
  `restore-done` is written into the snapshot directory only then.
