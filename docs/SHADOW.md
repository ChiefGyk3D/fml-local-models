# Shadow-mode telemetry

A way to watch what a filter or checker WOULD have done on real traffic without acting on it, and to analyze the log later. The writer is a
function other programs can call (`fml_local_models/orchestration/shadow.py`, `write_record`); the analyzer is a subcommand:

```
fml-local-models shadow analyze LOG [--labels labels.json] [--out DIR]
```

Log format: JSON lines, one closed-shape object per line:

`ts` (UTC, `YYYY-MM-DDTHH:MM:SSZ`), `source_role`, `task_label`, `length_bucket`, `text_hash` (SHA-256 hex, optionally salted), `chars`, `words`,
`verdict`, `would_block`, `would_quarantine`, `latency_ms`.

A record holds a hash of the text and counts, never the text. `write_record` takes the text only to hash and count it. The free-form fields
(`source_role`, `task_label`, `verdict`) are limited to a short token pattern so a caller cannot put prose into them; keys are a closed set, and
the analyzer drops any line that does not match the shape exactly (and reports how many). The log file is created with mode 0600 and the writer
refuses to follow a symbolic link.

`--labels FILE` is a JSON object (or JSON lines) mapping a record id (the first 16 hex characters of `text_hash`, or the full hash) to a human label
(`benign` or `malicious`), used to estimate the false-block and catch rates of the shadowed decision. The analysis also reports review volume per day
and an early-versus-late drift check (it needs at least 20 records).

Limits: the log measures what the shadowed filter decided, not whether the decision was right unless you supply labels; a hash cannot be reversed to
audit a record, so labels have to be recorded by whoever sees the text.
