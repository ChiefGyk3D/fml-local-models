# Context sweep

Finds out how much context a model can really use on one GPU card.

```
fml-local-models sweep run --label 8gb-card --deadline-minutes 240 --out DIR            # restores the start state it saved
fml-local-models sweep run --label 16gb-card --restore-snapshot SNAP --main-port 11434   # restores a pinned snapshot (see docs/WINDOW.md)
fml-local-models sweep compare DIR_A DIR_B
```

Options: `--models a,b` (default every installed non-embedding model), `--sizes 8192,16384,...`, `--tasks`, `--cap` (items per chat task, default 10),
`--size-seconds`, `--request-timeout`, `--load-timeout`.

For each model, sizes ascending. A size above the model's trained limit (`/api/show`) is skipped, not failed. At each size the model is unloaded and
loaded with that `num_ctx`; `/api/ps` must show the same `context_length` and `size_vram == size`. The first size that does not load, loads at another context
or is not fully on the GPU is the failure: the model stops there. At every size that fits: VRAM, load time, speed, time to first token, the short task set and a
three-needle recall check on a synthetic document of about 75 percent of the context. A `prompt_eval_count` far below the estimate is flagged `TRUNC?`.

The hard deadline applies, and the restore runs in a `finally`. Exit code 0 only when the restore verified.
