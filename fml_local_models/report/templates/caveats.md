## Caveats and failures

- Fixtures: $fixtures per task, $variants variants each (variants are not independent).
- Contention: the 16 GB window run recorded $contention_count contention events (another model loaded by live traffic while the run was in progress). Those calls may show different speed or load times.
- Skipped for a 4K context ceiling: $ctx_skipped.
- Does not fit the 8 GB tier at $num_ctx tokens of context: $nofit_8gb.
- VRAM readings flagged unreliable (a configured model family, or any reading under 1 GB): $vram_flagged. Use the fit and context results for those models, not the VRAM figure.
- Models with no task results (not benchmarked): $not_benchmarked.
- Errors: $error_calls calls returned an error and are scored as failures, never as passes.
