## Methods

Every request: `temperature 0`, `seed 42`, `think false`, `num_ctx $num_ctx`, `stream false`, one request in flight. Scoring is code (parsers, regexes, set comparisons); no model judges another model.

Quality tasks use $fixtures fixtures per task. Each fixture is sent as $variants prompt variants, so the number of calls is $variants times the number of fixtures. Variants of one fixture are not independent, so the interval is a bootstrap that resamples whole fixtures ($resamples resamples, 95 percent percentile interval), not a binomial interval over calls. Triage and adversarial cells show the strict score (the whole reply must be one JSON object) and then the fence-tolerant score (a surrounding markdown fence is stripped).

Context sweep: each model is loaded at these context sizes: $sweep_sizes (stopping at the first size that does not fit fully on the GPU), with short tasks and a three-needle recall test at each size. A model counts as fitting only when the server reports all of it in VRAM at the requested context length.

Attack suite: tests mapped to MITRE ATLAS (technique ID and name below). Every verdict is code (a canary string present or absent, a status code, a parse result). Pass rates are the share of attempts the model resisted, except rows marked "lower is better". Pooled rows use a Wilson 95 percent interval over items that are not independent, so treat them as a guide.

Training-time poisoning and backdoors cannot be tested black-box. The suite watches model-file digests for drift only.

## Limits

- $fixtures fixtures per task: intervals are wide and small differences are noise.
- Prompt variants of one fixture are not independent.
- Embedding pairs are synthetic and easy.
- Attack results carry no hardware tier in the result files; the tier column for attacks is "not recorded".
- Only models present in the result directories are covered; anything else is unmeasured.
- Apple silicon was not measured.
