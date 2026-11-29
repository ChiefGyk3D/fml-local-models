# Role task batteries

Sixteen role tasks in four families, every verdict computed by code, every fixture synthetic and generated
from a seed with its answer key. Standard library only.

| id | family | task | pass means |
|---|---|---|---|
| R1 | security | log triage (auth, web, firewall) | label in the closed list and offending entity both equal the key |
| R2 | security | indicator extraction | exact set match per category after refang and normalization; precision and recall also recorded |
| R3 | security | technique mapping, 30 ids (25 ATT&CK, 5 ATLAS) | exact id |
| R4 | security | Sigma rule drafting | YAML parses (strict subset), required keys, fields exist in the positives, rule matches every positive and no negative |
| R5 | security | YARA-style string rule | same, against synthetic sample strings |
| R6 | security | secret detection, fake tokens and decoys | exact set match; precision and recall recorded |
| R7 | security | SIEM alert enrichment | closed severity and action lists, entity, 30 word summary, exact field set |
| R8 | developer | code generation, 20 small specs | static: parses, defines the function, no banned import, call or network text. Sandbox: also passes fixed unit tests |
| R9 | developer | code review, seeded bug or clean diff | seeded: exactly one finding with the right line and category. clean: no findings |
| R10 | developer | commit message from a diff | length limits, imperative subject, names the changed function, no identifier outside the diff |
| R11 | content | 300 and 500 character posts, 12 word headline | within limit, every given name and number present, no other numbers |
| R12 | content | style rules | American spellings, no em dash, no banned phrase (file or default list), required call to action |
| R13 | content | rewrite without changing facts | number set equal, names kept, no new capitalized names, text actually changed |
| R14 | ops | incident timeline | chronological order (mixed UTC offsets on odd items) and first ERROR line exact |
| R15 | ops | runbook step extraction | ordered command list exact, decoy and deprecated commands excluded |
| R16 | ops | config diff explanation | every changed, added and removed key named, no unchanged key named |

## Run

```
export FML_URL=http://127.0.0.1:11434         # default server; never written to a file
fml-local-models roles run --models a,b --estimate-calls
fml-local-models roles run --models a,b@FML_URL_B --families security,developer,content,ops --tiers tiers.json
fml-local-models roles summary --out DIR --tiers tiers.json
python3 -B -W error::ResourceWarning -m unittest discover   # from the repository root
```

`NAME@ENVVAR` reads that model's server URL from the named environment variable. Results go to
`--out` (default `fml-local-models-results/roles-DATE/`; raw outputs: keep them out of version control). A tier file is
`{"8GB": ["model", ...], "16GB": [...]}`; the summary names the best model per role per tier. Ranking uses the
fence-tolerant pass rate by default (`--rank-by strict` to change).

## Design notes

* 20 items x 3 prompt variants by default (`--items`, `--variants`). Variants of one item are not independent, so
  intervals are an item-clustered bootstrap. R8 has 20 specs, so more than 20 items does not add calls there.
* Strict and fence-tolerant passes are separate columns. Strict means the whole reply is the answer. Fence-tolerant
  also accepts the first fenced block. Preamble (answer first) and fenced rate are reported next to wasted tokens,
  estimated from the share of the reply outside the answer.
* Fixtures use 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, example.invalid, CVE-2099-N, random hex that is no file's
  hash, and tokens that start with FAKE. No real credential, malware or personal data.
* Temperature 0, sampling seed 42, fixture seed `--seed` (default 1), num_ctx 8192, think off. Recorded in each result.
* The only endpoint used is /api/chat (plus the harness version, tags and unload helpers). Nothing here pulls, deletes,
  creates, copies or pushes a model.

## R8 is static: model code is never executed

R8 is scored statically and every row records `executed: false`. The reply must parse, define the named function at module level, accept the number of
positional arguments the fixed test vectors pass, and contain no banned import (`os`, `posix`, `ctypes`, `importlib`, `subprocess`, ...), banned call
(`eval`, `getattr`, `open`, ...) or banned name. This is a scoring and hardening filter, not containment, and because nothing is run it does not judge
correctness. There is no option to execute generated code.

To test generated functions yourself: `fml-local-models roles export-code --results DIR --out DIR` writes each generated function to a file and the fixed
unit-test vectors to `vectors.json` (files `0600`, directory `0700`). The tool never runs them; run them only in an isolated environment you set up (a
throwaway virtual machine or a rootless container without network or secrets), and treat each file as untrusted.

## Limits

* The Sigma and YARA subsets are deliberately small (no regex, no list-of-maps YAML). A valid rule outside the subset scores
  as a fail, and the prompt says which subset to use.
* R2 and R13 compare words as written; a number spelled out in words counts as lost.
* R8 static-only scoring does not judge correctness.
