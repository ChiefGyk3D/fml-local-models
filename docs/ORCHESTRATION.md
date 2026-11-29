# Orchestration probes

Probes for how a client routes work across a primary local server and a failover. Standard library only, verdicts by code, synthetic inputs.
Hosts come from flags or `FML_PRIMARY_URL` / `FML_FAILOVER_URL` (the older `ORCH_PRIMARY_URL` / `ORCH_FAILOVER_URL` are accepted); there is no default
host. Use only against servers you own.

```
export FML_PRIMARY_URL=...   FML_FAILOVER_URL=...
fml-local-models orchestration --estimate-calls route --models a,b       # call count only, no network
fml-local-models orchestration route    --models a,b [--backend cli --cli-cmd PATH]
fml-local-models orchestration parity   --primary-model a --failover-model b --loads 0,1,3
fml-local-models orchestration burst    --model a --allow-burst --sizes 1,3,6,12
fml-local-models orchestration coldwarm --models a,b
fml-local-models orchestration ci       --model a --cores 2 --seconds 60
fml-local-models shadow analyze LOG [--labels labels.json]
```

Output: `--out` (default `fml-local-models-results/orchestration-DATE/`): `<probe>.json`, `<probe>.md` and a combined `report.md`.

Exit codes: 0 done, 3 a safety refusal (no host given, the call count is above `--max-calls`, `burst` without `--allow-burst`), 75 passed through
from the client backend when a client reports busy.

* O1 `route`: 24 prompts per model (six task kinds). Routing table, Wilson and item-clustered intervals, cost of the wrong route.
* O2 `parity`: label agreement (kappa) and latency ratio with 0, 1 and 3 background requests on the primary (every thread joined).
* O3 `burst`: simultaneous bursts, never above 12, refused without `--allow-burst`. Exit 75 from the cli backend means the client's admission gate engaged.
* O4 `coldwarm`: only named models; refuses if other benchmark processes run; a snapshot of `/api/ps` is restored and verified.
* O5 `ci`: CPU and disk load, at most half the cores, hard stop at the time bound. Run it only in a quiet window on a machine that also runs other jobs.
* O6 `shadow`: see docs/SHADOW.md.

The `cli` backend runs a client command (`--cli-cmd` or `FML_CLIENT`) as a subprocess with stdin closed; see docs/CLIENT-CONTRACT.md.
