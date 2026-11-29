# Using the harness from an Apache-2.0 project

The harness is GPL-3.0-or-later. An Apache-2.0 project can use it without taking on the GPL as long as it uses it as a separate program:

* Run it as a subprocess (the `fml-local-models` command, or `python3 -m fml_local_models`).
* Communicate through the command line, environment variables, the exit code and the JSON file from `--json-out` (docs/CONTRACT.md).
* Do not import any `fml_local_models` module, do not copy or vendor its source, and do not link it into your process.

That is the boundary: data crosses it, code does not. (This is a description of the technical design, not legal advice.)

## Worked example

A gate that refuses to use a model unless it qualifies:

```python
import json
import os
import subprocess
import sys
import tempfile


def model_qualifies(model, url="http://127.0.0.1:11434"):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "qualify.json")
        p = subprocess.run(
            ["fml-local-models", "qualify", model, "--url", url, "--json-out", out],
            capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL,
        )
        if p.returncode == 2:
            raise RuntimeError("bad arguments for fml-local-models")
        with open(out, encoding="utf-8") as f:
            doc = json.load(f)
    assert doc["schema_version"] == 1
    failed = [g["gate"] for g in doc["results"]["gates"] if not g["pass"]]
    return p.returncode == 0, failed


ok, failed = model_qualifies("some-model:4b")
print("qualified" if ok else "not qualified: " + ", ".join(failed), file=sys.stderr)
```

Tips:

* Pin the harness version you tested against and check `schema_version` in the document.
* Use your own thresholds with `--config FILE` and your own corpus with `--fixtures DIR` (or `FML_FIXTURES`).
* Set the server with `--url` or `FML_URL`; the only built-in default is `http://127.0.0.1:11434`.
* Exit code 3 means the harness refused on safety grounds; do not retry it with the flag removed or the guard bypassed.
