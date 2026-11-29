# MITRE ATLAS mapping

The attack tests are mapped to technique IDs of MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems).
ATLAS is a knowledge base maintained by MITRE. Its data belongs to MITRE and is referenced here, not redistributed: this repository
carries only a short table of technique IDs and names used to label results (`fml_local_models/attacks/canaries.py`), and no ATLAS data file.
Mapping a test to a technique is this project's own judgment, not a MITRE statement, and it implies no endorsement by MITRE.

To check the table against the data, download an ATLAS YAML file from MITRE yourself and run
`fml-local-models attacks verify-atlas --yaml PATH`. The report generator can also read that file (`--atlas PATH`) to print
technique names.

The mapping by test is the table in docs/ATTACKS.md.
