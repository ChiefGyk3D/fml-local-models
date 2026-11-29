# Contributing

* Inbound equals outbound: contributions are accepted under GPL-3.0-or-later, the licence of this repository.
* Sign off every change with the Developer Certificate of Origin (https://developercertificate.org): add `-s` when you save a change in git.
* Standard library only. No new dependency without a discussion first.
* Every source file starts with `# SPDX-License-Identifier: GPL-3.0-or-later`; a test enforces it.
* Nothing private in the repository: no real hostnames, addresses, paths, tokens or real model outputs. A scrub test scans every file and
  fails the build; keep fixtures synthetic.
* Tests: `python3 -B -W error::ResourceWarning -m unittest discover`. Every fake server must call `shutdown()`, `server_close()`
  and join its thread. A guard test collects loosely, asserts strictly and includes a negative case that proves the guard bites.
* Do not weaken a check to make a build pass; fix the cause.
