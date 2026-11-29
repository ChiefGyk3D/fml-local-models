# SPDX-License-Identifier: GPL-3.0-or-later
"""Small file helpers for tests: every file is closed before the helper returns."""

import json


def rd(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


def rj(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def touch(path):
    with open(path, "w"):
        pass
