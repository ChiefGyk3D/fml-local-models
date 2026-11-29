# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared configuration: where the server is, where fixtures and results live.

Nothing here names a machine. The only built-in server address is the loopback default.
Order of precedence for the URL: the command-line flag, FML_URL, the legacy aliases
LLM_HARNESS_URL and LLM_BENCH_URL, then DEFAULT_URL. Every FML_* variable has the same two legacy
aliases (LLM_HARNESS_*, LLM_BENCH_*).
"""

import os

DEFAULT_URL = "http://127.0.0.1:11434"
URL_ENV = "FML_URL"
FIXTURES_ENV = "FML_FIXTURES"
CLIENT_ENV = "FML_CLIENT"
MAIN_PORT_ENV = "FML_MAIN_PORT"
LEGACY_PREFIXES = ("LLM_HARNESS_", "LLM_BENCH_")
DEFAULT_RESULTS_DIR = "fml-local-models-results"
DEFAULT_DATA_DIR = "fml-local-models-data"
BUILTIN = "builtin"  # the fixtures value that means "the bundled synthetic corpus"


def env_get(name, environ=None):
    """Value of an FML_* variable, falling back to its legacy aliases. None when unset or empty."""
    env = os.environ if environ is None else environ
    if env.get(name):
        return env[name]
    for prefix in LEGACY_PREFIXES:
        legacy = prefix + name[len("FML_"):]
        if env.get(legacy):
            return env[legacy]
    return None


def url_default(environ=None):
    """The URL from the environment, or the loopback default."""
    return env_get(URL_ENV, environ) or DEFAULT_URL


def resolve_url(flag=None, environ=None):
    return flag or url_default(environ)


def fixtures_default(environ=None):
    """The fixture directory from the environment, or BUILTIN (the synthetic corpus, in memory)."""
    return env_get(FIXTURES_ENV, environ) or BUILTIN


def results_dir(*parts):
    """Default output location: relative to the current directory, never inside the home directory."""
    return os.path.join(DEFAULT_RESULTS_DIR, *parts)
