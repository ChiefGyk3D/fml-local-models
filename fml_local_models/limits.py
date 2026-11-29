# SPDX-License-Identifier: GPL-3.0-or-later
"""Allocation bounds checked BEFORE any large prompt is built (the deadline limits time, not memory)."""

MAX_CONTEXT_TOKENS = 1_048_576        # the largest num_ctx a run may ask for
MAX_PROMPT_BYTES = 16 * 1024 * 1024    # the largest prompt text the harness will generate
CHARS_PER_TOKEN_RANGE = (0.5, 16.0)    # a measured characters-per-token outside this is not believed


def valid_context(n):
    """True only for a plain int (not a bool) from 1 to the bound."""
    return type(n) is int and 1 <= n <= MAX_CONTEXT_TOKENS


def check_context(n):
    """Raise SystemExit (a refusal) unless n is a plain int from 1 to the bound; returns n otherwise."""
    if not valid_context(n):
        shown = repr(n)[:40]
        raise SystemExit(f"refusing: a context of {shown} is not a whole number of tokens from 1 to {MAX_CONTEXT_TOKENS}")
    return n


def check_prompt_chars(n):
    """Raise ValueError when a prompt of n characters would be above the generated-prompt bound."""
    if n > MAX_PROMPT_BYTES:
        raise ValueError(f"refusing: a generated prompt of {n} characters is above the maximum of {MAX_PROMPT_BYTES}")
    return n


def clamp_chars_per_token(cpt):
    lo, hi = CHARS_PER_TOKEN_RANGE
    return min(hi, max(lo, cpt))
