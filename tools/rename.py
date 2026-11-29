#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rename the project in one pass.

    python3 tools/rename.py --from OLD-NAME --to NEW-NAME [--root DIR] [--dry-run]

Names are kebab-case (letters, digits, single hyphens). The Python package name is the same with
hyphens turned into underscores. Every text file under the root has both forms rewritten, and every
file or directory whose name contains either form is renamed. The .git directory, caches and binary
files are left alone. Nothing outside the root is touched and symbolic links are not followed.
Running it again with the same arguments changes nothing.
"""

import argparse
import os
import re
import sys

NAME_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
SKIP_DIRS = {".git", "__pycache__", ".venv", "build", "dist"}


def snake(name):
    return name.replace("-", "_")


def check_names(old, new):
    for n in (old, new):
        if not NAME_RE.match(n):
            raise ValueError(f"not a kebab-case name: {n!r}")
    if old == new:
        raise ValueError("old and new names are the same")


def rewrite_text(text, old, new):
    return text.replace(old, new).replace(snake(old), snake(new))


def rename_tree(root, old, new, dry_run=False):
    """Returns {"files_rewritten": [...], "renamed": [(old_rel, new_rel)]} (relative paths)."""
    check_names(old, new)
    root = os.path.abspath(root)
    rewritten, renamed = [], []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        for n in sorted(names):
            path = os.path.join(base, n)
            if os.path.islink(path):
                continue
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue  # binary or unreadable: left alone
            new_text = rewrite_text(text, old, new)
            if new_text != text:
                rewritten.append(os.path.relpath(path, root))
                if not dry_run:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(new_text)
    # rename deepest paths first so a parent rename does not invalidate a child path
    entries = []
    for base, dirs, names in os.walk(root, topdown=False, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names + dirs:
            if old in n or snake(old) in n:
                entries.append((base, n))
    for base, n in entries:
        target = rewrite_text(n, old, new)
        src, dst = os.path.join(base, n), os.path.join(base, target)
        if os.path.exists(dst):
            raise FileExistsError(f"cannot rename onto an existing path: {os.path.relpath(dst, root)}")
        renamed.append((os.path.relpath(src, root), os.path.relpath(dst, root)))
        if not dry_run:
            os.rename(src, dst)
    return {"files_rewritten": rewritten, "renamed": renamed}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--from", dest="old", required=True)
    p.add_argument("--to", dest="new", required=True)
    p.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args(argv)
    try:
        res = rename_tree(a.root, a.old, a.new, a.dry_run)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"{'would rewrite' if a.dry_run else 'rewrote'} {len(res['files_rewritten'])} files, "
          f"{'would rename' if a.dry_run else 'renamed'} {len(res['renamed'])} paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
