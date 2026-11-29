# SPDX-License-Identifier: GPL-3.0-or-later
"""Safe file output and bounded, strict JSON input. Standard library only; POSIX directory descriptors required.

Every result writer, private-file writer and --json-out writer goes through here:

* the output directory is walked one component at a time with O_NOFOLLOW, so a symbolic link in any output
  component is refused; missing directories are created with mode 0700; an existing final directory must be
  owned by the current user and is tightened to 0700;
* a file is written to an unpredictable same-directory temporary name created with O_EXCL|O_NOFOLLOW, checked
  with fstat (regular file, owned by the current user, one link), given its final mode with fchmod BEFORE any
  data is written, fsynced, and then published atomically (rename, or link when it must not overwrite);
* raw results are 0600; only an explicit public export asks for 0644;
* reads are capped (default 16 MiB for an input file) and JSON is parsed strictly: duplicate keys and nesting
  deeper than a limit are refused.
"""

import json
import os
import secrets
import stat

DEFAULT_MAX_JSON_BYTES = 16 * 1024 * 1024
RESULT_MAX_BYTES = 64 * 1024 * 1024  # result files this package wrote itself may be larger than an input file
MAX_JSON_DEPTH = 64
PRIVATE = 0o600
PUBLIC = 0o644


class UnsafePath(OSError):
    """An output path component is a symbolic link, is not ours, or is otherwise not acceptable."""


class PrivateFileExists(UnsafePath):
    """A private file already exists; it is never overwritten."""


class JsonRefused(ValueError):
    """Input JSON refused: too large, too deep, or a duplicate key."""


def _need_posix():
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
        raise UnsafePath("this platform lacks the POSIX directory-descriptor calls the safe writer needs")


def _open_dir(path, create=True):
    """Return an fd for the directory at path, walked without following symlinks. New directories are 0700."""
    _need_posix()
    absolute = os.path.abspath(path)
    parts = [p for p in absolute.split(os.sep) if p]
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            try:
                nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(comp, 0o700, dir_fd=fd)
                nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise UnsafePath(f"cannot open output component {comp!r}: {os.strerror(e.errno) if e.errno else e}") from None
            os.close(fd)
            fd = nfd
            if last:
                st = os.fstat(fd)
                if st.st_uid != os.geteuid():
                    raise UnsafePath(f"the output directory {absolute} is not owned by the current user")
                if stat.S_IMODE(st.st_mode) & 0o077:
                    # clear every group and other bit and keep the owner's bits as they are (never adds a bit)
                    os.fchmod(fd, stat.S_IMODE(st.st_mode) & ~0o077)
        return fd
    except BaseException:
        os.close(fd)
        raise


def ensure_private_dir(path):
    """Create (0700) or verify and tighten the directory at path. Returns its absolute path."""
    fd = _open_dir(path, True)
    os.close(fd)
    return os.path.abspath(path)


def _split(path):
    directory, name = os.path.split(os.path.abspath(path))
    if not name or name in (".", ".."):
        raise UnsafePath("not a file path")
    return directory, name


def write_bytes(path, data, mode=PRIVATE, exclusive=False):
    """Atomically publish data at path. exclusive=True refuses an existing file (PrivateFileExists)."""
    directory, name = _split(path)
    dfd = _open_dir(directory, True)
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    made = False
    try:
        tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dfd)
        made = True
        try:
            st = os.fstat(tfd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
                raise UnsafePath("the temporary output file is not a plain file owned by the current user")
            os.fchmod(tfd, mode)  # the final mode, before any data is written
            view = memoryview(data)
            while view:
                n = os.write(tfd, view)
                if n <= 0 or n > len(view):  # no progress, or a count larger than what was left to write
                    raise OSError("unusable write count writing the output file")
                view = view[n:]
            os.fsync(tfd)
        finally:
            os.close(tfd)
        if exclusive:
            try:
                os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                raise PrivateFileExists(f"{name} already exists; refusing to overwrite a private file "
                                        f"(remove it deliberately, or use another output directory)") from None
            os.unlink(tmp, dir_fd=dfd)
        else:
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        made = False
        os.fsync(dfd)
    finally:
        if made:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
        os.close(dfd)
    return path


def write_text(path, text, mode=PRIVATE, exclusive=False):
    return write_bytes(path, text.encode("utf-8"), mode, exclusive)


def write_json(path, obj, mode=PRIVATE, exclusive=False, indent=1, sort_keys=False):
    return write_text(path, json.dumps(obj, indent=indent, sort_keys=sort_keys) + "\n", mode, exclusive)


# ---------------------------------------------------------------- bounded, strict input

def read_capped(path, max_bytes=DEFAULT_MAX_JSON_BYTES):
    """Read a regular file, refusing one larger than max_bytes (the file is never read past the cap)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise JsonRefused(f"{os.path.basename(path)} is not a regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(1 << 20, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise JsonRefused(f"{os.path.basename(path)} is larger than the {max_bytes} byte limit")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _depth_ok(text, max_depth):
    """Scan for bracket nesting without recursion (strings are skipped)."""
    depth, in_str, esc = 0, False, False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise JsonRefused("a duplicate JSON key")
        out[k] = v
    return out


def loads_strict(data, max_depth=MAX_JSON_DEPTH):
    """Parse JSON text or bytes: nesting limit, duplicate keys refused (after unescaping), invalid UTF-8 refused."""
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise JsonRefused("not valid UTF-8") from None
    if not _depth_ok(data, max_depth):
        raise JsonRefused(f"JSON nested deeper than {max_depth}")
    try:
        return json.loads(data, object_pairs_hook=_no_duplicates)
    except RecursionError:
        raise JsonRefused("JSON too deeply nested") from None


def load_json_file(path, max_bytes=DEFAULT_MAX_JSON_BYTES, max_depth=MAX_JSON_DEPTH):
    return loads_strict(read_capped(path, max_bytes), max_depth)
