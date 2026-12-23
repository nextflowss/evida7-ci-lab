#!/usr/bin/env python3
"""Verify EVIDA-7 SHA-256 evidence manifests.

Accepted manifest lines:
- lowercase SHA-256 hex digest, then either one space and a literal "*",
  or two spaces, then a relative path
- example forms: "<hex>  path" or "<hex> *path"

Verification performed:
- manifest path is resolved securely under a trusted local root using only
  directory file descriptors, O_DIRECTORY, O_NOFOLLOW, and nonblocking opens
  where appropriate
- every path component in the manifest path and in each listed file path is
  checked to be non-symlink and non-escaped
- each listed target must exist as a regular file
- the file bytes are streamed through SHA-256 and compared to the manifest
  digest

This verifier does not prove:
- file authorship, provenance, intent, or trustworthiness
- that the root directory itself is trusted beyond the caller's selection
- that files are immutable after verification completes
"""

from __future__ import annotations

import argparse
import hashlib
import errno
import os
import stat
import sys
from dataclasses import dataclass
from typing import Iterable, List, Tuple


_HEX_DIGEST_LEN = 64
_BUF_SIZE = 1024 * 1024


class VerificationError(Exception):
    pass


@dataclass(frozen=True)
class ManifestRecord:
    digest: str
    path: str


class DirectoryHandle:
    def __init__(self, fd: int):
        self.fd = fd

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


class FileHandle:
    def __init__(self, fd: int):
        self.fd = fd

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def _open_dir_at(parent_fd: int, name: str) -> DirectoryHandle:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise VerificationError(f"not a directory: {name!r}")
    return DirectoryHandle(fd)


def _open_file_at(parent_fd: int, name: str) -> FileHandle:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VerificationError(f"symbolic link is not allowed: {name!r}") from exc
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise VerificationError(f"not a regular file: {name!r}")
    return FileHandle(fd)


def _validate_manifest_relpath(path: str) -> List[str]:
    if not path:
        raise VerificationError("empty manifest path")
    if os.path.isabs(path):
        raise VerificationError("absolute manifest path rejected")
    if "\\" in path:
        raise VerificationError("backslashes rejected in manifest path")
    if any(part == "" for part in path.split("/")):
        raise VerificationError("empty path segment rejected in manifest path")
    parts = path.split("/")
    if any(part == "." or part == ".." for part in parts):
        raise VerificationError("parent/current segments rejected in manifest path")
    if any(part == "" for part in parts):
        raise VerificationError("empty path segment rejected in manifest path")
    return parts


def _validate_target_relpath(path: str) -> List[str]:
    if not path:
        raise VerificationError("empty target path")
    if os.path.isabs(path):
        raise VerificationError("absolute target path rejected")
    if "\\" in path:
        raise VerificationError("backslashes rejected in target path")
    if path.startswith("/") or path.endswith("/"):
        raise VerificationError("unsafe target path rejected")
    parts = path.split("/")
    if any(part == "" for part in parts):
        raise VerificationError("empty path segment rejected in target path")
    if any(part in (".", "..") for part in parts):
        raise VerificationError("parent/current segments rejected in target path")
    if any(part == "" for part in parts):
        raise VerificationError("empty path segment rejected in target path")
    return parts


def _open_path_from_root(root_fd: int, parts: List[str], want_file: bool) -> int:
    current_fd = os.dup(root_fd)
    try:
        for i, part in enumerate(parts):
            final = i == len(parts) - 1
            if final and want_file:
                with _open_file_at(current_fd, part) as fh:
                    fd = os.dup(fh.fd)
                return fd
            with _open_dir_at(current_fd, part) as dh:
                next_fd = os.dup(dh.fd)
            os.close(current_fd)
            current_fd = next_fd
        if want_file:
            raise VerificationError("empty path")
        result_fd, current_fd = current_fd, None
        return result_fd
    finally:
        if current_fd is not None:
            os.close(current_fd)


def _read_all_text_from_fd(fd: int) -> str:
    chunks = []
    while True:
        data = os.read(fd, _BUF_SIZE)
        if not data:
            break
        chunks.append(data)
    try:
        raw = b"".join(chunks)
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise VerificationError("manifest is not valid UTF-8") from e


def _parse_manifest(text: str) -> List[ManifestRecord]:
    if not text:
        raise VerificationError("empty manifest")
    records: List[ManifestRecord] = []
    seen = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line:
            raise VerificationError(f"blank line at {lineno}")
        if "\t" in line:
            raise VerificationError(f"tab rejected at line {lineno}")
        if len(line) < 67:
            raise VerificationError(f"malformed record at line {lineno}")
        digest = line[:64]
        if any(c not in "0123456789abcdef" for c in digest):
            raise VerificationError(f"invalid digest at line {lineno}")
        sep = line[64:66]
        if sep not in ("  ", " *"):
            raise VerificationError(f"invalid separator at line {lineno}")
        path = line[66:]
        if not path:
            raise VerificationError(f"empty path at line {lineno}")
        if path[0] == "*" and sep != " *":
            raise VerificationError(f"ambiguous escaped record at line {lineno}")
        if path.startswith("\\") or "\\" in path:
            raise VerificationError(f"backslashes rejected at line {lineno}")
        if os.path.isabs(path):
            raise VerificationError(f"absolute path rejected at line {lineno}")
        if path.startswith(" ") or path.endswith(" "):
            # preserve the literal filename, but reject ambiguous whitespace-leading/trailing records
            raise VerificationError(f"ambiguous whitespace in path at line {lineno}")
        _validate_target_relpath(path)
        if path in seen:
            raise VerificationError(f"duplicate path at line {lineno}")
        seen.add(path)
        records.append(ManifestRecord(digest=digest, path=path))
    if not records:
        raise VerificationError("empty manifest")
    return records


def _sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    while True:
        data = os.read(fd, _BUF_SIZE)
        if not data:
            break
        h.update(data)
    return h.hexdigest()


def verify_evidence(root: str, manifest: str) -> None:
    root_parts = []
    if not root:
        raise VerificationError("empty root")
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    root_fd = os.open(root, root_flags)
    try:
        st = os.fstat(root_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise VerificationError("root is not a directory")
        manifest_parts = _validate_manifest_relpath(manifest)
        man_fd = _open_path_from_root(root_fd, manifest_parts, want_file=True)
        try:
            manifest_text = _read_all_text_from_fd(man_fd)
        finally:
            os.close(man_fd)
        records = _parse_manifest(manifest_text)
        for record in records:
            target_parts = _validate_target_relpath(record.path)
            fd = _open_path_from_root(root_fd, target_parts, want_file=True)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise VerificationError(f"non-regular file: {record.path}")
                digest = _sha256_fd(fd)
            finally:
                os.close(fd)
            if digest != record.digest:
                raise VerificationError(f"digest mismatch: {record.path}")
    finally:
        os.close(root_fd)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SHA-256 evidence manifests.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args(argv)
    try:
        verify_evidence(args.root, args.manifest)
    except (OSError, VerificationError) as e:
        print(f"verification failed: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
