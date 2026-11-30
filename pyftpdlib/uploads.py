# Copyright (C) 2007 Giampaolo Rodola' <g.rodola@gmail.com>.
# Use of this source code is governed by MIT license that can be
# found in the LICENSE file.

"""Helpers for isolated (quarantined) uploads.

An isolated upload is first written to a private temporary file in the
destination directory.  The file is validated and then atomically
replaced into place only if the destination is still at the same
version it was when the upload started.
"""

import contextlib
import os
import threading

__all__ = [
    "IsolatedUploadPolicy",
    "UploadConflict",
    "UploadRegistry",
    "UploadRejected",
]


class UploadRejected(Exception):
    """Raised when a staged upload is not accepted for publication."""


class UploadConflict(UploadRejected):
    """Raised when the destination changed while an upload was running."""


def _pathkey(path):
    return os.path.normcase(os.path.abspath(path))


class _TargetLock:
    __slots__ = ("lock", "users")

    def __init__(self):
        self.lock = threading.Lock()
        self.users = 0


class UploadRegistry:
    """Server-scoped registry for staging files and per-target locks."""

    def __init__(self):
        self._guard = threading.Lock()
        self._reserved = set()
        self._locks = {}

    def reserve(self, path):
        key = _pathkey(path)
        with self._guard:
            self._reserved.add(key)

    def release(self, path):
        key = _pathkey(path)
        with self._guard:
            self._reserved.discard(key)

    def is_reserved(self, path):
        key = _pathkey(path)
        with self._guard:
            return key in self._reserved

    @contextlib.contextmanager
    def target_lock(self, path):
        """Lock one destination without serializing unrelated uploads."""
        key = _pathkey(path)
        with self._guard:
            entry = self._locks.get(key)
            if entry is None:
                entry = self._locks[key] = _TargetLock()
            entry.users += 1
        try:
            with entry.lock:
                yield
        finally:
            with self._guard:
                entry.users -= 1
                if entry.users == 0:
                    self._locks.pop(key, None)


class IsolatedUploadPolicy:
    """Validation policy used by :class:`FTPHandler`.

    ``validator`` is called with a read-only binary file object and the
    client-visible logical target path.  It must return a truthy value to
    accept the upload.  Exceptions are treated as rejection.
    """

    def __init__(
        self,
        validator,
        *,
        max_size=None,
        temp_prefix=".pyftpdlib-upload-",
    ):
        if not callable(validator):
            raise TypeError("validator must be callable")
        if max_size is not None:
            max_size = int(max_size)
            if max_size < 0:
                raise ValueError("max_size must be >= 0")
        if not temp_prefix or not os.path.basename(temp_prefix):
            raise ValueError("temp_prefix must be a valid file name prefix")
        self.validator = validator
        self.max_size = max_size
        self.temp_prefix = temp_prefix

    def validate(self, content, target):
        try:
            return bool(self.validator(content, target))
        except Exception as err:
            raise UploadRejected("validator raised an exception") from err


class UploadContext:
    """State shared between the control and data channels for one upload."""

    __slots__ = (
        "aborted",
        "cleanup_done",
        "expected_version",
        "fs",
        "logical_name",
        "max_size",
        "published",
        "registry",
        "target_path",
        "temp_path",
        "validator",
        "written_bytes",
    )

    def __init__(
        self,
        *,
        fs,
        registry,
        validator,
        temp_path,
        target_path,
        logical_name,
        expected_version,
        max_size,
    ):
        self.fs = fs
        self.registry = registry
        self.validator = validator
        self.temp_path = temp_path
        self.target_path = target_path
        self.logical_name = logical_name
        self.expected_version = expected_version
        self.max_size = max_size
        self.written_bytes = 0
        self.aborted = False
        self.published = False
        self.cleanup_done = False
