# Copyright (C) 2026 Giampaolo Rodola' <g.rodola@gmail.com>.
# Use of this source code is governed by MIT license that can be
# found in the LICENSE file.

"""Optional quarantine (staging) upload policy.

When a :class:`QuarantinePolicy` instance is assigned to
``FTPHandler.quarantine_policy`` (or to ``FTPServer.quarantine_policy``),
``STOR`` uploads are no longer written directly to their logical
destination.  Instead:

1. the data is written to a hidden temporary file living in the same
   directory as the target (so the final publish is an atomic
   ``os.replace`` on the same filesystem);
2. once the data channel has been received in full, a server-configured
   validator is invoked with a read-only binary file object and the
   logical (virtual, FTP-facing) target name;
3. only if the validator accepts and a per-target version check succeeds
   is the temporary file atomically published over the target;
4. the final ``226`` reply (and the ``on_file_received`` callback) is
   emitted only after the publish succeeded.

Any other outcome -- validator rejection, validator exception, write
failure (including the byte limit), ``ABOR``, control-connection drop or
version conflict -- leaves the previously published target untouched and
removes the temporary data of that transfer.

Concurrency: a separate lock and monotonic version counter is kept for
every target path.  Same-target uploads are checked-and-published under
the target lock (an upload whose base version/fingerprint no longer
matches at commit time gets a verifiable conflict reply); uploads to
different targets never share a lock, hence they are not serialized by
the policy.
"""

import errno
import os
import threading

from .log import logger

__all__ = [
    "QuarantineConflict",
    "QuarantineError",
    "QuarantineLimitExceeded",
    "QuarantinePolicy",
    "QuarantineRejected",
    "QuarantineSession",
    "QuarantineTempFile",
    "QuarantineValidatorError",
]


class QuarantineError(Exception):
    """Base class for quarantine policy failures."""


class QuarantineRejected(QuarantineError):
    """The validator explicitly rejected the staged upload."""

    def __init__(self, reason="validator rejected the uploaded file"):
        super().__init__(reason)
        self.reason = reason


class QuarantineValidatorError(QuarantineError):
    """The configured validator raised an exception."""


class QuarantineConflict(QuarantineError):
    """The target changed between the start of an upload and its publish.

    This is raised when another session (or an external actor) published
    a new version of the same target while this upload was in flight.
    """

    def __init__(self, target, base_version, current_version, detail=""):
        self.target = target
        self.base_version = base_version
        self.current_version = current_version
        self.detail = detail
        msg = (
            f"version conflict for {target!r}: upload based on version "
            f"{base_version} but target is now at version {current_version}"
        )
        if detail:
            msg += f" ({detail})"
        super().__init__(msg)


class QuarantineLimitExceeded(OSError):
    """Raised while writing a staged upload past ``max_bytes``.

    It subclasses :class:`OSError` (with ``EFBIG``) so the regular DTP
    write-error path reports a ``426`` transfer-aborted reply.
    """

    def __init__(self, limit, written):
        super().__init__(
            errno.EFBIG,
            f"quarantine upload size limit of {limit} bytes exceeded "
            f"(would write {written} bytes)",
        )
        self.limit = limit
        self.written = written


def _normkey(path):
    """Normalize a real filesystem path used as a state dictionary key."""
    return os.path.normcase(os.path.abspath(path))


def _fingerprint(path):
    """Return a verifiable identity/version fingerprint of a path.

    Returns ``None`` when the path does not exist.  The fingerprint combines
    device/inode (identity) with modification time nanoseconds and size,
    so any replace or in-place modification changes it.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


class QuarantineTempFile:
    """File-like wrapper around the staging file.

    It counts the bytes actually written and enforces the optional
    ``max_bytes`` cap, and exposes the owning :class:`QuarantineSession`
    as ``quarantine_session`` so the DTP layer can reach the policy.
    Every other attribute is proxied to the underlying file object.
    """

    def __init__(self, raw_file, session, max_bytes):
        self._raw = raw_file
        self.quarantine_session = session
        self.name = raw_file.name
        self.max_bytes = max_bytes
        self.bytes_written = 0

    def write(self, data):
        if self.max_bytes is not None:
            new_total = self.bytes_written + len(data)
            if new_total > self.max_bytes:
                raise QuarantineLimitExceeded(self.max_bytes, new_total)
            self.bytes_written = new_total
            self.quarantine_session.bytes_written = new_total
        return self._raw.write(data)

    def close(self):
        return self._raw.close()

    def flush(self):
        return self._raw.flush()

    def seek(self, *args, **kwargs):
        return self._raw.seek(*args, **kwargs)

    def tell(self):
        return self._raw.tell()

    def fileno(self):
        return self._raw.fileno()

    @property
    def closed(self):
        return self._raw.closed

    def __getattr__(self, name):
        return getattr(self._raw, name)

    def __repr__(self):
        return f"<QuarantineTempFile {self.name!r}>"


class QuarantineSession:
    """State of a single quarantined upload (one STOR/STOU transfer)."""

    def __init__(
        self,
        policy,
        target_path,
        logical_name,
        tmp_path,
        temp_file,
        base_version,
        base_fingerprint,
        max_bytes,
    ):
        self.policy = policy
        self.target_path = target_path
        self.target_key = _normkey(target_path)
        # Logical (virtual, root-relative, '/' separated) target name as
        # seen by the FTP client / validator.
        self.logical_name = logical_name
        self.tmp_path = tmp_path
        self.tmp_key = _normkey(tmp_path)
        self.temp_file = temp_file
        self.base_version = base_version
        self.base_fingerprint = base_fingerprint
        self.max_bytes = max_bytes
        self.bytes_written = 0
        self.published_version = None
        # active -> committed | rejected | conflict | validator_error |
        #          publish_error | aborted
        self.state = "active"
        self.cleaned = False

    def __repr__(self):
        return (
            f"<QuarantineSession logical={self.logical_name!r} "
            f"state={self.state} tmp={self.tmp_path!r}>"
        )


class QuarantinePolicy:
    """Optional quarantine upload policy.

    Parameters
    ----------
    validator:
        Callable ``validator(read_only_binary_file, logical_target_name)``.
        It receives a fresh read-only binary file object positioned at the
        start of the staged content and the logical FTP target name (e.g.
        ``"/rules/rule.xml"``).  Return a falsey value (``False``/``None``
        is accepted as success; return ``False`` to reject) or raise
        :class:`QuarantineRejected` (or any exception, which is treated as
        a validator failure) to abort the publish.  When ``None`` every
        complete transfer is accepted after the version check (the policy
        still provides staging, atomic publish and conflict detection).
        Long-running validators should hand work to a worker thread/process
        as usual for pyftpdlib handlers.
    max_bytes:
        Optional maximum number of *actual written* bytes per upload.
        Either an integer or a callable taking ``logical_target_name`` and
        returning an integer/``None``.  The cap is enforced while data is
        written to the staging file; exceeding it aborts the transfer with
        a ``426`` reply and removes the staged data.
    temp_prefix / temp_suffix:
        Name pattern used for staging files inside the target directory.
        Names are generated with a random component via ``mkstemp`` and are
        filtered from listings and rejected on direct FTP access.
    """

    def __init__(
        self,
        validator=None,
        *,
        max_bytes=None,
        temp_prefix=".pyftpd-quarantine-",
        temp_suffix=".tmp",
    ):
        if validator is not None and not callable(validator):
            raise TypeError("validator must be callable or None")
        self.validator = validator
        self.max_bytes = max_bytes
        self.temp_prefix = temp_prefix
        self.temp_suffix = temp_suffix

        # Per-target serialization for the verify-and-publish critical
        # section.  Locks are never shared across different targets.
        self._target_locks = {}
        self._locks_guard = threading.Lock()

        # Verifiable per-target version counter (incremented on every
        # successful policy publish) and last published fingerprint.
        self._versions = {}
        self._fingerprints = {}

        # Active staging sessions keyed by normalized temp path.
        self._active = {}
        self._active_guard = threading.Lock()

    # ------------------------------------------------------------------
    # configuration / introspection
    # ------------------------------------------------------------------

    def resolve_max_bytes(self, logical_name):
        limit = self.max_bytes
        if callable(limit):
            limit = limit(logical_name)
        if limit is None:
            return None
        limit = int(limit)
        if limit < 0:
            raise ValueError("max_bytes must be >= 0")
        return limit

    def get_target_lock(self, target_path):
        key = _normkey(target_path)
        with self._locks_guard:
            lock = self._target_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._target_locks[key] = lock
            return lock

    def target_version(self, target_path):
        """Return the policy-maintained published version for a target."""
        return self._versions.get(_normkey(target_path), 0)

    def target_fingerprint(self, target_path):
        """Return the current filesystem fingerprint of a target."""
        return _fingerprint(target_path)

    def active_temp_paths(self):
        """Return the real paths of staging files currently in use."""
        with self._active_guard:
            return [session.tmp_path for session in self._active.values()]

    def version_snapshot(self):
        """Return a verifiable snapshot of target versions."""
        with self._locks_guard:
            return {
                "versions": dict(self._versions),
                "active_temps": self.active_temp_paths(),
            }

    def is_temp_name(self, name):
        """Whether a directory entry name matches our staging pattern."""
        return (
            bool(name)
            and (not self.temp_prefix or name.startswith(self.temp_prefix))
            and (not self.temp_suffix or name.endswith(self.temp_suffix))
        )

    def filter_listing(self, names):
        """Remove staging file names from a directory listing."""
        return [name for name in names if not self.is_temp_name(name)]

    def is_protected_path(self, path):
        """Whether a client-supplied real path points at a staging file.

        True for both currently active staging files (exact match) and
        names matching the reserved staging pattern (including leftovers).
        """
        if not path:
            return False
        key = _normkey(path)
        with self._active_guard:
            if key in self._active:
                return True
        return self.is_temp_name(os.path.basename(os.path.normpath(path)))

    # ------------------------------------------------------------------
    # lifecycle hooks (override in subclasses for observability)
    # ------------------------------------------------------------------

    def on_upload_started(self, session):
        """Called after the staging file has been created."""

    def on_validation_passed(self, session):
        """Called after the validator accepted the staged content."""

    def on_validation_rejected(self, session, reason):
        """Called when the validator returned falsey / raised Rejected."""

    def on_validator_error(self, session, exc):
        """Called when the validator raised an unexpected exception."""

    def on_published(self, session, version):
        """Called after the target was atomically published."""

    def on_conflict(self, session, current_version, current_fingerprint):
        """Called when the version check failed at publish time."""

    def on_aborted(self, session, reason):
        """Called when a transfer ended abnormally (ABOR/drop/write err)."""

    def on_discarded(self, session, reason):
        """Called when staged data was removed after a failed commit."""

    def _safe_hook(self, name, *args):
        try:
            getattr(self, name)(*args)
        except Exception:
            logger.critical("quarantine hook %s failed", name, exc_info=True)

    # ------------------------------------------------------------------
    # upload lifecycle
    # ------------------------------------------------------------------

    def begin_upload(self, handler, target_path, logical_name=None):
        """Create the hidden staging file for a new STOR/STOU transfer.

        ``handler`` is the ``FTPHandler`` session; filesystem operations
        are executed through it so authorizer impersonation and
        ``AbstractedFS`` overrides keep working.

        Returns a :class:`QuarantineSession`.  Raises ``OSError`` /
        ``FilesystemError`` if the staging file cannot be created.
        """
        if logical_name is None:
            logical_name = handler.fs.fs2ftp(target_path)
        max_bytes = self.resolve_max_bytes(logical_name)
        target_dir = os.path.dirname(target_path) or "."

        # Capture the baseline version/fingerprint while holding the
        # per-target lock so begin/commit comparisons are well defined.
        lock = self.get_target_lock(target_path)
        with lock:
            base_version = self._versions.get(_normkey(target_path), 0)
            base_fingerprint = _fingerprint(target_path)

        # Create the staging file in the SAME directory as the target so
        # the final rename is atomic (same filesystem).  mkstemp provides
        # an unpredictable name and O_EXCL creation.
        raw_file = handler.run_as_current_user(
            handler.fs.mkstemp,
            suffix=self.temp_suffix,
            prefix=self.temp_prefix,
            dir=target_dir,
        )
        tmp_path = raw_file.name
        temp_file = QuarantineTempFile(raw_file, None, max_bytes)
        session = QuarantineSession(
            policy=self,
            target_path=target_path,
            logical_name=logical_name,
            tmp_path=tmp_path,
            temp_file=temp_file,
            base_version=base_version,
            base_fingerprint=base_fingerprint,
            max_bytes=max_bytes,
        )
        temp_file.quarantine_session = session
        with self._active_guard:
            self._active[session.tmp_key] = session

        self._safe_hook("on_upload_started", session)
        logger.info(
            "quarantine upload started: logical=%r target=%r tmp=%r "
            "base_version=%s max_bytes=%s",
            logical_name,
            target_path,
            tmp_path,
            base_version,
            max_bytes,
        )
        return session

    def _remove_temp(self, handler, session):
        """Best-effort removal of the staging file."""
        try:
            temp_file = session.temp_file
            if temp_file is not None and not temp_file.closed:
                temp_file.close()
        except OSError:
            logger.debug(
                "error closing quarantine temp %r",
                session.tmp_path,
                exc_info=True,
            )
        try:
            handler.run_as_current_user(handler.fs.remove, session.tmp_path)
        except FileNotFoundError:
            pass
        except OSError as err:
            # On Windows an open handle can delay deletion; the file is
            # hidden and pattern-protected anyway.  Log and continue; the
            # session is unregistered so it is never published.
            logger.warning(
                "could not remove quarantine temp %r: %s",
                session.tmp_path,
                err,
            )

    def cleanup_session(self, session, reason="aborted", handler=None):
        """Remove staging data after an abnormal termination.

        Idempotent.  ``handler`` may be omitted when the session is cleaned
        from a context that no longer has the original session (the raw
        filesystem removal is used as a fallback).
        """
        if session.cleaned:
            return session
        session.cleaned = True
        if session.state == "active":
            session.state = "aborted"

        if handler is not None:
            self._remove_temp(handler, session)
        else:
            try:
                temp_file = session.temp_file
                if temp_file is not None and not temp_file.closed:
                    temp_file.close()
            except OSError:
                pass
            try:
                os.remove(session.tmp_path)
            except FileNotFoundError:
                pass
            except OSError:
                logger.warning(
                    "could not remove quarantine temp %r",
                    session.tmp_path,
                    exc_info=True,
                )

        with self._active_guard:
            self._active.pop(session.tmp_key, None)
        self._safe_hook("on_aborted", session, reason)
        logger.info(
            "quarantine upload aborted: logical=%r reason=%s tmp=%r",
            session.logical_name,
            reason,
            session.tmp_path,
        )
        return session

    def discard_session(self, session, reason="rejected", handler=None):
        """Remove staging data after a completed-but-not-published commit."""
        if session.cleaned:
            return session
        session.cleaned = True
        if session.state == "active":
            session.state = "discarded"

        if handler is not None:
            self._remove_temp(handler, session)
        else:
            try:
                temp_file = session.temp_file
                if temp_file is not None and not temp_file.closed:
                    temp_file.close()
            except OSError:
                pass
            try:
                os.remove(session.tmp_path)
            except FileNotFoundError:
                pass
            except OSError:
                logger.warning(
                    "could not remove quarantine temp %r",
                    session.tmp_path,
                    exc_info=True,
                )

        with self._active_guard:
            self._active.pop(session.tmp_key, None)
        self._safe_hook("on_discarded", session, reason)
        logger.info(
            "quarantine upload discarded: logical=%r reason=%s tmp=%r",
            session.logical_name,
            reason,
            session.tmp_path,
        )
        return session

    def _run_validator(self, handler, session):
        """Invoke the validator with a read-only content stream."""
        if self.validator is None:
            self._safe_hook("on_validation_passed", session)
            return True
        stream = handler.run_as_current_user(open, session.tmp_path, "rb")
        try:
            stream.seek(0)
            try:
                accepted = self.validator(stream, session.logical_name)
            except QuarantineRejected as err:
                session.state = "rejected"
                self._safe_hook("on_validation_rejected", session, err.reason)
                raise
            except Exception as err:  # validator bug / unexpected failure
                session.state = "validator_error"
                self._safe_hook("on_validator_error", session, err)
                raise QuarantineValidatorError(str(err)) from err
            if accepted is False:
                reason = "validator rejected the file"
                session.state = "rejected"
                self._safe_hook("on_validation_rejected", session, reason)
                raise QuarantineRejected(reason)
            self._safe_hook("on_validation_passed", session)
            return True
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def commit_upload(self, session, handler):
        """Validate, version-check and atomically publish a staged upload.

        Must be called after the data channel ended normally and the
        staging file was closed.  Returns the new target version number.

        Raises :class:`QuarantineRejected`,
        :class:`QuarantineValidatorError`, :class:`QuarantineConflict` or
        ``OSError`` (publish failure).  On any failure the caller is
        responsible for :meth:`discard_session`; the existing target is
        never replaced on those paths.
        """
        # 1) Content validation first (no target lock held; a slow
        #    validator cannot block uploads to other targets).
        self._run_validator(handler, session)

        # 2) Verify the target version/fingerprint and publish atomically
        #    under the per-target lock.  The check + os.replace sequence
        #    is the verifiable conflict decision.
        lock = self.get_target_lock(session.target_path)
        with lock:
            current_version = self._versions.get(session.target_key, 0)
            try:
                current_fingerprint = _fingerprint(session.target_path)
            except OSError as err:
                raise OSError(
                    err.errno, f"cannot stat target {session.target_path!r}"
                ) from err

            if (
                current_version != session.base_version
                or current_fingerprint != session.base_fingerprint
            ):
                session.state = "conflict"
                self._safe_hook(
                    "on_conflict",
                    session,
                    current_version,
                    current_fingerprint,
                )
                raise QuarantineConflict(
                    session.target_path,
                    session.base_version,
                    current_version,
                    detail=(
                        "target fingerprint changed"
                        if current_fingerprint != session.base_fingerprint
                        else "version counter advanced"
                    ),
                )

            # Atomic same-directory publish.  os.replace replaces an
            # existing target atomically on both POSIX and Windows.
            handler.run_as_current_user(
                os.replace, session.tmp_path, session.target_path
            )

            try:
                new_fingerprint = _fingerprint(session.target_path)
            except OSError:
                new_fingerprint = None
            new_version = current_version + 1
            self._versions[session.target_key] = new_version
            self._fingerprints[session.target_key] = new_fingerprint

            session.published_version = new_version
            session.state = "committed"
            session.cleaned = True  # temp path no longer exists
            with self._active_guard:
                self._active.pop(session.tmp_key, None)

        self._safe_hook("on_published", session, new_version)
        logger.info(
            "quarantine upload published: logical=%r target=%r "
            "version=%s bytes=%s",
            session.logical_name,
            session.target_path,
            new_version,
            session.bytes_written,
        )
        return new_version
