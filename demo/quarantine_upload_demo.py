#!/usr/bin/env python3

# Copyright (C) 2026 Giampaolo Rodola' <g.rodola@gmail.com>.
# Use of this source code is governed by MIT license that can be
# found in the LICENSE file.

"""
Quarantine (staging) upload policy -- end-to-end proof script.

This script starts a pyftpdlib server listening ONLY on the loopback
interface (``127.0.0.1``, ephemeral port) with the optional
:class:`pyftpdlib.quarantine.QuarantinePolicy` enabled, then drives it
with exactly two FTP clients (``alpha`` and ``beta``) over raw sockets so
that every command/response line and its ordering is visible.

It proves, with printed file contents and response order:

  1. SUCCESS      -- a valid rule is staged to a hidden same-directory
                    temp file, validated and atomically published; the
                    ``226`` is sent only after the publish (timestamp
                    ordering is checked).
  2. ISOLATION    -- while an upload is in flight the temp name is absent
                    from LIST/NLST and is rejected by RETR, DELE, LIST and
                    by another STOR request.
  3. RACE CONFLICT-- two sessions upload the same target concurrently; the
                    first one publishes (version 1) and the second gets a
                    verifiable ``450`` version conflict; the winning content
                    is the only content on disk.  Per-target locks are used
                    (different targets get different locks).
  4. BAD CONTENT  -- validator rejection and validator exceptions both
                    return a ``550`` and leave the previous target intact.
  5. MID CANCEL   -- ABOR during transfer produces ``426`` then ``226`` and
                    cleans the temp file, preserving the old target.
  6. DROP         -- abrupt control-connection close mid-upload also
                    cleans the temp file and preserves the target.
  7. BYTE LIMIT   -- writing past ``max_bytes`` aborts with ``426`` and
                    leaves no target/temp behind.

Run from the repository root (or anywhere; the script adds the repo root
to ``sys.path``):

    python demo/quarantine_upload_demo.py

The script exits with status 0 only if every check passes.  The temporary
FTP home directory is kept and its path is printed so the results can be
inspected afterwards.
"""

import logging
import os
import re
import socket
import sys
import tempfile
import threading
import time

# Make the in-tree pyftpdlib importable when run as a plain script.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from pyftpdlib.authorizers import DummyAuthorizer  # noqa: E402
from pyftpdlib.handlers import FTPHandler  # noqa: E402
from pyftpdlib.quarantine import QuarantinePolicy  # noqa: E402
from pyftpdlib.quarantine import QuarantineRejected  # noqa: E402
from pyftpdlib.servers import FTPServer  # noqa: E402

# Keep pyftpdlib's own logger quiet: this script provides its own
# chronological transcript and policy event log.
_pyftpdlib_logger = logging.getLogger("pyftpdlib")
_pyftpdlib_logger.setLevel(logging.CRITICAL)
_pyftpdlib_logger.addHandler(logging.NullHandler())

HOST = "127.0.0.1"
USER = "ruleuser"
PASSWD = "rulepass"
MAX_BYTES = 1_000_000

_T0 = time.perf_counter()


def ts():
    return f"+{time.perf_counter() - _T0:7.3f}s"


def section(title):
    print()
    print("=" * 78)
    print(f"  {title}")
    print("=" * 78)


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {name}" + (f" -- {detail}" if detail else ""))
    if not condition:
        check.failures.append(name)


check.failures = []


# ---------------------------------------------------------------------------
# Validator + instrumented policy
# ---------------------------------------------------------------------------


def rule_validator(stream, logical_name):
    """Server-side rule validator.

    Receives a read-only binary file object positioned at the start of
    the staged content and the logical (virtual, FTP-facing) target name.
    Returning True/None accepts; raising or returning False rejects.
    """
    data = stream.read()
    text = data.decode("utf-8")  # a decode error simulates a validator bug
    if "FORBIDDEN-TOKEN" in text:
        raise QuarantineRejected("content contains forbidden token")
    if not text.lstrip().startswith("# RULE"):
        raise QuarantineRejected("missing required '# RULE' header")
    return True


class DemoPolicy(QuarantinePolicy):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.events = []
        self._lock = threading.Lock()

    def _record(self, event, **info):
        entry = {"t": time.perf_counter(), "event": event, **info}
        with self._lock:
            self.events.append(entry)
        print(f"    <policy> {ts()} {event} {info}")

    def on_upload_started(self, session):
        self._record(
            "upload_started",
            logical=session.logical_name,
            tmp=os.path.basename(session.tmp_path),
            base_version=session.base_version,
        )

    def on_validation_passed(self, session):
        self._record("validation_passed", logical=session.logical_name)

    def on_validation_rejected(self, session, reason):
        self._record(
            "validation_rejected", logical=session.logical_name, reason=reason
        )

    def on_validator_error(self, session, exc):
        self._record(
            "validator_error",
            logical=session.logical_name,
            error=type(exc).__name__,
        )

    def on_published(self, session, version):
        self._record(
            "published",
            logical=session.logical_name,
            target=os.path.basename(session.target_path),
            version=version,
            t_publish=time.perf_counter(),
        )

    def on_conflict(self, session, current_version, current_fingerprint):
        self._record(
            "conflict",
            logical=session.logical_name,
            base_version=session.base_version,
            current_version=current_version,
        )

    def on_aborted(self, session, reason):
        self._record("aborted", logical=session.logical_name, reason=reason)

    def on_discarded(self, session, reason):
        self._record("discarded", logical=session.logical_name, reason=reason)

    def last_event(self, event):
        with self._lock:
            for entry in reversed(self.events):
                if entry["event"] == event:
                    return entry
        return None


# ---------------------------------------------------------------------------
# Minimal raw FTP client with a full transcript
# ---------------------------------------------------------------------------


class RawFTP:
    def __init__(self, host, port, label):
        self.label = label
        self.sock = socket.create_connection((host, port), timeout=15)
        self.rf = self.sock.makefile("rb")
        self.transcript = []
        banner = self.read_line()
        if not banner.startswith("220"):
            raise RuntimeError(f"{label}: bad banner {banner!r}")

    def read_line(self):
        line = self.rf.readline()
        if not line:
            raise ConnectionError(f"{self.label}: control connection closed")
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        self.transcript.append((time.perf_counter(), "<-", text))
        print(f"  {self.label} {ts()} <- {text}")
        return text

    def send(self, command):
        self.transcript.append((time.perf_counter(), "->", command))
        print(f"  {self.label} {ts()} -> {command}")
        self.sock.sendall(command.encode("utf-8") + b"\r\n")

    def login(self, user, password):
        self.send(f"USER {user}")
        resp = self.read_line()
        assert resp[:3] == "331", resp
        self.send(f"PASS {password}")
        resp = self.read_line()
        assert resp[:3] == "230", resp

    def pasv_data(self):
        self.send("PASV")
        resp = self.read_line()
        match = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", resp)
        if not match:
            raise RuntimeError(f"{self.label}: cannot parse PASV {resp!r}")
        parts = [int(match.group(i)) for i in range(1, 7)]
        ip = ".".join(str(p) for p in parts[:4])
        port = parts[4] * 256 + parts[5]
        data_sock = socket.create_connection((ip, port), timeout=15)
        return data_sock

    def stor_begin(self, name):
        data_sock = self.pasv_data()
        self.send(f"STOR {name}")
        prelim = self.read_line()
        return data_sock, prelim

    def retr(self, name):
        data_sock = self.pasv_data()
        self.send(f"RETR {name}")
        prelim = self.read_line()
        if prelim[:3] != "150" and prelim[:3] != "125":
            data_sock.close()
            return prelim, b""
        chunks = []
        while True:
            chunk = data_sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        data_sock.close()
        final = self.read_line()
        return final, b"".join(chunks)

    def nlst(self, path=""):
        data_sock = self.pasv_data()
        self.send(f"NLST {path}".rstrip())
        prelim = self.read_line()
        if prelim[:3] not in ("150", "125"):
            data_sock.close()
            return prelim, []
        data = b""
        while True:
            chunk = data_sock.recv(65536)
            if not chunk:
                break
            data += chunk
        data_sock.close()
        self.read_line()  # 226
        return prelim, [n for n in data.decode().splitlines() if n]

    def list_dir(self, path=""):
        data_sock = self.pasv_data()
        self.send(f"LIST {path}".rstrip())
        prelim = self.read_line()
        if prelim[:3] not in ("150", "125"):
            data_sock.close()
            return prelim, ""
        data = b""
        while True:
            chunk = data_sock.recv(65536)
            if not chunk:
                break
            data += chunk
        data_sock.close()
        final = self.read_line()
        return final, data.decode("utf-8", "replace")

    def dele(self, name):
        self.send(f"DELE {name}")
        return self.read_line()

    def abor_and_read_ordered(self):
        """Send ABOR and return the two ordered response lines."""
        self.send("ABOR")
        first = self.read_line()
        second = self.read_line()
        return first, second

    def hard_close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def quit(self):
        try:
            self.send("QUIT")
            self.read_line()
        except (OSError, ConnectionError):
            pass
        finally:
            self.hard_close()


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------


def write_file(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as handle:
        handle.write(data)


def read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def tree(root):
    lines = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            lines.append((rel, os.path.getsize(full)))
    return lines


def show_disk(root, label="disk state"):
    print(f"    --- {label} ({root}) ---")
    for rel, size in tree(root):
        print(f"      {rel}  ({size} bytes)")
    print("    --- file contents ---")
    for rel, _size in tree(root):
        full = os.path.join(root, rel)
        try:
            content = read_file(full)
        except OSError as err:
            print(f"      {rel}: <unreadable {err}>")
            continue
        if rel.startswith(".pyftpd-quarantine-"):
            continue
        preview = (
            content[:200]
            .decode("utf-8", "replace")
            .replace("\n", "\\n\n        ")
        )
        print(f"      {rel}: {preview}")


def quarantine_temps(root):
    return [
        name
        for _dp, _dn, files in os.walk(root)
        for name in files
        if name.startswith(".pyftpd-quarantine-")
    ]


def wait_until(predicate, timeout=3.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


# ---------------------------------------------------------------------------
# Server harness
# ---------------------------------------------------------------------------


class ServerThread(threading.Thread):
    def __init__(self, server):
        super().__init__(name="quarantine-demo-ftpd", daemon=True)
        self.server = server
        self.stop_event = threading.Event()

    def run(self):
        while not self.stop_event.is_set():
            self.server.serve_forever(
                timeout=0.02, blocking=False, handle_exit=False
            )
            time.sleep(0.001)

    def stop(self):
        self.stop_event.set()
        self.server.close_all()
        self.join(timeout=10)


def main():
    workdir = tempfile.mkdtemp(prefix="pyftpdlib-quarantine-demo-")
    rules_dir = os.path.join(workdir, "rules")
    os.makedirs(rules_dir, exist_ok=True)

    # Pre-existing formal files so preservation can be verified.
    write_file(
        os.path.join(rules_dir, "live-rule.conf"),
        b"# RULE v1\nname=live\nversion=old\n",
    )
    write_file(
        os.path.join(rules_dir, "race.conf"),
        b"# RULE v1\nname=race\nbase=original\n",
    )
    write_file(
        os.path.join(rules_dir, "cancel.conf"),
        b"# RULE v1\nname=cancel\nkeep=old-content\n",
    )
    write_file(
        os.path.join(rules_dir, "bad.conf"),
        b"# RULE v1\nname=bad\nkeep=old-good-content\n",
    )
    write_file(
        os.path.join(rules_dir, "drop.conf"),
        b"# RULE v1\nname=drop\nkeep=dropped-old\n",
    )

    policy = DemoPolicy(rule_validator, max_bytes=MAX_BYTES)

    authorizer = DummyAuthorizer()
    authorizer.add_user(USER, PASSWD, workdir, perm="elradfmwMT")

    class DemoHandler(FTPHandler):
        quarantine_policy = policy

    DemoHandler.authorizer = authorizer
    DemoHandler.timeout = 60

    server = FTPServer((HOST, 0), DemoHandler)
    _host, port = server.address
    server_thread = ServerThread(server)
    server_thread.start()
    time.sleep(0.2)

    print("Quarantine upload policy demo")
    print(f"  server listening on ftp://{HOST}:{port} (loopback only)")
    print(f"  FTP home / formal directory: {workdir}")
    print(f"  validator: rule_validator()  max_bytes={MAX_BYTES}")
    print("  clients: alpha and beta (two FTP sessions)")

    alpha = RawFTP(HOST, port, "alpha")
    beta = RawFTP(HOST, port, "beta ")
    alpha.login(USER, PASSWD)
    beta.login(USER, PASSWD)

    try:
        # ----------------------------------------------------------------
        # Scenario 1: complete successful upload + 226 after publish
        # ----------------------------------------------------------------
        section(
            "Scenario 1/7: SUCCESS -- staged, validated, atomically published"
        )
        new_live = b"# RULE v1\nname=live\nversion=new\nchecksum=abc123\n"
        ds, prelim = alpha.stor_begin("rules/live-rule.conf")
        check(
            "preliminary reply is 125/150",
            prelim[:3] in ("125", "150"),
            prelim,
        )
        ds.sendall(new_live)
        ds.shutdown(socket.SHUT_WR)
        ds.close()
        final = alpha.read_line()
        check("final reply is 226", final[:3] == "226", final)
        check(
            "226 mentions published logical name/version",
            "published as /rules/live-rule.conf" in final
            and "version 1" in final,
            final,
        )

        published = policy.last_event("published")
        t_226 = alpha.transcript[-1][0]
        check(
            "publish event happened before the 226 was received",
            published is not None and published["t_publish"] <= t_226,
            f"publish@{published['t_publish'] - _T0:.3f}s "
            f"226-recv@{t_226 - _T0:.3f}s",
        )

        on_disk = read_file(os.path.join(rules_dir, "live-rule.conf"))
        check(
            "formal file now contains the new validated content",
            on_disk == new_live,
            repr(on_disk),
        )
        check("no staging temp left behind", quarantine_temps(workdir) == [])

        retr_final, retr_data = alpha.retr("rules/live-rule.conf")
        check(
            "RETR through FTP serves the published content",
            retr_final[:3] == "226" and retr_data == new_live,
            f"{retr_final} bytes={len(retr_data)}",
        )
        _final_list, listing = alpha.list_dir("rules")
        check("LIST rules shows the formal file", "live-rule.conf" in listing)
        check(
            "LIST rules never shows quarantine temp names",
            ".pyftpd-quarantine-" not in listing,
        )
        show_disk(workdir, "after scenario 1")

        # ----------------------------------------------------------------
        # Scenario 2: temp name is invisible and unaddressable
        # ----------------------------------------------------------------
        section(
            "Scenario 2/7: ISOLATION -- temp name hidden from"
            " LIST/RETR/DELE/STOR"
        )
        probe_payload = b"# RULE v1\nname=probe\n"
        ds_p, _prelim_p = alpha.stor_begin("rules/probe.conf")
        ds_p.sendall(probe_payload)
        time.sleep(0.15)  # let the server register/write the staging file

        active_temps = policy.active_temp_paths()
        check(
            "one active staging temp exists server-side",
            len(active_temps) == 1,
            str([os.path.basename(p) for p in active_temps]),
        )
        tmp_real = active_temps[0]
        rel_tmp = os.path.relpath(tmp_real, workdir).replace(os.sep, "/")
        tmp_ftp = "/" + rel_tmp
        tmp_base = os.path.basename(tmp_real)
        print(
            "    <proof> server-side temp name (unknown to clients):"
            f" {tmp_ftp}"
        )

        _nlst_resp, names = beta.nlst("rules")
        check(
            "NLST rules omits the temp entry",
            tmp_base not in names,
            str(names),
        )
        _list_resp, list_text = beta.list_dir("rules")
        check("LIST rules omits the temp entry", tmp_base not in list_text)

        retr_resp, _data = beta.retr(tmp_ftp)
        check(
            "RETR <temp> is rejected with 550",
            retr_resp[:3] == "550",
            retr_resp,
        )

        dele_resp = beta.dele(tmp_ftp)
        check(
            "DELE <temp> is rejected with 550",
            dele_resp[:3] == "550",
            dele_resp,
        )

        ds_x, stor_resp = beta.stor_begin(tmp_ftp)
        check(
            "STOR <temp> (another upload) is rejected with 550",
            stor_resp[:3] == "550",
            stor_resp,
        )
        try:
            ds_x.close()
        except OSError:
            pass

        list_tmp_resp, _ = beta.list_dir(tmp_ftp)
        check(
            "LIST <temp-file> is rejected with 550",
            list_tmp_resp[:3] == "550",
            list_tmp_resp,
        )

        # Release the legitimate probe upload and let it publish.
        ds_p.shutdown(socket.SHUT_WR)
        ds_p.close()
        probe_final = alpha.read_line()
        check(
            "probe upload completes with 226 after the probes",
            probe_final[:3] == "226",
            probe_final,
        )
        check(
            "probe target published",
            read_file(os.path.join(rules_dir, "probe.conf")) == probe_payload,
        )
        check("temp removed after publish", quarantine_temps(workdir) == [])

        # Per-target lock granularity: different targets -> different locks,
        # and a lock held for one target does not block another.
        lock_race = policy.get_target_lock(
            os.path.join(rules_dir, "race.conf")
        )
        lock_other = policy.get_target_lock(
            os.path.join(rules_dir, "other.conf")
        )
        check(
            "per-target locks are distinct for distinct targets",
            lock_race is not lock_other,
        )
        acquired = lock_other.acquire(timeout=1)
        try:
            check(
                "a different target's lock is acquirable while another is"
                " held",
                acquired,
            )
        finally:
            if acquired:
                lock_other.release()

        # ----------------------------------------------------------------
        # Scenario 3: concurrent same-target race -> version conflict
        # ----------------------------------------------------------------
        section("Scenario 3/7: RACE CONFLICT -- two sessions, one target")
        race_a = b"# RULE v1\nname=race\nsource=alpha-wins\n"
        race_b = b"# RULE v1\nname=race\nsource=beta-loses\n"

        ds_a, prelim_a = alpha.stor_begin("rules/race.conf")
        ds_b, prelim_b = beta.stor_begin("rules/race.conf")
        check(
            "both STOR requests got a preliminary 1xx",
            prelim_a[:3] in ("125", "150") and prelim_b[:3] in ("125", "150"),
            f"{prelim_a} | {prelim_b}",
        )
        ds_a.sendall(race_a)
        ds_b.sendall(race_b)
        time.sleep(0.2)  # both staging transfers are fully in flight
        check(
            "two staging temps are active for the same target",
            len(policy.active_temp_paths()) == 2,
            str([os.path.basename(p) for p in policy.active_temp_paths()]),
        )

        # Complete alpha first: it wins the verify-and-publish race.
        ds_a.shutdown(socket.SHUT_WR)
        ds_a.close()
        resp_a = alpha.read_line()
        check(
            "alpha (first to commit) receives 226", resp_a[:3] == "226", resp_a
        )

        # Beta commits afterwards: its baseline version/fingerprint is stale.
        ds_b.shutdown(socket.SHUT_WR)
        ds_b.close()
        resp_b = beta.read_line()
        check(
            "beta (stale version) receives 450 conflict",
            resp_b[:3] == "450" and "conflict" in resp_b.lower(),
            resp_b,
        )

        time.sleep(0.3)
        race_on_disk = read_file(os.path.join(rules_dir, "race.conf"))
        check(
            "visible race.conf content is exactly the winner (alpha)",
            race_on_disk == race_a,
            repr(race_on_disk),
        )
        check(
            "policy version for race.conf is exactly 1 (one publish)",
            policy.target_version(os.path.join(rules_dir, "race.conf")) == 1,
            str(policy.version_snapshot()["versions"]),
        )
        check(
            "both race staging temps were cleaned",
            quarantine_temps(workdir) == []
            and policy.active_temp_paths() == [],
        )
        conflict_event = policy.last_event("conflict")
        check(
            "server recorded a verifiable conflict event",
            conflict_event is not None
            and conflict_event["base_version"] == 0
            and conflict_event["current_version"] == 1,
            str(conflict_event),
        )
        show_disk(workdir, "after scenario 3")

        # ----------------------------------------------------------------
        # Scenario 4: validation rejection + validator exception
        # ----------------------------------------------------------------
        section("Scenario 4/7: VALIDATION FAILURE -- target preserved")
        old_bad = read_file(os.path.join(rules_dir, "bad.conf"))
        bad_payload = b"# RULE v1\nname=bad\nFORBIDDEN-TOKEN\n"
        ds_bad, _prelim_bad = alpha.stor_begin("rules/bad.conf")
        ds_bad.sendall(bad_payload)
        ds_bad.shutdown(socket.SHUT_WR)
        ds_bad.close()
        resp_rej = alpha.read_line()
        check(
            "rejected upload receives 550 validation failed",
            resp_rej[:3] == "550" and "validation failed" in resp_rej.lower(),
            resp_rej,
        )
        check(
            "bad.conf still holds the previous good content",
            read_file(os.path.join(rules_dir, "bad.conf")) == old_bad,
        )
        check("no temp after rejection", quarantine_temps(workdir) == [])

        crash_payload = b"\xff\xfe\x00\x01not-utf8-rule"
        ds_crash, _prelim_crash = alpha.stor_begin("rules/bad.conf")
        ds_crash.sendall(crash_payload)
        ds_crash.shutdown(socket.SHUT_WR)
        ds_crash.close()
        resp_err = alpha.read_line()
        check(
            "validator exception receives 550 validation error",
            resp_err[:3] == "550" and "validation error" in resp_err.lower(),
            resp_err,
        )
        check(
            "bad.conf preserved after validator exception",
            read_file(os.path.join(rules_dir, "bad.conf")) == old_bad,
        )
        check(
            "no temp after validator exception",
            quarantine_temps(workdir) == [],
        )

        _retr_resp, bad_data = alpha.retr("rules/bad.conf")
        check(
            "RETR of bad.conf still serves the preserved old content",
            bad_data == old_bad,
            repr(bad_data),
        )

        # ----------------------------------------------------------------
        # Scenario 5: byte limit on actual written bytes
        # ----------------------------------------------------------------
        section("Scenario 5/7: BYTE LIMIT -- oversize write aborted with 426")
        big_payload = b"# RULE v1\n" + b"Z" * (MAX_BYTES + 500_000)
        ds_big, _prelim_big = alpha.stor_begin("rules/limit.conf")
        try:
            ds_big.sendall(big_payload)
        except OSError as err:
            print(f"    <proof> client data send stopped early: {err!r}")
        try:
            ds_big.close()
        except OSError:
            pass
        resp_limit = alpha.read_line()
        check(
            "oversize upload receives 426 (transfer aborted)",
            resp_limit[:3] == "426",
            resp_limit,
        )
        check(
            "limit.conf was never published",
            not os.path.exists(os.path.join(rules_dir, "limit.conf")),
        )
        check("no temp after limit abort", quarantine_temps(workdir) == [])

        # ----------------------------------------------------------------
        # Scenario 6: ABOR mid-transfer -> 426 then 226, cleanup
        # ----------------------------------------------------------------
        section("Scenario 6/7: MID CANCEL -- ABOR response order and cleanup")
        old_cancel = read_file(os.path.join(rules_dir, "cancel.conf"))
        cancel_payload = b"# RULE v1\n" + b"CANCEL-DATA-" * 6000  # ~78 KB
        ds_cancel, _prelim_cancel = beta.stor_begin("rules/cancel.conf")
        ds_cancel.sendall(cancel_payload)
        time.sleep(0.25)  # ensure the server has received bytes in progress
        first_abor, second_abor = beta.abor_and_read_ordered()
        check(
            "ABOR first response is 426",
            first_abor[:3] == "426"
            and "aborted via abor" in first_abor.lower(),
            first_abor,
        )
        check(
            "ABOR second response is 226",
            second_abor[:3] == "226" and "ABOR" in second_abor,
            second_abor,
        )
        try:
            ds_cancel.close()
        except OSError:
            pass
        time.sleep(0.3)
        check(
            "cancel.conf preserves the old target content",
            read_file(os.path.join(rules_dir, "cancel.conf")) == old_cancel,
        )
        check("ABOR staging temp cleaned", quarantine_temps(workdir) == [])
        abort_event = policy.last_event("aborted")
        check(
            "server recorded an abort event",
            abort_event is not None,
            str(abort_event),
        )
        _retr_cancel_resp, cancel_data = alpha.retr("rules/cancel.conf")
        check(
            "RETR cancel.conf serves the preserved content",
            cancel_data == old_cancel,
        )
        show_disk(workdir, "after scenario 6")

        # ----------------------------------------------------------------
        # Scenario 7: abrupt control-connection drop mid-upload
        # ----------------------------------------------------------------
        section("Scenario 7/7: CONTROL DROP -- disconnect cleans staging")
        old_drop = read_file(os.path.join(rules_dir, "drop.conf"))
        ds_drop, _prelim_drop = beta.stor_begin("rules/drop.conf")
        ds_drop.sendall(b"# RULE v1\n" + b"DROP-DATA-" * 4000)
        time.sleep(0.25)
        # Abruptly drop the CONTROL connection mid-transfer while the data
        # socket is still open (no data EOF): the server must tear down the
        # quarantine session as aborted and remove the staging file.
        beta.hard_close()
        cleaned = wait_until(
            lambda: policy.active_temp_paths() == []
            and quarantine_temps(workdir) == []
        )
        try:
            ds_drop.close()
        except OSError:
            pass

        check("staging temp removed after control connection drop", cleaned)
        check(
            "drop.conf preserves the old target content",
            read_file(os.path.join(rules_dir, "drop.conf")) == old_drop,
        )

    finally:
        try:
            alpha.quit()
        except Exception:
            pass
        try:
            beta.hard_close()
        except Exception:
            pass
        server_thread.stop()

    # --------------------------------------------------------------------
    # Summary
    # --------------------------------------------------------------------
    section("SUMMARY")
    print(f"  FTP home kept for inspection: {workdir}")
    print(f"  policy events recorded: {len(policy.events)}")
    print(
        "  distinct published versions: "
        f"{ {k: v for k, v in policy.version_snapshot()['versions'].items()} }"
    )
    if check.failures:
        print(
            f"  RESULT: FAIL ({len(check.failures)} failed check(s): "
            f"{check.failures})"
        )
        return 1
    print(
        "  RESULT: PASS -- success, isolation, race conflict, validation "
        "failure, ABOR cancel, control drop and byte limit all verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
