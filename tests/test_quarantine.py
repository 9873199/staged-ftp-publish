# Copyright (C) 2026 Giampaolo Rodola' <g.rodola@gmail.com>.
# Use of this source code is governed by MIT license that can be
# found in the LICENSE file.

"""Tests for the optional quarantine (staging) upload policy."""

import ftplib
import io
import os
import re
import shutil
import socket
import tempfile
import time

import pytest

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.quarantine import QuarantinePolicy
from pyftpdlib.quarantine import QuarantineRejected

from . import GLOBAL_TIMEOUT
from . import PASSWD
from . import USER
from . import FtpdThreadWrapper
from . import PyftpdlibTestCase
from . import close_client


def accepting_validator(stream, logical_name):
    stream.read()
    return True


def count_quarantine_temps(root):
    return [
        name
        for _dirpath, _dirnames, filenames in os.walk(root)
        for name in filenames
        if name.startswith(".pyftpd-quarantine-")
    ]


def wait_for(predicate, timeout=GLOBAL_TIMEOUT, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class RecordingPolicy(QuarantinePolicy):
    def __init__(self, validator=accepting_validator, **kwargs):
        super().__init__(validator, **kwargs)
        self.events = []

    def _record(self, event, **info):
        self.events.append((event, info))

    def on_published(self, session, version):
        self._record(
            "published", logical=session.logical_name, version=version
        )

    def on_conflict(self, session, current_version, fingerprint):
        self._record(
            "conflict",
            base_version=session.base_version,
            current_version=current_version,
        )

    def on_validation_rejected(self, session, reason):
        self._record("rejected", reason=reason)

    def on_validator_error(self, session, exc):
        self._record("validator_error", error=type(exc).__name__)

    def on_aborted(self, session, reason):
        self._record("aborted", reason=reason)

    def event_names(self):
        return [name for name, _info in self.events]


class TestQuarantineUpload(PyftpdlibTestCase):
    def setUp(self):
        super().setUp()
        self.home = tempfile.mkdtemp(prefix="pyftpd-quar-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self._clients = []
        self._wrappers = []

    def tearDown(self):
        for client in self._clients:
            close_client(client)
        for wrapper in self._wrappers:
            wrapper.stop()
        super().tearDown()

    def launch(self, policy="default", *, server_level=False):
        """Start a threaded FTP server with a quarantine policy.

        Returns ``(wrapper, HandlerClass)``.  Use :meth:`client` to open
        logged-in ftplib sessions against it.
        """
        if policy == "default":
            policy = RecordingPolicy()
        authorizer = DummyAuthorizer()
        authorizer.add_user(USER, PASSWD, self.home, perm="elradfmwMT")

        received = []
        incomplete = []

        class Handler(FTPHandler):
            quarantine_policy = policy

            def on_file_received(self, file):
                received.append(file)

            def on_incomplete_file_received(self, file):
                incomplete.append(file)

        Handler.authorizer = authorizer
        Handler.auth_failed_timeout = 0.001
        Handler.dtp_handler.ac_in_buffer_size = 4096
        Handler.dtp_handler.ac_out_buffer_size = 4096

        wrapper = FtpdThreadWrapper()
        # The wrapper built its server with the base FTPHandler; swap in
        # our policy-aware subclass before the thread starts.
        wrapper.server.handler = Handler
        if server_level:
            # Exercise the server.quarantine_policy fallback and leave the
            # handler class attribute unset.
            Handler.quarantine_policy = None
            wrapper.server.quarantine_policy = policy
        self._wrappers.append(wrapper)
        wrapper.start()
        return wrapper, Handler, received, incomplete, policy

    def client(self, wrapper):
        ftp = ftplib.FTP(timeout=GLOBAL_TIMEOUT)
        ftp.connect(wrapper.host, wrapper.port)
        ftp.login(USER, PASSWD)
        self._clients.append(ftp)
        return ftp

    def path(self, name):
        return os.path.join(self.home, name)

    # -- happy path -----------------------------------------------------

    def test_success_publishes_and_callback_gets_target_path(self):
        wrapper, _Handler, received, incomplete, policy = self.launch()
        client = self.client(wrapper)
        payload = b"# RULE v1\nname=ok\n" * 100
        resp = client.storbinary("STOR rule.txt", io.BytesIO(payload))
        assert resp.startswith("226"), resp
        assert "version 1" in resp

        target = self.path("rule.txt")
        assert open(target, "rb").read() == payload
        assert received == [target]  # logical target, never the temp name
        assert incomplete == []
        assert count_quarantine_temps(self.home) == []
        assert policy.active_temp_paths() == []
        assert policy.target_version(target) == 1
        assert "published" in policy.event_names()

    def test_policy_none_keeps_legacy_direct_behavior(self):
        wrapper, _Handler, received, _incomplete, policy = self.launch(None)
        assert policy is None
        client = self.client(wrapper)
        payload = b"legacy-direct-write\n"
        resp = client.storbinary("STOR legacy.txt", io.BytesIO(payload))
        assert resp.startswith("226"), resp
        assert open(self.path("legacy.txt"), "rb").read() == payload
        # Legacy callback receives the opened file path (the target itself).
        assert received == [self.path("legacy.txt")]

    def test_server_level_policy_attribute_is_used(self):
        policy = RecordingPolicy()
        wrapper, _Handler, _received, _incomplete, _policy = self.launch(
            policy, server_level=True
        )
        client = self.client(wrapper)
        resp = client.storbinary("STOR server-level.txt", io.BytesIO(b"ok\n"))
        assert resp.startswith("226"), resp
        assert open(self.path("server-level.txt"), "rb").read() == b"ok\n"
        assert policy.target_version(self.path("server-level.txt")) == 1

    # -- validation failures --------------------------------------------

    def test_validator_rejection_preserves_existing_target(self):
        old = b"# RULE v1\nkeep=original\n"
        with open(self.path("keep.txt"), "wb") as f:
            f.write(old)

        def reject(stream, logical_name):
            raise QuarantineRejected("nope")

        policy = RecordingPolicy(reject)
        wrapper, _H, received, _incomplete, _p = self.launch(policy)
        client = self.client(wrapper)
        with pytest.raises(ftplib.error_perm) as excinfo:
            client.storbinary("STOR keep.txt", io.BytesIO(b"BAD CONTENT"))
        resp = excinfo.value.args[0]
        assert resp[:3] == "550"
        assert "validation failed" in resp.lower()

        assert open(self.path("keep.txt"), "rb").read() == old
        assert count_quarantine_temps(self.home) == []
        assert policy.active_temp_paths() == []
        assert received == []
        assert "rejected" in policy.event_names()

    def test_validator_returning_false_rejects(self):
        policy = RecordingPolicy(lambda s, n: False)
        wrapper, _H, _r, _i, _p = self.launch(policy)
        client = self.client(wrapper)
        with pytest.raises(ftplib.error_perm) as excinfo:
            client.storbinary("STOR false.txt", io.BytesIO(b"data"))
        assert excinfo.value.args[0][:3] == "550"
        assert not os.path.exists(self.path("false.txt"))
        assert count_quarantine_temps(self.home) == []

    def test_validator_exception_is_contained_and_cleaned(self):
        def boom(stream, logical_name):
            raise RuntimeError("validator exploded")

        policy = RecordingPolicy(boom)
        wrapper, _H, received, _i, _p = self.launch(policy)
        client = self.client(wrapper)
        with pytest.raises(ftplib.error_perm) as excinfo:
            client.storbinary("STOR boom.txt", io.BytesIO(b"data"))
        resp = excinfo.value.args[0]
        assert resp[:3] == "550"
        assert "validation error" in resp.lower()
        assert not os.path.exists(self.path("boom.txt"))
        assert count_quarantine_temps(self.home) == []
        assert policy.active_temp_paths() == []
        assert received == []
        assert "validator_error" in policy.event_names()

    # -- append / resume rejection -------------------------------------

    def test_appe_and_nonzero_rest_are_rejected(self):
        wrapper, _H, _r, _i, _policy = self.launch()
        client = self.client(wrapper)
        client.storbinary("STOR base.txt", io.BytesIO(b"base\n"))

        with pytest.raises(ftplib.error_perm) as excinfo:
            client.sendcmd("APPE base.txt")
        assert excinfo.value.args[0][:3] == "550"
        assert "APPE" in excinfo.value.args[0]

        with pytest.raises(ftplib.error_perm) as excinfo:
            client.sendcmd("REST 10")
        assert excinfo.value.args[0][:3] == "550"
        assert "REST" in excinfo.value.args[0]

        # REST 0 is harmless and a normal STOR still works afterwards.
        assert client.sendcmd("REST 0").startswith("350")
        resp = client.storbinary("STOR after-rest.txt", io.BytesIO(b"ok\n"))
        assert resp.startswith("226"), resp
        assert open(self.path("base.txt"), "rb").read() == b"base\n"

    # -- concurrency / conflict ----------------------------------------

    def test_concurrent_same_target_version_conflict(self):
        race = self.path("race.txt")
        with open(race, "wb") as f:
            f.write(b"base-version\n")

        wrapper, _H, _r, _i, policy = self.launch()
        c1 = self.client(wrapper)
        c2 = self.client(wrapper)

        conn1 = c1.transfercmd("STOR race.txt")
        conn2 = c2.transfercmd("STOR race.txt")
        winner = b"# RULE v1\nsource=winner\n" * 50
        loser = b"# RULE v1\nsource=loser\n" * 50
        conn1.sendall(winner)
        conn2.sendall(loser)
        time.sleep(0.2)
        assert len(policy.active_temp_paths()) == 2

        conn1.close()
        resp1 = c1.voidresp()
        assert resp1[:3] == "226", resp1

        conn2.close()
        with pytest.raises(ftplib.error_temp) as excinfo:
            c2.voidresp()
        conflict_resp = excinfo.value.args[0]
        assert conflict_resp[:3] == "450"
        assert "conflict" in conflict_resp.lower()

        assert open(race, "rb").read() == winner
        assert policy.target_version(race) == 1
        assert count_quarantine_temps(self.home) == []
        assert policy.active_temp_paths() == []
        assert "conflict" in policy.event_names()
        conflict = next(
            info for event, info in policy.events if event == "conflict"
        )
        assert conflict["base_version"] == 0
        assert conflict["current_version"] == 1

    def test_per_target_locks_are_independent(self):
        policy = QuarantinePolicy()
        lock_a = policy.get_target_lock(self.path("a.txt"))
        lock_b = policy.get_target_lock(self.path("b.txt"))
        assert lock_a is not lock_b
        assert lock_a.acquire(timeout=1)
        try:
            assert lock_b.acquire(timeout=1)
        finally:
            lock_b.release()
            lock_a.release()

    # -- temp name protection ------------------------------------------

    def test_temp_names_hidden_and_not_addressable(self):
        wrapper, _H, _r, _i, policy = self.launch()
        uploader = self.client(wrapper)
        prober = self.client(wrapper)

        conn = uploader.transfercmd("STOR secret.txt")
        conn.sendall(b"# RULE v1\nsecret in flight\n")
        assert wait_for(lambda: len(policy.active_temp_paths()) == 1)
        tmp_real = next(iter(policy.active_temp_paths()))
        tmp_base = os.path.basename(tmp_real)
        tmp_ftp = "/" + os.path.relpath(tmp_real, self.home).replace(
            os.sep, "/"
        )

        names = prober.nlst()
        assert tmp_base not in names

        listed = []
        prober.retrlines("LIST", listed.append)
        assert not any(tmp_base in line for line in listed)

        with pytest.raises(ftplib.error_perm):
            prober.retrbinary("RETR " + tmp_ftp, lambda _chunk: None)
        with pytest.raises(ftplib.error_perm):
            prober.delete(tmp_ftp)
        with pytest.raises(ftplib.error_perm):
            prober.storbinary("STOR " + tmp_ftp, io.BytesIO(b"x"))
        with pytest.raises(ftplib.error_perm):
            prober.sendcmd("LIST " + tmp_ftp)

        conn.close()
        resp = uploader.voidresp()
        assert resp[:3] == "226", resp
        assert (
            open(self.path("secret.txt"), "rb").read()
            == b"# RULE v1\nsecret in flight\n"
        )
        assert count_quarantine_temps(self.home) == []

    # -- cancellation / disconnect -------------------------------------

    def test_abor_during_transfer_returns_426_then_226_and_cleans(self):
        old = b"# RULE v1\nkeep=abor\n"
        with open(self.path("abor.txt"), "wb") as f:
            f.write(old)

        wrapper, _H, received, incomplete, policy = self.launch()
        client = self.client(wrapper)
        client.voidcmd("TYPE I")
        conn = client.transfercmd("STOR abor.txt")
        conn.sendall(b"abort-me-" * 20000)  # ~160 KB
        time.sleep(0.3)

        client.putcmd("ABOR")
        assert client.getline()[:3] == "426"
        assert client.voidresp()[:3] == "226"
        conn.close()

        assert open(self.path("abor.txt"), "rb").read() == old
        assert count_quarantine_temps(self.home) == []
        assert wait_for(lambda: policy.active_temp_paths() == [])
        assert received == []
        assert len(incomplete) == 1  # the staging temp path is reported
        assert "aborted" in policy.event_names()

    def test_control_connection_drop_cleans_temp(self):
        old = b"# RULE v1\nkeep=drop\n"
        with open(self.path("drop.txt"), "wb") as f:
            f.write(old)

        wrapper, _H, _r, _i, policy = self.launch()
        client = self.client(wrapper)
        conn = client.transfercmd("STOR drop.txt")
        conn.sendall(b"drop-me-" * 2000)  # ~14 KB, never EOF'd
        time.sleep(0.3)

        client.sock.shutdown(socket.SHUT_RDWR)
        client.close()
        try:
            conn.close()
        except OSError:
            pass
        self._clients.remove(client)

        assert wait_for(
            lambda: policy.active_temp_paths() == []
            and count_quarantine_temps(self.home) == []
        )
        assert open(self.path("drop.txt"), "rb").read() == old

    # -- byte limit -----------------------------------------------------

    def test_max_bytes_limit_aborts_write(self):
        policy = RecordingPolicy(accepting_validator, max_bytes=4096)
        wrapper, _H, _r, _i, _p = self.launch(policy)
        client = self.client(wrapper)
        client.voidcmd("TYPE I")
        conn = client.transfercmd("STOR big.txt")
        try:
            conn.sendall(b"Z" * 20000)
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass

        with pytest.raises(ftplib.error_temp) as excinfo:
            client.voidresp()
        assert excinfo.value.args[0][:3] == "426"
        assert not os.path.exists(self.path("big.txt"))
        assert wait_for(lambda: policy.active_temp_paths() == [])
        assert count_quarantine_temps(self.home) == []
        assert "aborted" in policy.event_names()

    # -- STOU -----------------------------------------------------------

    def test_stou_is_quarantined_and_published_under_unique_name(self):
        wrapper, _H, _r, _i, policy = self.launch()
        client = self.client(wrapper)
        pasv_host, pasv_port = client.makepasv()
        resp = client.sendcmd("STOU")
        match = re.search(r"FILE:\s*(\S+)", resp)
        assert match is not None, resp
        unique_name = match.group(1)

        conn = socket.create_connection(
            (pasv_host, pasv_port), timeout=GLOBAL_TIMEOUT
        )
        conn.sendall(b"# RULE v1\nstou-unique\n")
        conn.close()
        final = client.voidresp()
        assert final[:3] == "226", final

        buf = io.BytesIO()
        client.retrbinary("RETR " + unique_name, buf.write)
        assert buf.getvalue() == b"# RULE v1\nstou-unique\n"
        assert os.path.exists(os.path.join(self.home, unique_name))
        assert count_quarantine_temps(self.home) == []
        assert policy.target_version(os.path.join(self.home, unique_name)) == 1
