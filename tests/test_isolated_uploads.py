# Copyright (C) 2007 Giampaolo Rodola' <g.rodola@gmail.com>.
# Use of this source code is governed by MIT license that can be
# found in the LICENSE file.

import contextlib
import errno
import ftplib
import io
import os
import threading
import time

import pytest

from pyftpdlib.filesystems import AbstractedFS
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import ThreadedFTPServer

from . import GLOBAL_TIMEOUT
from . import HOME
from . import PASSWD
from . import USER
from . import FtpdThreadWrapper
from . import PyftpdlibTestCase
from . import close_client
from . import get_server_handler
from . import safe_rmpath

LOOPBACK = "127.0.0.1"
TEMP_PREFIX = ".pyftpdlib-upload-"


class _ThreadedFtpd(FtpdThreadWrapper):
    server_class = ThreadedFTPServer


def _make_handler(validator, *, max_size=None, received=None, incomplete=None):
    if received is None:
        received = []
    if incomplete is None:
        incomplete = []

    class Handler(FTPHandler):
        quarantine_uploads = True
        upload_validator = staticmethod(validator)
        max_upload_size = max_size

        def on_file_received(self, file):
            with open(file, "rb") as f:
                received.append((file, f.read()))

        def on_incomplete_file_received(self, file):
            incomplete.append(file)

    return Handler, received, incomplete


def _wait_for(predicate, timeout=GLOBAL_TIMEOUT):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


class FailingWriteFS(AbstractedFS):
    def mkstemp(self, *args, **kwargs):
        wrapped = super().mkstemp(*args, **kwargs)

        class BrokenFile:
            name = wrapped.name

            def write(self, data):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

            def __getattr__(self, name):
                return getattr(wrapped, name)

        return BrokenFile()


class IsolatedUploadsTestBase(PyftpdlibTestCase):
    def setUp(self):
        super().setUp()
        self.clients = []
        self.server = None
        self.filename = self.get_testfn()
        self.path = os.path.join(HOME, self.filename)

    def tearDown(self):
        for client in self.clients:
            try:
                close_client(client)
            except Exception:
                client.close()
        if self.server is not None:
            self.server.stop()
        for path in self.temp_files():
            safe_rmpath(path)
        super().tearDown()

    def start_server(
        self,
        validator,
        *,
        max_size=None,
        threaded=False,
        received=None,
        incomplete=None,
    ):
        handler, self.received, self.incomplete = _make_handler(
            validator,
            max_size=max_size,
            received=received,
            incomplete=incomplete,
        )
        base = _ThreadedFtpd if threaded else FtpdThreadWrapper

        class Wrapper(base):
            pass

        Wrapper.handler = handler
        self.server = Wrapper(addr=(LOOPBACK, 0))
        self.server.start()

    def connect(self):
        client = ftplib.FTP(timeout=GLOBAL_TIMEOUT)
        client.connect(self.server.host, self.server.port)
        client.login(USER, PASSWD)
        self.clients.append(client)
        return client

    def temp_files(self):
        return [
            os.path.join(HOME, name)
            for name in os.listdir(HOME)
            if name.startswith(TEMP_PREFIX)
        ]

    def write_target(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def read_target(self):
        with open(self.path, "rb") as f:
            return f.read()

    def assert_no_temp_files(self):
        assert self.temp_files() == []


class TestIsolatedUploads(IsolatedUploadsTestBase):
    def test_success_is_visible_only_after_226(self):
        started = threading.Event()
        release = threading.Event()
        observed = {}

        def validator(content, target):
            assert content.readable()
            assert not content.writable()
            observed["data"] = content.read()
            observed["target"] = target
            started.set()
            assert release.wait(GLOBAL_TIMEOUT)
            return True

        self.start_server(validator)
        self.write_target(b"old")
        client = self.connect()
        client.voidcmd("TYPE I")

        with contextlib.closing(
            client.transfercmd("STOR " + self.filename)
        ) as conn:
            conn.sendall(b"new")

        assert started.wait(GLOBAL_TIMEOUT)
        assert observed == {"data": b"new", "target": "/" + self.filename}
        assert self.read_target() == b"old"
        assert self.received == []
        assert len(self.temp_files()) == 1

        release.set()
        assert client.voidresp().startswith("226")
        assert self.read_target() == b"new"
        assert _wait_for(lambda: len(self.received) == 1)
        assert self.received[0] == (self.path, b"new")
        self.assert_no_temp_files()

    def test_validation_rejection_preserves_target(self):
        self.start_server(lambda content, target: False)
        self.write_target(b"old")
        client = self.connect()

        with pytest.raises(ftplib.error_perm, match="Upload rejected"):
            client.storbinary("STOR " + self.filename, io.BytesIO(b"new"))

        assert self.read_target() == b"old"
        assert self.received == []
        assert _wait_for(lambda: len(self.incomplete) == 1)
        self.assert_no_temp_files()

    def test_validation_exception_preserves_target(self):
        def validator(content, target):
            raise ValueError("invalid rule")

        self.start_server(validator)
        self.write_target(b"old")
        client = self.connect()

        with pytest.raises(ftplib.error_perm, match="Upload rejected"):
            client.storbinary("STOR " + self.filename, io.BytesIO(b"new"))

        assert self.read_target() == b"old"
        assert self.received == []
        self.assert_no_temp_files()

    def test_abort_preserves_target_and_orders_replies(self):
        self.start_server(lambda content, target: True)
        self.write_target(b"old")
        client = self.connect()
        client.voidcmd("TYPE I")
        conn = client.transfercmd("STOR " + self.filename)
        try:
            conn.sendall(b"x" * 8192)
            assert _wait_for(self.upload_has_data)
            client.putcmd("ABOR")
            assert client.getline().startswith("426")
            assert client.getline().startswith("226")
        finally:
            conn.close()

        assert self.read_target() == b"old"
        assert self.received == []
        assert _wait_for(lambda: self.temp_files() == [])

    def test_control_disconnect_discards_staged_data(self):
        self.start_server(lambda content, target: True)
        self.write_target(b"old")
        client = self.connect()
        client.voidcmd("TYPE I")
        conn = client.transfercmd("STOR " + self.filename)
        try:
            conn.sendall(b"x" * 8192)
            assert _wait_for(self.upload_has_data)
            client.close()
            conn.close()
            assert _wait_for(lambda: self.temp_files() == [])
        finally:
            conn.close()

        assert self.read_target() == b"old"
        assert self.received == []

    def test_write_failure_preserves_target(self):
        self.start_server(lambda content, target: True)
        self.server.handler.abstracted_fs = FailingWriteFS
        self.write_target(b"old")
        client = self.connect()

        with pytest.raises(ftplib.error_temp, match="transfer aborted"):
            client.storbinary("STOR " + self.filename, io.BytesIO(b"new"))

        assert self.read_target() == b"old"
        assert self.received == []
        self.assert_no_temp_files()

    def test_staged_paths_are_not_reachable_via_ftp(self):
        self.start_server(lambda content, target: True)
        self.write_target(b"old")
        uploader = self.connect()
        observer = self.connect()
        uploader.voidcmd("TYPE I")
        conn = uploader.transfercmd("STOR " + self.filename)
        try:
            conn.sendall(b"x" * 4096)
            assert _wait_for(lambda: len(self.temp_files()) == 1)
            temp_path = self.temp_files()[0]
            temp_name = os.path.basename(temp_path)

            listing = []
            observer.retrlines("LIST", listing.append)
            assert not any(temp_name in line for line in listing)

            with pytest.raises(ftplib.error_perm, match="reserved"):
                observer.retrbinary("RETR " + temp_name, lambda data: None)
            with pytest.raises(ftplib.error_perm, match="reserved"):
                observer.delete(temp_name)
            with pytest.raises(ftplib.error_perm, match="reserved"):
                observer.storbinary(
                    "STOR " + temp_name, io.BytesIO(b"overwrite")
                )

            assert _wait_for(self.upload_has_data)
            uploader.putcmd("ABOR")
            assert uploader.getline().startswith("426")
            assert uploader.getline().startswith("226")
        finally:
            conn.close()

        assert self.read_target() == b"old"
        assert _wait_for(lambda: self.temp_files() == [])

    def upload_has_data(self):
        handler = get_server_handler(self.server.server)
        channel = handler.data_channel
        return channel is not None and channel.tot_bytes_received > 0

    def test_appe_and_rest_are_rejected(self):
        self.start_server(lambda content, target: True)
        self.write_target(b"old")
        client = self.connect()

        with pytest.raises(ftplib.error_perm, match="APPE"):
            client.storbinary("APPE " + self.filename, io.BytesIO(b"new"))
        assert client.sendcmd("REST 3").startswith("350")
        with pytest.raises(ftplib.error_perm, match="REST"):
            client.storbinary("STOR " + self.filename, io.BytesIO(b"new"))

        assert self.read_target() == b"old"
        self.assert_no_temp_files()

    def test_upload_size_limit(self):
        self.start_server(lambda content, target: True, max_size=8)
        self.write_target(b"old")
        client = self.connect()

        with pytest.raises(ftplib.error_perm, match="maximum allowed size"):
            client.storbinary("STOR " + self.filename, io.BytesIO(b"x" * 64))

        assert self.read_target() == b"old"
        assert self.received == []
        self.assert_no_temp_files()


class TestIsolatedUploadRaces(IsolatedUploadsTestBase):
    def test_simultaneous_same_target_has_one_winner(self):
        barrier = threading.Barrier(2)

        def validator(content, target):
            barrier.wait(timeout=GLOBAL_TIMEOUT * 2)
            return True

        self.start_server(validator, threaded=True)
        self.write_target(b"old")
        results = []

        def upload(data):
            client = ftplib.FTP(timeout=GLOBAL_TIMEOUT)
            try:
                client.connect(self.server.host, self.server.port)
                client.login(USER, PASSWD)
                try:
                    client.storbinary(
                        "STOR " + self.filename, io.BytesIO(data)
                    )
                except Exception as err:
                    results.append(("error", data, str(err)))
                else:
                    results.append(("ok", data, ""))
            finally:
                client.close()

        threads = [
            threading.Thread(target=upload, args=(b"a" * 4096,)),
            threading.Thread(target=upload, args=(b"b" * 4096,)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(GLOBAL_TIMEOUT * 2)

        assert len(results) == 2
        winners = [result for result in results if result[0] == "ok"]
        losers = [result for result in results if result[0] == "error"]
        assert len(winners) == 1
        assert len(losers) == 1
        assert "Target changed during upload" in losers[0][2]
        assert self.read_target() == winners[0][1]
        assert _wait_for(lambda: len(self.received) == 1)
        assert self.received[0] == (self.path, winners[0][1])
        assert _wait_for(lambda: self.temp_files() == [])

    def test_different_targets_validate_concurrently(self):
        barrier = threading.Barrier(2)
        other_name = self.get_testfn()
        other_path = os.path.join(HOME, other_name)
        self.addCleanup(safe_rmpath, other_path)

        def validator(content, target):
            barrier.wait(timeout=GLOBAL_TIMEOUT * 2)
            return True

        self.start_server(validator, threaded=True)
        self.write_target(b"old-a")
        with open(other_path, "wb") as f:
            f.write(b"old-b")
        results = []

        def upload(name, data):
            client = ftplib.FTP(timeout=GLOBAL_TIMEOUT)
            try:
                client.connect(self.server.host, self.server.port)
                client.login(USER, PASSWD)
                try:
                    client.storbinary("STOR " + name, io.BytesIO(data))
                except Exception as err:
                    results.append((name, str(err)))
                else:
                    results.append((name, "ok"))
            finally:
                client.close()

        threads = [
            threading.Thread(target=upload, args=(self.filename, b"a" * 4096)),
            threading.Thread(target=upload, args=(other_name, b"b" * 4096)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(GLOBAL_TIMEOUT * 2)

        assert sorted(results) == sorted(
            [(self.filename, "ok"), (other_name, "ok")]
        )
        assert self.read_target() == b"a" * 4096
        with open(other_path, "rb") as f:
            assert f.read() == b"b" * 4096
        assert _wait_for(lambda: self.temp_files() == [])
