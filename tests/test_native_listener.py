"""Multi-session listener: actual mTLS and existing host receipt validation."""
import hashlib
import os
import pathlib
import unittest
from concurrent.futures import ThreadPoolExecutor

from test_native_quic import NativeTests, BINARY
from justtp import JustTP
from native_quic_carrier import NativeQuicReceiver

LISTENER=os.environ.get("JUSTTP_LISTENER_BINARY")

@unittest.skipUnless(BINARY and LISTENER and pathlib.Path(LISTENER).is_file(),"build native listener")
class ListenerTests(unittest.TestCase):
    setUpClass=classmethod(lambda cls: NativeTests.setUpClass())
    tearDownClass=classmethod(lambda cls: NativeTests.tearDownClass())

    def setUp(self):
        self.fixture=NativeTests()
        self.fixture.addCleanup=self.addCleanup
        self.root=NativeTests.root
        self.der=NativeTests.der
        self.pin=hashlib.sha256(self.der).hexdigest()
        self.seen=[]
        def accept(value,der):
            self.assertEqual(der,self.der)
            self.seen.append(value["envelope_id"])
            return {"status":"accepted","envelope_id":value["envelope_id"]}
        self.server=NativeQuicReceiver(LISTENER,"127.0.0.1:0",self.root/"ca.pem",
            self.root/"server.pem",self.root/"server.key",accept=accept,
            timeout=6,listener_peers=[self.pin])
        self.addCleanup(self.server.close)

    def test_idle_then_multiple_connections(self):
        self.assertFalse(self.server.wait_for_request(.05))
        address=self.server.address
        with ThreadPoolExecutor(1) as pool:
            for i in range(3):
                with self.fixture.client(self.server) as client:
                    def take():
                        self.assertTrue(self.server.wait_for_request(5))
                        return self.server.receive_one()
                    f=pool.submit(take)
                    self.assertEqual(JustTP(client).send(self.fixture.envelope(i))["status"],"delivered")
                    self.assertEqual(f.result(timeout=8)["status"],"accepted")
                self.assertEqual(self.server.address,address)
        self.assertEqual(self.seen,["0","1","2"])

    def test_unbound_peer_does_not_reach_host_or_stop_listener(self):
        with self.fixture.client(self.server,cert="other") as client:
            with self.assertRaises((EOFError,RuntimeError,TimeoutError,BrokenPipeError)):
                JustTP(client).send(self.fixture.envelope())
        self.assertFalse(self.server.wait_for_request(.05))
        with ThreadPoolExecutor(1) as pool:
            with self.fixture.client(self.server) as client:
                f=pool.submit(self.server.receive_one)
                self.assertEqual(JustTP(client).send(self.fixture.envelope())["status"],"delivered")
                self.assertEqual(f.result(timeout=8)["status"],"accepted")
        self.assertEqual(self.seen,["0"])

    def test_listener_requires_explicit_peers(self):
        with self.assertRaises((RuntimeError,EOFError)):
            NativeQuicReceiver(LISTENER,"127.0.0.1:0",self.root/"ca.pem",self.root/"server.pem",
                self.root/"server.key",accept=lambda *_:None,timeout=2)
        with self.assertRaises(ValueError):
            NativeQuicReceiver(LISTENER,"127.0.0.1:0",self.root/"ca.pem",self.root/"server.pem",
                self.root/"server.key",accept=lambda *_:None,timeout=2,listener_peers=["bad"])

    def test_wildcard_refused_before_bind(self):
        with self.assertRaises((RuntimeError,EOFError)):
            NativeQuicReceiver(LISTENER,"0.0.0.0:0",self.root/"ca.pem",self.root/"server.pem",
                self.root/"server.key",accept=lambda *_:None,timeout=2,listener_peers=[self.pin])

    def test_old_bridge_cannot_masquerade_as_listener(self):
        with self.assertRaises(RuntimeError):
            NativeQuicReceiver(BINARY,"127.0.0.1:0",self.root/"ca.pem",self.root/"server.pem",
                self.root/"server.key",accept=lambda *_:None,timeout=2,listener_peers=[self.pin])
