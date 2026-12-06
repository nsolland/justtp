"""Opt-in integration tests with real native Quinn/rustls, no model or API."""
import os
import pathlib
import ssl
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from justtp import JustTP, TransportEnvelope
from native_quic_carrier import NativeQuicCarrier, NativeQuicReceiver

BINARY = os.environ.get("JUSTTP_NATIVE_BINARY")


@unittest.skipUnless(BINARY and pathlib.Path(BINARY).is_file(), "build native bridge first")
class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="justtp-mtls-")
        cls.root = pathlib.Path(cls.tmp.name)
        def cmd(*args):
            subprocess.run(["openssl", *args], cwd=cls.root, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for name in ("ca", "foreign"):
            cmd("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                "-subj",f"/CN={name} test CA","-keyout",name+".key","-out",name+".pem")
        for name, issuer, ext in (
            ("server","ca","subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth"),
            ("client","ca","extendedKeyUsage=clientAuth"),
            ("other","ca","extendedKeyUsage=clientAuth"),
            ("foreign-client","foreign","extendedKeyUsage=clientAuth"),
        ):
            (cls.root/f"{name}.ext").write_text(ext+"\n")
            cmd("req","-newkey","rsa:2048","-nodes","-subj",f"/CN={name}",
                "-keyout",name+".key","-out",name+".csr")
            cmd("x509","-req","-in",name+".csr","-CA",issuer+".pem","-CAkey",issuer+".key",
                "-CAcreateserial","-days","1","-extfile",name+".ext","-out",name+".pem")
        cls.der = ssl.PEM_cert_to_DER_cert((cls.root/"client.pem").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def start(self, accept, **kwargs):
        r = self.root
        server = NativeQuicReceiver(BINARY,"127.0.0.1:0",r/"ca.pem",r/"server.pem",
                                    r/"server.key",accept=accept,timeout=6,**kwargs)
        self.addCleanup(server.close)
        return server

    def client(self, server, cert="client", name="localhost", **kwargs):
        r = self.root
        client = NativeQuicCarrier(BINARY,server.address,name,r/"ca.pem",r/(cert+".pem"),
            r/(cert+".key"),principal="p",source="a",target="b",timeout=6,**kwargs)
        client.register_endpoint("a")
        self.addCleanup(client.close)
        return client

    def envelope(self,i=0,**changes):
        d=TransportEnvelope(str(i),"p","artifact","a","b",{"data":"x"*262144}).to_dict()
        return TransportEnvelope(**(d|changes))

    def test_native_persistent_with_exact_peer_and_bytes(self):
        seen=[]
        def accept(value,cert):
            self.assertEqual(cert,self.der)
            self.assertEqual(value,self.envelope(len(seen)).to_dict())
            seen.append(value["envelope_id"])
            return {"status":"accepted","envelope_id":value["envelope_id"],"evidence":"ok"}
        server=self.start(accept)
        with ThreadPoolExecutor(1) as pool:
            client=self.client(server,verify_receipt=lambda e,a:a.get("evidence")=="ok")
            def work():
                for _ in range(4):
                    self.assertEqual(server.receive_one()["status"],"accepted")
            future=pool.submit(work)
            for i in range(4):
                self.assertEqual(JustTP(client).send(self.envelope(i))["status"],"delivered")
            future.result(timeout=10)
            client.close()
        self.assertEqual(seen,["0","1","2","3"])

    def test_unknown_bound_certificate_rejected_by_host(self):
        calls=[]
        def accept(value,cert):
            calls.append(cert)
            if cert!=self.der:
                raise PermissionError("unknown peer")
        server=self.start(accept)
        client=self.client(server,cert="other")
        with ThreadPoolExecutor(1) as pool:
            future=pool.submit(server.receive_one)
            with self.assertRaises(RuntimeError):
                JustTP(client).send(self.envelope())
            self.assertEqual(future.result(timeout=10),{"status":"rejected"})
        self.assertEqual(len(calls),1)
        self.assertNotEqual(calls[0],self.der)

    def test_wrong_hostname_fails_before_delivery(self):
        server=self.start(lambda *_:self.fail("host reached"))
        with self.assertRaises((EOFError,RuntimeError,TimeoutError)):
            self.client(server,name="wrong.example")

    def test_foreign_ca_fails_before_delivery(self):
        server=self.start(lambda *_:self.fail("host reached"))
        # TLS client may receive server Finished before server verifies client
        # Finished. Even in that case application exchange must fail.
        try:
            client=self.client(server,cert="foreign-client")
        except (EOFError,RuntimeError,TimeoutError):
            return
        with self.assertRaises((EOFError,RuntimeError,TimeoutError,BrokenPipeError)):
            JustTP(client).send(self.envelope())

    def test_receipt_mismatch_closes_without_retry(self):
        calls=[]
        def accept(value,cert):
            calls.append(value)
            return {"status":"accepted","envelope_id":value["envelope_id"],"evidence":"wrong"}
        server=self.start(accept)
        client=self.client(server,verify_receipt=lambda e,a:False)
        with ThreadPoolExecutor(1) as pool:
            f=pool.submit(server.receive_one)
            with self.assertRaisesRegex(RuntimeError,"receipt mismatch"):
                JustTP(client).send(self.envelope())
            f.result(timeout=10)
        with self.assertRaisesRegex(RuntimeError,"unavailable"):
            JustTP(client).send(self.envelope())
        self.assertEqual(len(calls),1)

    def test_mismatched_principal_and_effect_rejected_before_network(self):
        server=self.start(lambda *_:self.fail("host reached"))
        client=self.client(server)
        for e in (self.envelope(principal_id="other"),
                  self.envelope(kind="effect",consequence=True,cnp_binding="cnp://x")):
            with self.assertRaises(PermissionError):
                JustTP(client).send(e)

    def test_profiles_preserve_authenticated_delivery_and_report_counters(self):
        for profile in ("stock","stream-credit","prompt-ack"):
            with self.subTest(profile=profile):
                seen=[]
                def accept(value,cert):
                    self.assertEqual(cert,self.der)
                    seen.append(value["envelope_id"])
                    return {"status":"accepted","envelope_id":value["envelope_id"]}
                with self.start(accept,profile=profile,metrics=True) as server:
                    with ThreadPoolExecutor(1) as pool:
                        with self.client(server,profile=profile,metrics=True) as client:
                            def receive():
                                for _ in range(4):
                                    self.assertEqual(server.receive_one()["status"],"accepted")
                            future=pool.submit(receive)
                            for i in range(4):
                                JustTP(client).send(self.envelope(i))
                            future.result(timeout=10)
                        self.assertIsNotNone(client.metrics)
                        self.assertGreater(client.metrics["tx_bytes"],4*262144)
                        self.assertGreater(client.metrics["sent"],0)
                    self.assertEqual(seen,["0","1","2","3"])

    def test_invalid_profile_fails_before_connection(self):
        server=self.start(lambda *_:self.fail("host reached"))
        with self.assertRaises(ValueError):
            self.client(server,profile="unchecked")
