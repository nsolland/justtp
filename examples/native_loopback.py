"""Loopback only; ephemeral certificates, synthetic state, volatile receipt."""
import os
import pathlib
import ssl
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from justtp import JustTP, TransportEnvelope
from native_quic_carrier import NativeQuicCarrier, NativeQuicReceiver

binary = os.environ["JUSTTP_NATIVE_BINARY"]
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    def cmd(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cmd("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
        "-subj","/CN=Local demo CA","-keyout","ca.key","-out","ca.pem")
    for name, extension in (("server","subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth"),
                            ("client","extendedKeyUsage=clientAuth")):
        (root/(name+".ext")).write_text(extension+"\n")
        cmd("req","-newkey","rsa:2048","-nodes","-subj","/CN="+name,
            "-keyout",name+".key","-out",name+".csr")
        cmd("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key",
            "-CAcreateserial","-days","1","-extfile",name+".ext","-out",name+".pem")
    der=ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())
    def accept(value,cert):
        if cert!=der or (value["principal_id"],value["source"],value["target"])!=("demo","a","b"):
            raise PermissionError("unexpected peer")
        if value["kind"]!="state" or value["payload"]!={"demo":42}:
            raise ValueError("unexpected state")
        return {"status":"accepted","envelope_id":value["envelope_id"]}
    with NativeQuicReceiver(binary,"127.0.0.1:0",root/"ca.pem",root/"server.pem",
          root/"server.key",accept=accept,timeout=10) as receiver:
        with ThreadPoolExecutor(1) as pool:
            with NativeQuicCarrier(binary,receiver.address,"localhost",root/"ca.pem",
                root/"client.pem",root/"client.key",principal="demo",source="a",
                target="b",timeout=10) as carrier:
                tp=JustTP(carrier)
                tp.register_endpoint("a")
                future=pool.submit(receiver.receive_one)
                assert tp.send(TransportEnvelope("1","demo","state","a","b",{"demo":42}))["status"]=="delivered"
                assert future.result(timeout=10)["status"]=="accepted"
    print("Verified mTLS loopback acceptance (volatile, not durable).")
