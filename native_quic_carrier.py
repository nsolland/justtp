"""Optional native QUIC carrier using the canonical Rust transport bridge.

No HTTP semantics, endpoint discovery, credential issuance or authority.
Host provisions the trusted binary, endpoint, CA and certificate paths.
The receiving host owns admission, immutable receipt and qualification.
The finite bridge is a reference integration, not a daemon.
"""
from __future__ import annotations

import json
import math
import os
import re
import select
import struct
import subprocess
import threading
import time
from pathlib import Path

from justtp import TransportEnvelope

MAX_WIRE = 12 * 1024 * 1024
MAX_ACK = 65536
MAX_CERT = 65536


def _read(fd, count, deadline):
    result = bytearray()
    while len(result) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("native QUIC bridge read deadline")
        part = os.read(fd, min(count - len(result), 65536))
        if not part:
            raise EOFError("native QUIC bridge closed")
        result.extend(part)
    return bytes(result)


def _write(fd, body, deadline):
    data = memoryview(body)
    while data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("native QUIC bridge write deadline")
        try:
            n = os.write(fd, data[:65536])
        except BlockingIOError:
            continue
        if n <= 0:
            raise EOFError("native QUIC bridge closed")
        data = data[n:]


def _frame_read(fd, limit, deadline):
    n = struct.unpack("!I", _read(fd, 4, deadline))[0]
    if not 0 < n <= limit:
        raise ValueError("native QUIC IPC frame size")
    return _read(fd, n, deadline)


def _frame_write(fd, data, limit, deadline):
    if not 0 < len(data) <= limit:
        raise ValueError("native QUIC IPC frame size")
    _write(fd, struct.pack("!I", len(data)), deadline)
    _write(fd, data, deadline)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON")
    return number


def _decode(body):
    return json.loads(body.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=_reject_constant, parse_float=_finite_float)


def _encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _checked_envelope(value):
    if not isinstance(value, dict) or set(value) != {
        "envelope_id", "principal_id", "kind", "source", "target",
        "payload", "consequence", "cnp_binding"
    }:
        raise ValueError("invalid native QUIC envelope")
    if (value["kind"] not in ("artifact", "state")
            or value["consequence"] is not False or value["cnp_binding"] is not None
            or not isinstance(value["payload"], dict)
            or any(not isinstance(value[k], str) or not value[k].strip()
                   for k in ("envelope_id", "principal_id", "source", "target"))):
        raise PermissionError("native QUIC carrier is receive-only and non-consequence")
    envelope = TransportEnvelope(**value)
    envelope.validate()
    return envelope


class _Bridge:
    def __init__(self, binary, mode, address, ca, cert, key, *, server_name=None, timeout=25, profile="stock", metrics=False, listener_peers=None):
        if type(timeout) not in (int, float) or not 0 < timeout <= 30:
            raise ValueError("invalid bridge timeout")
        if profile not in ("stock", "stream-credit", "prompt-ack") or type(metrics) is not bool:
            raise ValueError("invalid native QUIC profile")
        self.metrics = None
        self.timeout = timeout
        args = [str(Path(binary).resolve(strict=True)), mode, address,
                *(str(Path(p).resolve(strict=True)) for p in (ca, cert, key))]
        if server_name is not None:
            args.append(server_name)
        env = dict(os.environ, JUSTTP_QUIC_PROFILE=profile, JUSTTP_QUIC_METRICS="1" if metrics else "0")
        env.pop("JUSTTP_LISTENER_PEERS", None)
        if listener_peers is not None:
            if mode!="server" or profile!="stock" or not isinstance(listener_peers,(tuple,list)) or not 1<=len(listener_peers)<=64 or any(
                    not isinstance(p,str) or not re.fullmatch("[a-f0-9]{64}",p) for p in listener_peers) or len(set(listener_peers))!=len(listener_peers):
                raise ValueError("invalid host listener peer set")
            env["JUSTTP_LISTENER_PEERS"]=",".join(listener_peers)
        self.process = subprocess.Popen(args, env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        bufsize=0)
        self.closed = False
        try:
            os.set_blocking(self.process.stdin.fileno(), False)
            deadline = time.monotonic() + timeout
            line = bytearray()
            while not line.endswith(b"\n") and len(line) < 256:
                line.extend(_read(self.process.stderr.fileno(), 1, deadline))
            if not line.endswith(b"\n") or not line.startswith(b"READY"):
                raise RuntimeError("native QUIC bridge did not become ready")
            self.ready = line.decode("ascii").strip()
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
        if self.process.poll() is not None:
            for line in self.process.stderr.read(4096).decode("ascii", errors="replace").splitlines():
                if line.startswith("METRICS "):
                    try:
                        self.metrics = dict((k, int(v)) for k,v in
                                            (item.split("=",1) for item in line.split()[1:]))
                    except (ValueError, TypeError):
                        self.metrics = None
        self.process.stdout.close()
        self.process.stderr.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class NativeQuicCarrier:
    """JustTP Transport implementation scoped to a single explicit peer binding.

    A trusted host supplies the binding; it is not discovered from the message.
    The optional receipt verifier checks application-specific receipt fields.
    """
    def __init__(self, binary, address, server_name, ca, cert, key, *,
                 principal, source, target, verify_receipt=None, timeout=25, profile="stock", metrics=False):
        if not all(isinstance(v, str) and v.strip()
                   for v in (principal, source, target, address, server_name)):
            raise ValueError("native QUIC binding required")
        if verify_receipt is not None and not callable(verify_receipt):
            raise ValueError("invalid receipt verifier")
        self._identity = (principal, source, target)
        self._verify = verify_receipt
        self._lock = threading.RLock()
        self._count = 0
        self._registered = set()
        self._bridge = _Bridge(binary, "client", address, ca, cert, key,
                               server_name=server_name, timeout=timeout, profile=profile, metrics=metrics)
        if self._bridge.ready != "READY":
            self._bridge.close()
            raise RuntimeError("unexpected native client readiness")

    def register_endpoint(self, endpoint_id):
        if endpoint_id != self._identity[1]:
            raise ValueError("source endpoint outside native QUIC binding")
        self._registered.add(endpoint_id)

    def has_endpoint(self, endpoint_id):
        return endpoint_id in self._registered or endpoint_id == self._identity[2]

    def deliver(self, envelope):
        value = envelope.to_dict()
        _checked_envelope(value)
        if ((envelope.principal_id, envelope.source, envelope.target) != self._identity
                or envelope.source not in self._registered):
            raise PermissionError("native QUIC envelope binding mismatch")
        body = _encode(value)
        if len(body) > MAX_WIRE:
            raise ValueError("native QUIC request size")
        with self._lock:
            if self._bridge.closed or self._count >= 128:
                raise RuntimeError("native QUIC session unavailable")
            self._count += 1
            try:
                p = self._bridge.process
                deadline = time.monotonic() + self._bridge.timeout
                _frame_write(p.stdin.fileno(), body, MAX_WIRE, deadline)
                ack = _decode(_frame_read(p.stdout.fileno(), MAX_ACK, deadline))
                if (not isinstance(ack, dict)
                        or ack.get("status") not in ("accepted", "delivered")
                        or ack.get("envelope_id") != envelope.envelope_id):
                    raise RuntimeError("unbound native QUIC acknowledgement")
                if self._verify is not None and self._verify(envelope, ack) is not True:
                    raise RuntimeError("native QUIC application receipt mismatch")
            except BaseException:
                self._bridge.close()
                raise

    @property
    def metrics(self):
        return None if self._bridge.metrics is None else dict(self._bridge.metrics)

    def close(self):
        with self._lock:
            self._bridge.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class NativeQuicReceiver:
    """Finite reference host adapter; no independent authorization decisions.

    accept(envelope_dict, verified_peer_certificate_der) must enforce current
    application policy and durable idempotent acceptance. It may reject.
    """
    def __init__(self, binary, address, ca, cert, key, *, accept, timeout=25, profile="stock", metrics=False, listener_peers=None):
        if not callable(accept):
            raise ValueError("existing host receiver required")
        self._accept = accept
        self._bridge = _Bridge(binary, "server", address, ca, cert, key, timeout=timeout, profile=profile, metrics=metrics, listener_peers=listener_peers)
        prefix="READY-LISTENER " if listener_peers is not None else "READY "
        if not self._bridge.ready.startswith(prefix):
            self._bridge.close()
            raise RuntimeError("unexpected native receiver readiness")
        self.address = self._bridge.ready.split(" ", 1)[1]

    def wait_for_request(self, timeout=1):
        """Wait without consuming bytes; EOF is reported by receive_one.
        Single host reader only. Idle polling never closes a healthy listener.
        """
        if self._bridge.closed:
            raise RuntimeError("receiver closed")
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=30:
            raise ValueError("invalid wait timeout")
        return bool(select.select([self._bridge.process.stdout.fileno()],[],[],timeout)[0])

    def receive_one(self):
        p = self._bridge.process
        deadline = time.monotonic() + self._bridge.timeout
        try:
            cert = _frame_read(p.stdout.fileno(), MAX_CERT, deadline)
            body = _frame_read(p.stdout.fileno(), MAX_WIRE, deadline)
        except BaseException:
            self.close()
            raise
        try:
            value = _decode(body)
            envelope = _checked_envelope(value)
            ack = self._accept(value, cert)
            if (not isinstance(ack, dict) or ack.get("status") not in ("accepted", "delivered")
                    or ack.get("envelope_id") != envelope.envelope_id):
                raise PermissionError("host did not accept matching envelope")
            encoded = _encode(ack)
            if len(encoded) > MAX_ACK:
                raise ValueError("host acknowledgement too large")
        except Exception:
            encoded = b'{"status":"rejected"}'
            ack = {"status": "rejected"}
        try:
            _frame_write(p.stdin.fileno(), encoded, MAX_ACK, deadline)
        except BaseException:
            self.close()
            raise
        return ack

    @property
    def metrics(self):
        return None if self._bridge.metrics is None else dict(self._bridge.metrics)

    def close(self):
        self._bridge.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
