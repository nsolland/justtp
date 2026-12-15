from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Literal, Protocol
from urllib.parse import urlparse
from urllib.request import Request, urlopen


EnvelopeKind = Literal[
    "context",
    "state",
    "artifact",
    "job",
    "capability",
    "checkpoint",
    "result",
    "receipt",
    "effect",
]

_RAW_CREDENTIAL_KEYS = {
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "password",
    "secret",
    "client_secret",
    "private_key",
}


@dataclass(frozen=True)
class TransportEnvelope:
    envelope_id: str
    principal_id: str
    kind: EnvelopeKind
    source: str
    target: str
    payload: dict[str, object] = field(default_factory=dict)
    consequence: bool = False
    cnp_binding: str | None = None

    def validate(self) -> None:
        if not self.envelope_id.strip():
            raise ValueError("envelope_id is required")
        if not self.principal_id.strip():
            raise ValueError("principal_id is required")
        if not self.source.strip():
            raise ValueError("source is required")
        if not self.target.strip():
            raise ValueError("target is required")
        if self.consequence and not self.cnp_binding:
            raise RuntimeError("consequence-bearing JustTP envelope requires CNP binding")
        if self.cnp_binding is not None and not self.cnp_binding.startswith("cnp://"):
            raise ValueError("cnp_binding must use cnp://")
        if _contains_raw_credentials(self.payload):
            raise ValueError("JustTP envelope contains raw credential material")

    def to_dict(self) -> dict[str, object]:
        return {
            "envelope_id": self.envelope_id,
            "principal_id": self.principal_id,
            "kind": self.kind,
            "source": self.source,
            "target": self.target,
            "payload": dict(self.payload),
            "consequence": self.consequence,
            "cnp_binding": self.cnp_binding,
        }


def openface_archive_reference(*, envelope_id: str, principal_id: str, source: str,
                               target: str, repo_id: str, revision: str,
                               infohash_v2: str, manifest_sha256: str) -> TransportEnvelope:
    """Carry an immutable archive reference, not weights or execution authority.

    The caller must pin the manifest digest independently. Recipients must verify
    the archive before use; this function neither downloads nor seeds anything.
    """
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_id):
        raise ValueError("invalid archive repo_id")
    if not re.fullmatch(r"[a-f0-9]{40,64}", revision):
        raise ValueError("archive revision must be a pinned commit")
    if not all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in (infohash_v2, manifest_sha256)):
        raise ValueError("archive hashes must be SHA-256 hex")
    result = TransportEnvelope(envelope_id=envelope_id, principal_id=principal_id,
        kind="artifact", source=source, target=target, payload={
            "schema": "justtp.openface.archive-reference.v1", "repo_id": repo_id,
            "revision": revision, "infohash_v2": infohash_v2,
            "manifest_sha256": manifest_sha256, "authority": "none",
            "verification_required": True,
        })
    result.validate()
    return result


class Transport(Protocol):
    def register_endpoint(self, endpoint_id: str) -> None: ...

    def has_endpoint(self, endpoint_id: str) -> bool: ...

    def deliver(self, envelope: TransportEnvelope) -> None: ...


class JsonSender(Protocol):
    def post_json(
        self,
        url: str,
        payload: dict[str, object],
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]: ...


class UrllibJsonSender:
    def __init__(self, timeout: float = 30.0) -> None:
        self._timeout = timeout

    def post_json(
        self,
        url: str,
        payload: dict[str, object],
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        request_headers.update(headers or {})
        request = Request(url, data=body, headers=request_headers, method="POST")
        with urlopen(request, timeout=self._timeout) as response:
            decoded = json.loads(response.read().decode("utf-8"))
        if not isinstance(decoded, dict):
            raise RuntimeError("JustTP remote endpoint returned non-object JSON")
        return decoded


class InMemoryTransport:
    """Deterministic local carrier for tests and same-process JustTP endpoints."""

    def __init__(self) -> None:
        self._inboxes: dict[str, list[TransportEnvelope]] = {}

    def register_endpoint(self, endpoint_id: str) -> None:
        endpoint_id = endpoint_id.strip()
        if not endpoint_id:
            raise ValueError("endpoint_id is required")
        self._inboxes.setdefault(endpoint_id, [])

    def has_endpoint(self, endpoint_id: str) -> bool:
        return endpoint_id in self._inboxes

    def deliver(self, envelope: TransportEnvelope) -> None:
        if envelope.target not in self._inboxes:
            raise RuntimeError(f"unknown JustTP endpoint: {envelope.target}")
        self._inboxes[envelope.target].append(envelope)

    def receive(self, endpoint_id: str) -> list[TransportEnvelope]:
        if endpoint_id not in self._inboxes:
            raise RuntimeError(f"unknown JustTP endpoint: {endpoint_id}")
        items = list(self._inboxes[endpoint_id])
        self._inboxes[endpoint_id].clear()
        return items


class HttpJsonTransport:
    """Outbound HTTPS carrier for remote JustTP endpoints.

    Endpoint identity remains separate from its replaceable network binding.
    """

    def __init__(self, sender: JsonSender | None = None) -> None:
        self._sender = sender or UrllibJsonSender()
        self._local_endpoints: set[str] = set()
        self._remote_endpoints: dict[str, str] = {}

    def register_endpoint(self, endpoint_id: str) -> None:
        endpoint_id = endpoint_id.strip()
        if not endpoint_id:
            raise ValueError("endpoint_id is required")
        self._local_endpoints.add(endpoint_id)

    def bind_remote(self, endpoint_id: str, url: str) -> None:
        endpoint_id = endpoint_id.strip()
        if not endpoint_id:
            raise ValueError("endpoint_id is required")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("remote JustTP endpoint must use HTTPS")
        self._remote_endpoints[endpoint_id] = url

    def has_endpoint(self, endpoint_id: str) -> bool:
        return endpoint_id in self._local_endpoints or endpoint_id in self._remote_endpoints

    def deliver(self, envelope: TransportEnvelope) -> None:
        url = self._remote_endpoints.get(envelope.target)
        if url is None:
            raise RuntimeError(f"remote JustTP endpoint is not bound: {envelope.target}")
        response = self._sender.post_json(
            url,
            envelope.to_dict(),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        if response.get("status") not in {"accepted", "delivered"}:
            raise RuntimeError("remote JustTP endpoint did not acknowledge delivery")


class JustTP:
    """Provider-neutral transport boundary for JustYou work state.

    JustTP moves envelopes. It does not select compute, grant authority, or
    interpret network reachability as permission to cause an effect.
    """

    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    def register_endpoint(self, endpoint_id: str) -> None:
        self._transport.register_endpoint(endpoint_id)

    def snapshot_queue(self, *, capacity: int = 128, now=None):
        """Opt in to local coalescing of explicitly disposable state snapshots."""
        from adaptive_transport import SnapshotQueue

        if now is None:
            return SnapshotQueue(self, capacity=capacity)
        return SnapshotQueue(self, capacity=capacity, now=now)

    def send(self, envelope: TransportEnvelope) -> dict[str, object]:
        envelope.validate()
        if not self._transport.has_endpoint(envelope.source):
            raise RuntimeError(f"unknown JustTP endpoint: {envelope.source}")
        if not self._transport.has_endpoint(envelope.target):
            raise RuntimeError(f"unknown JustTP endpoint: {envelope.target}")

        self._transport.deliver(envelope)

        return {
            "envelope_id": envelope.envelope_id,
            "principal_id": envelope.principal_id,
            "source": envelope.source,
            "target": envelope.target,
            "kind": envelope.kind,
            "status": "delivered",
            "cnp_binding": envelope.cnp_binding,
        }


def _contains_raw_credentials(value: object) -> bool:
    if isinstance(value, dict):
        for key, nested in value.items():
            normalized = str(key).strip().lower().replace("-", "_")
            if normalized in _RAW_CREDENTIAL_KEYS:
                return True
            if _contains_raw_credentials(nested):
                return True
        return False
    if isinstance(value, (list, tuple, set)):
        return any(_contains_raw_credentials(item) for item in value)
    return False
