"""Synthetic disposable state; never coalesce durable work."""
from justtp import InMemoryTransport, JustTP, TransportEnvelope

carrier = InMemoryTransport()
tp = JustTP(carrier)
for endpoint in ("sensor", "consumer"):
    tp.register_endpoint(endpoint)
q = tp.snapshot_queue()
for i in range(10):
    q.submit(TransportEnvelope(str(i), "demo", "state", "sensor", "consumer",
                               {"observation": i}), channel="position", ttl_ms=1000)
assert q.drain_one()["status"] == "delivered"
assert carrier.receive("consumer")[0].payload == {"observation": 9}
print("Latest of 10 explicitly replaceable snapshots delivered.")
