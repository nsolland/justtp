"""Deterministic workload-semantic comparison, not a network benchmark."""
import json
from justtp import JustTP, InMemoryTransport, TransportEnvelope

def run(count, channels, coalesce):
    carrier=InMemoryTransport()
    tp=JustTP(carrier)
    for e in ("producer","consumer"):
        tp.register_endpoint(e)
    q=tp.snapshot_queue(capacity=channels,now=lambda:0)
    sent=[]
    latest={}
    for i in range(count):
        channel=str(i%channels)
        e=TransportEnvelope(str(i),"demo","state","producer","consumer",
                            {"channel":channel,"sequence":i,"observation":"x"*1024})
        latest[channel]=i
        if coalesce:
            q.submit(e,channel=channel,ttl_ms=1000)
        else:
            tp.send(e)
    if coalesce:
        while q.drain_one() is not None:
            pass
    sent=carrier.receive("consumer")
    got={e.payload["channel"]:e.payload["sequence"] for e in sent}
    assert got==latest
    return {"delivered":len(sent),"latest_state_correct":True,
            "serialized_bytes":sum(len(json.dumps(e.to_dict(),separators=(",",":")).encode()) for e in sent)}
if __name__=="__main__":
    for count,channels in ((10,1),(100,10),(1000,10)):
        baseline=run(count,channels,False)
        adaptive=run(count,channels,True)
        print(json.dumps({"submitted":count,"channels":channels,"all":baseline,
                          "coalesced":adaptive}))
