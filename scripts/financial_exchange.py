"""Join three private, pre-signed synthetic extracts for one approved local window."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine import financial as fs
from cyberengine.relay import read_file
from cyberengine.store import digest, now
from legacy.defense import unique_keys

HEADER = ("tenant", "enrollment", "currency", "sequence", "revision", "observed_at")


def extract(batch, source):
    if source not in fs.SOURCES:
        raise ValueError("unsupported financial extract")
    return {k: batch[k] for k in (*HEADER, source, source+"_signature")}


def assemble(paths, tenant, enrollment, plan, authorize, *, pin=None):
    """authorize is supplied by the local lab and obtains a fresh server decision."""
    def check_scope():
        grant = authorize()
        if (grant.get("state") != "active" or grant.get("enrollment") != enrollment or
                grant.get("country") != plan.country or grant.get("expires") != plan.expires or
                plan.expires <= now()):
            raise PermissionError("financial mandate unavailable")

    if set(paths) != set(fs.SOURCES):
        raise ValueError("incomplete financial window")
    data = {}
    for source in fs.SOURCES:
        check_scope()
        part = json.loads(read_file(paths[source], 32768).decode(), object_pairs_hook=unique_keys)
        if (type(part) is not dict or set(part) != {*HEADER, source, source+"_signature"} or
                part["tenant"] != tenant or part["enrollment"] != enrollment or
                part["currency"] != fs.CURRENCY[plan.country]):
            raise ValueError("financial extract scope")
        if data and any(type(data[k]) is not type(part[k]) or data[k] != part[k] for k in HEADER):
            raise ValueError("financial window mismatch")
        data.update(part)
    packet = fs.FinancialBatch.model_validate(data)
    normalized = packet.model_dump()
    for source in fs.SOURCES:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(getattr(plan, source+"_key")))
        key.verify(bytes.fromhex(normalized[source+"_signature"]), fs.message(normalized, source))
    if pin is not None and digest(normalized) != pin:
        raise ValueError("unexpected signed financial packet")
    check_scope()
    return normalized
