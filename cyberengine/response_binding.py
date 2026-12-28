"""Correlate live TLS replies with relay requests. Offline audit review remains separate."""
import re
from .store import digest

REQUEST = 'X-Collector-Nonce'
RESPONSE = 'X-Collector-Receipt'
OPERATIONS = ('assessment-grant', 'assessment-report', 'events')


def valid_nonce(value):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None


def binding(tenant, operation, nonce, audit_ref, tag):
    if operation not in OPERATIONS or not valid_nonce(nonce):
        raise ValueError('Invalid collector request')
    return digest(['collector-response-v1',tenant,operation,nonce,audit_ref,tag])
