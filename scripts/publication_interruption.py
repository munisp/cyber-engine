"""Stop a synthetic custody child after publishing the signature or the pair."""
import json
import os
from pathlib import Path
import ssl
import sys

import httpx

from scripts.publish_report import publish


class StopBeforeJSON(httpx.Client):
    def get(self, url, **kwargs):
        # The final authorization takes place after fsync of the signature.
        if (self.inbox/'00000002.sig').exists():
            os._exit(75)
        return super().get(url, **kwargs)


if __name__ == '__main__':
    os.umask(0o077)
    job = json.load(sys.stdin)
    binding = job['binding']
    tenant = binding[0]
    if tenant not in ('harbor', 'summit') or os.geteuid() == 0:
        raise ValueError('synthetic staging only')
    root = Path(job['root'])
    folder = root/tenant
    client_type = StopBeforeJSON if tenant == 'harbor' else httpx.Client
    with client_type(base_url=f"https://127.0.0.1:{int(job['port'])}",
                     verify=ssl.create_default_context(cafile=str(root/'engine/tls.pem')),
                     trust_env=False, follow_redirects=False, timeout=5) as client:
        client.inbox = folder/'inbox'
        result = publish(client, binding, folder/'source.token', folder/'pin', client.inbox,
                         folder/'state', folder/'2.json', folder/'2.sig', job['expected'])
        if tenant == 'summit' and result == dict(sequence=2, state='staged'):
            os._exit(76)
        raise RuntimeError('publication interruption missed')
