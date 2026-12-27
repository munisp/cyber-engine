"""Exit an isolated test child before HTTPS submission or after acceptance."""
import json
import os
from pathlib import Path
import ssl
import sys

import httpx

from scripts.signed_queue import step
from cyberengine.relay import receipt
from cyberengine.response_binding import REQUEST
from cyberengine.types import Observation


class InterruptedClient(httpx.Client):
    def post(self,url,**kwargs):
        if self.before_submit:
            os._exit(73)
        response=super().post(url,**kwargs)
        data,_=receipt(response,self.tenant,kwargs['headers'][REQUEST],
                       Observation.model_validate(kwargs['json']).model_dump())
        if data['accepted'] is True and data['duplicate'] is False:
            os._exit(74)
        raise RuntimeError('Expected first acceptance')


if __name__=='__main__':
    os.umask(0o077)
    options=json.load(sys.stdin)
    root=Path(options['root'])
    port=int(options['port'])
    with InterruptedClient(base_url=f'https://127.0.0.1:{port}',
            verify=ssl.create_default_context(cafile=str(root/'engine/tls.pem')),
            trust_env=False,follow_redirects=False,timeout=5) as client:
        client.before_submit=options['before_submit']
        client.tenant=options['binding'][0]
        if client.tenant not in ('harbor','summit'):
            raise ValueError('synthetic tenant required')
        folder=root/client.tenant if options.get('per_tenant') else root
        step(client,options['binding'],folder/'source.token',folder/'pin',folder/'inbox',folder/'journal',
             require_scope=True)
