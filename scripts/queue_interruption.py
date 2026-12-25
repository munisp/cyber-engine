"""Exit an isolated test child between the HTTPS commit and the journal acknowledgement."""
import json
import os
from pathlib import Path
import ssl
import sys

import httpx

from scripts.signed_queue import step,response_data


class InterruptedClient(httpx.Client):
    def post(self,url,**kwargs):
        response=super().post(url,**kwargs)
        data,_=response_data(response,'harbor')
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
        step(client,options['binding'],root/'source.token',root/'pin',root/'inbox',root/'journal')
