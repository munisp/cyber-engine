"""Scoped command-line operator client. Token is read from a private file."""
from pathlib import Path
import argparse,sys,json,ssl,re
import httpx
from cyberengine.api import ACCESS

def main():
    p=argparse.ArgumentParser()
    p.add_argument('stage',type=Path)
    p.add_argument('token',type=Path)
    p.add_argument('op',choices=sorted(ACCESS))
    p.add_argument('--port',type=int,default=8443)
    p.add_argument('--tenant',default='harbor')
    for key in ('id','offset','asset','category'):
        p.add_argument('--'+key)
    x=p.parse_args()
    if not re.fullmatch('[a-z][a-z0-9-]{1,39}',x.tenant):p.error('invalid tenant')
    if x.token.is_symlink() or x.token.stat().st_mode & 0o077:p.error('private token file required')
    url=f'https://127.0.0.1:{x.port}/v1/{x.tenant}/{x.op}'
    auth={'Authorization':'Bearer '+x.token.read_text().strip()}
    params={k:getattr(x,k) for k in ('id','offset','asset','category') if getattr(x,k)}
    method='POST' if ACCESS[x.op][1] else 'GET'
    context=ssl.create_default_context(cafile=str(x.stage/'tls.pem'))
    with httpx.Client(verify=context,trust_env=False,timeout=10) as c:
        data=sys.stdin.buffer.read(131073) if method=='POST' else None
        if data is not None:auth['Content-Type']='application/json'
        r=c.request(method,url,content=data,headers=auth,params=params)
        if r.status_code!=200:sys.exit('request failed with status '+str(r.status_code))
        result=r.json()
        if result['tenant']!=x.tenant:sys.exit('unexpected tenant')
        print(json.dumps(result,indent=2))

if __name__=='__main__':main()
