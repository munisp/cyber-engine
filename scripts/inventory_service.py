"""Read one tenant-scoped site from a real, ephemeral NetBox API."""
import os
import secrets
import sys
import psycopg
from psycopg import sql

from cyberengine.collect import normalize
from scripts.lab import HOST, address, require

SEED = """
from django.contrib.contenttypes.models import ContentType
from dcim.models import Site
from users.models import ObjectPermission, User, Token
from django.utils import timezone
from datetime import timedelta
from pathlib import Path
for name in ('harbor','summit'):
    Site.objects.create(name=name, slug=name)
user = User.objects.create_user(username='reader')
scope = ObjectPermission.objects.create(name='inventory',actions=['view'],constraints={'slug':'harbor'})
scope.object_types.add(ContentType.objects.get_for_model(Site))
user.object_permissions.add(scope)
token = Token.objects.create(user=user,write_enabled=False,expires=timezone.now()+timedelta(minutes=5))
Path('inventory.token').write_text(token.key)
"""


def migrate(lab):
    pw = secrets.token_hex(32)
    with psycopg.connect(**lab.pg,autocommit=True) as db:
        db.execute(sql.SQL('CREATE ROLE inventory LOGIN PASSWORD {}').format(sql.Literal(pw)))
        db.execute('CREATE DATABASE inventory OWNER inventory')
    database = dict(ENGINE='django.db.backends.postgresql',NAME='inventory',USER='inventory',
                    HOST=HOST,PORT=lab.pg['port'],PASSWORD=pw)
    cache = {k:dict(HOST=HOST,PORT=lab.redis_port,PASSWORD=lab.redis_key,DATABASE=i,SSL=False)
             for i,k in enumerate(['tasks','caching'],1)}
    settings = dict(ALLOWED_HOSTS=[HOST],DATABASES={'default':database},REDIS=cache,
                    SECRET_KEY=secrets.token_urlsafe(66),METRICS_ENABLED=False)
    (lab.root/'inventory_settings.py').write_text(''.join(f'{k} = {v!r}\n' for k,v in settings.items()))
    app = lab.home/'netbox-4.4.7/netbox'
    lab.inventory_env = dict(NETBOX_CONFIGURATION='inventory_settings',
        PYTHONPATH=os.pathsep.join(map(str,[lab.root,lab.home/'netlibs',app])),PYTHONDONTWRITEBYTECODE='1')
    lab.manage = [sys.executable,app/'manage.py']
    lab.start('migrations',lab.manage+['migrate','--no-input'],**lab.inventory_env)


def inventory(lab):
    require(lab.jobs['migrations'].wait(timeout=1200)==0,'NetBox migrations')
    lab.run(lab.manage+['shell','-c',SEED],lab.inventory_env)
    endpoint = address()
    lab.start('netbox',[sys.executable,'-m','gunicorn','--bind',endpoint,'--workers','1',
        '--certfile',lab.ca,'--keyfile',lab.key,'netbox.wsgi:application'],**lab.inventory_env)
    url = 'https://'+endpoint+'/api/dcim/sites/'
    headers = {'Authorization':'Token '+(lab.root/'inventory.token').read_text()}
    lab.ready('netbox',lambda:lab.client.get(url,headers=headers).is_success)
    sites = lab.client.get(url,headers=headers).raise_for_status().json()
    require(sites['count']==1 and sites['results'][0]['slug']=='harbor','NetBox object permission')
    require(lab.client.get(url).status_code in (401,403),'NetBox authentication')
    require(lab.client.post(url,headers=headers,json={}).status_code==403,'NetBox read-only')
    return normalize('netbox',sites['results'][0],'branch')
