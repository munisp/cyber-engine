"""Terminate one disposable Temporal worker at a known read boundary, before projection."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
import sys

import psycopg
from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

from cyberengine.bridge import TENANTS, load_receipt
from scripts.flow import Deliver


async def interrupted(p):
    tenant = p['tenant']
    if tenant not in TENANTS:
        raise ValueError('invalid routing tenant')
    client = await Client.connect('127.0.0.1:'+str(int(p['temporal'])))

    @activity.defn(name='save_receipt')
    def stop_after_read(ref: str) -> int:
        if ref!=p['ref'] or activity.info().attempt!=1:
            raise ValueError('unexpected delivery')
        with psycopg.connect(host='127.0.0.1',port=int(p['port']),dbname='postgres',
                             user=tenant,password=p['password'],connect_timeout=5) as db:
            load_receipt(db,tenant,ref)
        # Only the short-lived test worker exits. Its activity has no completion record.
        os._exit(73)

    with ThreadPoolExecutor(1) as executor:
        async with Worker(client,task_queue='receipt-'+tenant+'-0',workflows=[Deliver],
                          activities=[stop_after_read],activity_executor=executor):
            await asyncio.sleep(25)
    raise RuntimeError('initial worker did not receive activity')


if __name__=='__main__':
    asyncio.run(interrupted(json.load(sys.stdin)))
