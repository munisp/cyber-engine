"""One synthetic Kafka consumer that terminates after commit without an offset checkpoint."""
import json
import os
import sys

from confluent_kafka import Consumer
import psycopg
from cyberengine.bridge import TENANTS, persist, unpack


def settings(port,tenant):
    if tenant not in TENANTS:
        raise ValueError('invalid routing tenant')
    return {'bootstrap.servers':f'127.0.0.1:{port}', 'socket.timeout.ms':10000,
            'group.id':'case-index-'+tenant,'enable.auto.commit':False,
            'auto.offset.reset':'earliest','enable.auto.offset.store':False,
            'session.timeout.ms':8000,'heartbeat.interval.ms':2000}


def interrupted():
    p = json.load(sys.stdin)
    tenant = p['tenant']
    consumer = Consumer(settings(int(p['broker']),tenant))
    consumer.subscribe(['receipts.'+tenant])
    message = consumer.poll(20)
    if message is None or message.error() or message.offset()!=0:
        raise RuntimeError('missing first message')
    item = unpack(message.value(),bytes.fromhex(p['key']),tenant)
    if message.key()!=item['ref'].encode() or item['ref']!=p['ref']:
        raise ValueError('receipt binding')
    with psycopg.connect(host='127.0.0.1',port=int(p['port']),dbname='postgres',
                         user=tenant,password=p['password'],connect_timeout=5) as db:
        persist(db,item)
    # No consumer.close(), no checkpoint. Terminate this disposable child only.
    os._exit(72)


if __name__=='__main__':
    interrupted()
