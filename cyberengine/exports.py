"""Evaluate selected provider metadata only. Never resolve references or evaluate patterns."""
from datetime import datetime
import re
from uuid import UUID


def identifier(value):
    if type(value) is not str or str(UUID(value))!=value or UUID(value).int==0:
        raise ValueError('Expected canonical UUID')


def misp(raw,original_time):
    item = raw['Attribute']
    identifier(item['uuid'])
    if not re.fullmatch('[0-9]{1,10}',item['timestamp']):
        raise ValueError('Expected MISP epoch string')
    stamp = original_time(int(item['timestamp']))
    if item.get('deleted') is True or item.get('to_ids') is False:
        return 'fail',stamp
    if item.get('deleted') is False and item.get('to_ids') is True:
        return 'pass',stamp
    return 'unknown',stamp


def opencti(item,original_time,timestamp,at,max_age):
    if (item['type']!='indicator' or item['spec_version']!='2.1'
            or not item['id'].startswith('indicator--')):
        raise ValueError('Expected a STIX 2.1 indicator')
    identifier(item['id'][11:])
    for field in ('modified','created','valid_from','valid_until'):
        if field in item and (type(item[field]) is not str or not item[field].endswith('Z')):
            raise ValueError('Expected UTC STIX timestamps')
    stamp = original_time(item['modified'])
    if original_time(item['created'])>stamp:
        raise ValueError('Inconsistent versions')
    if item.get('revoked') is True:
        return 'fail',stamp
    if item.get('revoked') is not False or not item.get('valid_until'):
        return 'unknown',stamp
    start,end = timestamp(item['valid_from']),timestamp(item['valid_until'])
    if end<=start:
        raise ValueError('Invalid validity interval')
    if end<=at:
        return 'fail',stamp
    # An attestation must not outlive its underlying indicator.
    if start>at or end<=stamp+max_age:
        return 'unknown',stamp
    return 'pass',stamp


def restore(raw,original_time):
    if raw['kind']!='Restore' or raw['apiVersion']!='velero.io/v1':
        raise ValueError('Expected a Velero restore record')
    status = raw.get('status',{})
    if type(status) is not dict:
        raise ValueError('Invalid restore status')
    meta=raw.get('metadata',{})
    if type(meta) is not dict:
        raise ValueError('Invalid restore metadata')
    times=[meta.get('creationTimestamp'),status.get('startTimestamp'),
           status.get('completionTimestamp')]
    present=[v for v in times if v is not None]
    if not present or any(type(v) is not str or not v for v in present):
        raise ValueError('Invalid restore clock')
    stamps=[original_time(v) for v in present]
    precise=[datetime.fromisoformat(v) for v in present]
    if precise!=sorted(precise):
        raise ValueError('Invalid restore interval')
    stamp=stamps[-1]
    if status.get('phase') in ('PartiallyFailed','Failed','FailedValidation') or (
            status.get('failureReason') or status.get('validationErrors')):
        return 'fail',stamp
    if status.get('phase')!='Completed' or not status.get('completionTimestamp'):
        return 'unknown',stamp
    hooks=status.get('hookStatus',{})
    progress=status.get('progress',{})
    groups=[(status,('errors','warnings','restoreItemOperationsAttempted','restoreItemOperationsCompleted',
                     'restoreItemOperationsFailed')),
            (hooks,('hooksAttempted','hooksFailed')),(progress,('totalItems','itemsRestored'))]
    for counts,fields in groups:
        if type(counts) is not dict:
            raise ValueError('Invalid restore details')
        for field in fields:
            if field in counts and (type(counts[field]) is not int or counts[field]<0):
                raise ValueError('Invalid restore count')
    if status.get('errors') or status.get('restoreItemOperationsFailed') or hooks.get('hooksFailed'):
        return 'fail',stamp
    if status.get('errors')!=0 or status.get('warnings')!=0:
        return 'unknown',stamp
    # Optional counters may be omitted. Partial or inconsistent evidence cannot
    # establish success, even if a producer marked the phase Completed.
    attempted=status.get('restoreItemOperationsAttempted')
    completed=status.get('restoreItemOperationsCompleted')
    if attempted!=completed or (attempted and 'restoreItemOperationsFailed' not in status):
        return 'unknown',stamp
    if 'hookStatus' in status and not {'hooksAttempted','hooksFailed'}<=hooks.keys():
        return 'unknown',stamp
    if 'progress' in status and (not progress.get('totalItems') or
                                 progress.get('itemsRestored')!=progress['totalItems']):
        return 'unknown',stamp
    return 'pass',stamp
