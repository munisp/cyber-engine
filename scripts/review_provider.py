"""Reconcile a withdrawn provider against a quarantined ledger without a live journal."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3

from cryptography.exceptions import InvalidSignature

from cyberengine.private_files import read_file
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys
from scripts import queue_custody as custody, review_cadence

PURPOSE = 'cyber-engine/provider-recovery/v1'
ROLES = {'producer','custodian','observer','auditor','clock'}
FIELDS = {'purpose','scope','keys','schedule','delivery','grants'}
LIMIT = 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError('inconsistent provider recovery evidence')


def reconcile(cfg, binding, bundle, expected):
    """The separately retained digest anchors all five roles and three signed records."""
    require(type(bundle) is dict and set(bundle)==FIELDS and bundle['purpose']==PURPOSE
            and bundle['scope']==digest(binding) and digest(bundle)==expected)
    keys = bundle['keys']
    require(type(keys) is dict and set(keys)==ROLES and
            all(type(k) is str and re.fullmatch('[0-9a-f]{64}',k) for k in keys.values())
            and len(set(keys.values()))==len(ROLES))
    public = {role:bytes.fromhex(key) for role,key in keys.items()}
    schedule, delivery, grants = bundle['schedule'], bundle['delivery'], bundle['grants']
    require(type(grants) is list and len(grants)==1)
    # The scheduler review requires exactly one reported observation, a withdrawn
    # enrollment, and three scheduled results referring to the same report.
    result = review_cadence.reconcile(cfg,binding,schedule,digest(schedule),
                                      public['auditor'],public['clock'])
    head = schedule['body']['terminal']['body']['head']
    # Confirm verifies the producer manifest, signed drained backup, receipt,
    # observer signatures and ordered grant window in one pinned ledger snapshot.
    rows = custody.confirm(cfg,binding,public['producer'],public['custodian'],delivery,
                           digest(delivery),ledger_head=head,
                           grants=(public['observer'],grants,digest(grants)))
    require(len(rows)==1)
    return dict(**result, provenance=dict(matched_grants=len(grants[0]['body']['tags']),
                deliveries=len(rows), distinct_keys=len(public), same_terminal_head=True,
                journal_required=False, independent_custody=False))


def retain(path, cfg, binding, keys, schedule, delivery, grants):
    """Validate the original independently pinned inputs before exclusive publication."""
    bundle = dict(purpose=PURPOSE,scope=digest(binding),
                  keys={role:key.hex() for role,key in keys.items()})
    bundle.update(schedule=schedule[0],delivery=delivery[0],grants=grants[0])
    raw = canonical(bundle).encode()
    require(len(raw)<=LIMIT)
    # Freeze the exact bytes being verified, including nested caller-owned lists.
    frozen = json.loads(raw,object_pairs_hook=unique_keys)
    require(all(digest(frozen[name])==pin for name,pin in
                [('schedule',schedule[1]),('delivery',delivery[1]),('grants',grants[1])]))
    reconcile(cfg,binding,frozen,digest(frozen))
    return custody.save(path,frozen)


def review(cfg,binding,path,expected):
    raw = read_file(path,LIMIT)
    bundle = json.loads(raw,object_pairs_hook=unique_keys)
    require(canonical(bundle).encode()==raw)
    return reconcile(cfg,binding,bundle,expected)


def review_files(config, binding, bundle, expected):
    return review_cadence.detached_review(
        config, binding, (bundle,), lambda cfg: review(cfg, binding, bundle, expected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config',type=Path)
    parser.add_argument('binding',nargs=4,metavar='SCOPE')
    parser.add_argument('bundle',type=Path)
    parser.add_argument('--expected',required=True)
    args = parser.parse_args()
    try:
        result = review_files(args.config,args.binding,args.bundle,args.expected)
    except (InvalidSignature,sqlite3.Error,OSError,ValueError,KeyError,TypeError,IndexError,
            AttributeError,RuntimeError,OverflowError):
        parser.exit(2,'Review blocked. Preserve the private bundle and ledger.\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    os.umask(0o077)
    main()
