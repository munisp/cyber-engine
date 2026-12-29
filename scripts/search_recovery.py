"""Single-node OpenSearch continuity for the disposable receipt indexes only."""
import json
import re
from time import monotonic_ns

from cyberengine.bridge import TENANTS, ProjectionMismatch, index, index_path, read_index, revision
from legacy.defense import unique_keys
from scripts.lab import require


def read(lab, path):
    reply = lab.client.get(lab.search + path, follow_redirects=False)
    reply.raise_for_status()
    return json.loads(reply.content, object_pairs_hook=unique_keys)


def identity(value):
    require(type(value) is str and re.fullmatch('[a-zA-Z0-9_-]{22}', value), 'invalid search identity')
    return value


def ready(lab, expected=None):
    def healthy():
        reply = lab.client.get(lab.search+'/_cluster/health')
        return reply.is_success and reply.json().get('status') in ('yellow','green')

    lab.ready('opensearch', healthy)
    cluster = identity(read(lab, '/')['cluster_uuid'])
    require(expected is None or cluster == expected, 'search data path changed')
    return cluster


def stop(lab):
    process = lab.jobs['opensearch']
    require(process.poll() is None, 'search exited before controlled stop')
    require(lab.stop('opensearch') in (0,143), 'search did not shut down cleanly')


def only_hit(page, item):
    """Check exact cardinality and reject a partial or inconsistent result."""
    shards = page['_shards']
    require(page['timed_out'] is False and all(type(shards[k]) is int for k in ('total','successful','failed'))
            and shards['total'] == shards['successful'] > 0 and shards['failed'] == 0,
            'partial search')
    hits = page['hits']
    require(hits['total']['relation'] == 'eq' and type(hits['total']['value']) is int
            and hits['total']['value'] == 1 and len(hits['hits']) == 1, 'unexpected receipt count')
    hit = hits['hits'][0]
    require(type(hit) is dict and 'found' not in hit, 'unexpected search hit')
    return revision(dict(hit, found=True), item)


def observe(lab, items):
    require(set(items) == set(TENANTS), 'missing projection')
    state = {}
    for tenant in TENANTS:
        item = items[tenant]
        require(item['tenant'] == tenant, 'wrong projection')
        path = index_path(lab.search, item)[len(lab.search):]
        settings = read(lab, path+'/_settings/index.uuid')
        uid = identity(settings['receipts-'+tenant]['settings']['index']['uuid'])
        stamp = read_index(lab.client, lab.search, item)
        page = read(lab, path+'/_search?version=true&seq_no_primary_term=true')
        require(only_hit(page, item) == stamp, 'read and search disagree')
        state[tenant] = uid, stamp
    require(len({uid for uid, _ in state.values()}) == len(TENANTS), 'shared index')
    return state


def recover(lab, items, cluster):
    ready(lab, cluster)
    baseline = observe(lab, items)
    started = monotonic_ns()
    stop(lab)
    lab.start_search()
    ready(lab, cluster)
    # A replay could conceal a lost index. Complete both reads before any write.
    require(observe(lab, items) == baseline, 'unrecovered search projection')
    elapsed = (monotonic_ns()-started)//1_000_000
    conflicts = {t:index(lab.client, lab.search, items[t]) for t in TENANTS}
    require(all(code == 409 for code in conflicts.values()), 'replay created a receipt')
    rejected = {}
    for t in TENANTS:
        changed = items[t] | dict(priority=3-items[t]['priority'])
        try:
            index(lab.client, lab.search, changed)
        except ProjectionMismatch:
            rejected[t] = True
        else:
            raise RuntimeError('different priority accepted')
    require(observe(lab, items) == baseline, 'replay changed search projection')
    return dict(recovery_ms=elapsed, cluster_preserved=True, migration_restart=True,
                distinct_indexes=len(baseline), read_before_replay=True,
                tenants={t:dict(version=baseline[t][1][0], replay_status=conflicts[t],
                                same_index=True, same_revision=True, changed_rejected=rejected[t]) for t in TENANTS})
