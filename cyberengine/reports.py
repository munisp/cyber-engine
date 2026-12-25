"""Bounded, local projection of already produced reports. No outbound calls."""
from pathlib import Path
import json
import re
import sys
from datetime import datetime

import yaml
from jsonschema import Draft202012Validator
from .catalog import SOURCES
from . import exports, posture
from .store import digest, now
from legacy.defense import unique_keys

PROFILES = ['osquery', 'wazuh-sca', 'kyverno', 'opa', 'restic', 'cyclonedx',
            'asff', 'sarif', 'heartbeat', 'velero-restore', 'misp', 'opencti-stix', *posture.PRODUCERS]
TAG = {'type': 'string', 'pattern': '^[a-z][a-z0-9-]{0,47}$'}
FIELDS = {
    'id': TAG, 'profile': {'enum': PROFILES}, 'source': {'enum': SOURCES},
    'assets': {'type': 'array', 'minItems': 1, 'maxItems': 64,
               'uniqueItems': True, 'items': TAG},
    'max_age': {'type': 'integer', 'minimum': 60, 'maximum': 604800},
    'priority': {'type': 'integer', 'enum': [1, 2]},
    'label': {'type': 'string', 'minLength': 1, 'maxLength': 80},
    'review': {'type': 'string', 'minLength': 1, 'maxLength': 250},
}
POLICY_SCHEMA = {
    'type': 'object', 'required': ['version', 'checks'], 'additionalProperties': False,
    'properties': {'version': {'const': 1}, 'checks': {
        'type': 'array', 'minItems': 1, 'maxItems': 64,
        'items': {'type': 'object', 'properties': FIELDS,
                  'additionalProperties': False, 'required': list(FIELDS)}}}
}

class PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        obj = super().construct_mapping(node, deep)
        if len(obj) != len(node.value):
            raise ValueError('Repeated field in trusted policy bundle')
        return obj

def load_policies():
    path = Path(__file__).resolve().parents[1] / 'ops' / 'policies.yaml'
    bundle = yaml.load(path.read_text(), Loader=PolicyLoader)
    Draft202012Validator(POLICY_SCHEMA).validate(bundle)
    checks = {c['id']: c for c in bundle['checks']}
    if len(checks) != len(bundle['checks']):
        raise ValueError('Duplicate check ID')
    return checks

POLICIES = load_policies()

def timestamp(value):
    if type(value) is int:
        return value
    d = datetime.fromisoformat(value)
    if d.tzinfo is None:
        raise ValueError('Missing timestamp offset')
    return int(d.timestamp())

def aggregate(values):
    if 'fail' in values:
        return 'fail'
    if values and all(v == 'pass' for v in values):
        return 'pass'
    return 'unknown'

def project(check, asset, raw, observed_at, enrollment):
    """Run on the producer side. Discard all raw data and identifiers."""
    policy = POLICIES[check]
    if asset not in policy['assets'] or type(observed_at) is not int:
        raise ValueError('Outside scope')
    def original_time(value):
        stamp = timestamp(value)
        if not 0 <= stamp <= observed_at:
            raise ValueError('Invalid provider timestamp')
        return stamp

    profile = policy['profile']
    if profile in posture.PRODUCERS:
        scope = dict(control=check,asset=asset,enrollment=enrollment)
        return scope | posture.project(profile,raw,original_time,scope)
    if profile == 'heartbeat':
        raise ValueError('Computed only from the bound event stream')
    status = 'unknown'
    if profile == 'osquery':
        # Named snapshot from a pre-existing policy attestation view.
        if raw.get('name') != 'approved_endpoint_baseline' or raw.get('action') != 'snapshot':
            raise ValueError('Unexpected result name')
        observed_at = original_time(raw['unixTime'])
        status = aggregate([{'1': 'pass', '0': 'fail'}.get(v.get('compliant'), 'unknown')
                            for v in raw['snapshot']])
    elif profile=='velero-restore':
        status,observed_at = exports.restore(raw,original_time)
    elif profile=='misp':
        status,observed_at = exports.misp(raw,original_time)
    elif profile=='opencti-stix':
        status,observed_at = exports.opencti(raw,original_time,timestamp,observed_at,policy['max_age'])
    elif profile == 'wazuh-sca':
        sca = raw['data']['sca']
        if (sca.get('type')!='check' or sca.get('policy_id')!='local_baseline'
                or str(sca['check'].get('id'))!='1001'):
            raise ValueError('Expected a single SCA check')
        observed_at = original_time(raw['timestamp'])
        status = {'passed': 'pass', 'failed': 'fail'}.get(sca['check']['result'], 'unknown')
    elif profile == 'kyverno':
        if raw['kind'] in ('Report','ClusterReport'):
            if raw.get('apiVersion') != 'openreports.io/v1alpha1':
                raise ValueError('Unexpected OpenReports version')
        elif raw['kind'] not in ('PolicyReport', 'ClusterPolicyReport'):
            raise ValueError('Expected a policy report')
        values = []
        oldest = observed_at
        for r in raw['results']:
            result = r.get('result')
            values.append(result if result in ('pass', 'fail') else 'unknown')
            if 'timestamp' in r:
                oldest = min(oldest,original_time(r['timestamp']['seconds']))
        observed_at = oldest
        status = aggregate(values)
    elif profile == 'opa':
        if type(raw.get('result')) is bool:
            status = 'pass' if raw['result'] else 'fail'
    elif profile == 'restic':
        # Timestamp of the latest snapshot in an asset-specific export.
        if type(raw) is not list:
            raise ValueError('Expected snapshot array')
        if raw:
            latest = max(timestamp(r['time']) for r in raw)
            if latest > observed_at:
                raise ValueError('Future snapshot')
            observed_at = latest
            status = 'pass'
        else:
            status = 'fail'
    elif profile == 'cyclonedx':
        if raw['bomFormat'] != 'CycloneDX' or raw['specVersion'] not in ('1.4','1.5','1.6','1.7'):
            raise ValueError('Unsupported inventory')
        if raw.get('metadata', {}).get('timestamp'):
            observed_at = original_time(raw['metadata']['timestamp'])
        components = raw['components']
        if type(components) is not list:
            raise ValueError('Expected component array')
        # File references such as Syft's lockfile entry do not carry package versions.
        components = [r for r in components if r.get('type') != 'file']
        complete = all(all(isinstance(r.get(k), str) and r[k].strip() for k in ('name','version'))
                       for r in components)
        status = 'pass' if components and complete else 'fail'
    elif profile == 'asff':
        observed_at = original_time(raw['UpdatedAt'])
        if raw.get('RecordState') == 'ACTIVE':
            status = {'PASSED':'pass', 'FAILED':'fail'}.get(raw['Compliance']['Status'], 'unknown')
    elif profile == 'sarif':
        if raw.get('version') != '2.1.0':
            raise ValueError('Unexpected SARIF version')
        verdicts = []
        for run in raw['runs']:
            completed = run.get('invocations')
            if not completed or any(i.get('executionSuccessful') is not True for i in completed):
                verdicts.append('unknown')
            elif type(run.get('results')) is not list:
                verdicts.append('unknown')
            else:
                verdicts.append('fail' if run['results'] else 'pass')
        status = aggregate(verdicts)
    return dict(control=check, asset=asset, observed_at=observed_at, result=status,
                enrollment=enrollment)

if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('control', choices=sorted(POLICIES))
    p.add_argument('asset')
    p.add_argument('--at', required=True, type=int, help='Original collection time, UTC epoch')
    p.add_argument('--enrollment', required=True)
    args = p.parse_args()
    try:
        body = sys.stdin.buffer.read(4194305)
        if len(body) > 4194304 or not re.fullmatch('[0-9a-f]{64}', args.enrollment):
            raise ValueError()
        raw = json.loads(body, object_pairs_hook=unique_keys)
        print(json.dumps(project(args.control, args.asset, raw, args.at, args.enrollment)))
    except Exception:
        sys.exit('Invalid report, binding or original timestamp. Nothing forwarded.')
