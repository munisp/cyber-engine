"""Constrained offline classifier. Its only output is a queue recommendation."""
from collections import Counter
import json, math
from .store import rows
from .engine import get_case
from .catalog import RULES, PAIRS
# Synthetic, labeled review examples. No raw text, training from live inputs or tool access.
TRAIN={
 'identity':[['secret_flag','identity_anomaly'],['identity_anomaly'],['grant_change','message_report']],
 'runtime':[['process_alert','edge_alert'],['container_alert'],['patch_gap','unsupported'],['affected']],
 'network':[['trust_alert','process_alert'],['bulk_export'],['unexpected_public'],['intel_match']],
 'storage':[['share_change','process_alert'],['restore_failed'],['decoy_touch']]}

def suggest(db, cid):
    c = get_case(db, cid)
    ids = json.loads(c['ids'])
    kinds = [db.execute('SELECT kind FROM event WHERE uid=?', (i,)).fetchone()[0] for i in ids]
    scores = {}
    for label,examples in TRAIN.items():
        count = Counter((word for sample in examples for word in sample))
        scores[label] = sum((math.log((count[k] + 1) / (sum(count.values()) + len(RULES))) for k in kinds))
    override = db.execute("SELECT json_extract(body,'$.basis') FROM review WHERE incident=? AND json_extract(body,'$.action')='correct' ORDER BY seq DESC LIMIT 1",
        (cid,)).fetchone()
    suggestion = max(scores, key=scores.get)
    return {'model':'synthetic-multinomial-nb-1','recommendation':suggestion,'human_override':override[0] if override else None,
        'observations':[{'evidence_id':i,'kind':k,'next_check':RULES[k][3]} for i,k in zip(ids,kinds)],
        'steps':next((p[-1] for p in PAIRS if p[4]==c['title']),[]),'advisory_only':True}
