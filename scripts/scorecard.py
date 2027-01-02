"""Render an offline acceptance snapshot from actual local test results."""
from pathlib import Path
from scripts.preflight import match_kafka,check_providers,check_services,checked_catalog,check_references,check_resilience,check_console,check_financial,check_custody,check_stream
from legacy.defense import unique_keys
import csv, re, json, html, sys
p = Path

def data(name):
    return [line.split('|') for line in p('ops/' + name + '.txt').read_text().splitlines()]
escape = html.escape

def read(path):
    return json.loads(p(path).read_bytes(),object_pairs_hook=unique_keys)


def receipt_backlog(track,interval_us):
    """Summarize one validated, ordered track against its finite schedule."""
    peak=at_send=in_flight=tail=0
    for i,(start,end) in enumerate(track):
        deadline=(i+1)*interval_us
        # Immediately before this receipt the preceding i batches have
        # finished. Count only deadlines strictly earlier than its timestamp.
        due=min(len(track),(end-1)//interval_us)
        peak=max(peak,due-i)
        if end<=deadline:
            tail+=1
            continue
        tail=0
        if start>=deadline:
            at_send+=1
        else:
            in_flight+=1
    return dict(peak=peak,at_send=at_send,in_flight=in_flight,on_time_tail=tail)


def window_close(captures,track,interval_us):
    """Partition every scheduled batch at the final deadline using client timestamps."""
    if not track or type(interval_us) is not int or interval_us<=0:
        raise ValueError('invalid schedule')
    cutoff=len(track)*interval_us
    totals=dict(uncaptured=0,queued=0,awaiting_receipt=0,confirmed=0)
    previous_capture=previous_receipt=-1
    for i,(saved,(sent,received)) in enumerate(zip(captures,track,strict=True)):
        if not (all(type(v) is int for v in (saved,sent,received)) and
                i*interval_us<=saved<=sent<received and
                previous_capture<saved and previous_receipt<=sent):
            raise ValueError('inconsistent batch timeline')
        previous_capture,previous_receipt=saved,received
        if saved>cutoff:
            totals['uncaptured']+=1
        elif sent>cutoff:
            totals['queued']+=1
        elif received>cutoff:
            totals['awaiting_receipt']+=1
        else:
            totals['confirmed']+=1
    return dict(**totals,drain_us=max(0,previous_receipt-cutoff))


def deadline_states(captures, track, interval_us, pauses):
    """Classify each late receipt by the observed state at its own deadline."""
    window_close(captures, track, interval_us)
    counts = dict(uncaptured=0, paused=0, behind_prior=0, waiting=0, sending=0)
    previous = 0
    for n, (saved, (start, end)) in enumerate(zip(captures, track, strict=True), 1):
        deadline = n * interval_us
        if end > deadline:
            if saved > deadline:
                state = 'uncaptured'
            elif start < deadline:
                state = 'sending'
            elif any(left <= deadline < right for left, right in pauses):
                state = 'paused'
            elif previous > deadline:
                state = 'behind_prior'
            else:
                state = 'waiting'
            counts[state] += 1
        previous = end
    return counts


def overdue_time(captures, track, calls, interval_us, pauses, validation_us):
    """Split only the interval after each deadline through its stored receipt."""
    window_close(captures, track, interval_us)
    windows = []
    last = 0
    for (left, right), duration in zip(pauses, validation_us, strict=True):
        if not (all(type(v) is int for v in (left, right, duration))
                and last <= left < right and 0 < duration <= right-left):
            raise ValueError('inconsistent restart timeline')
        windows.append((left, right-duration, right))
        last = right

    totals = dict(capture=0, prior=0, restart=0, validation=0, waiting=0,
                  reserve=0, request=0, record=0)
    previous = overdue = 0
    for n, (saved, (start, end), (sent, reply)) in enumerate(
            zip(captures, track, calls, strict=True), 1):
        if not (type(sent) is int and type(reply) is int and start < sent < reply < end):
            raise ValueError('inconsistent delivery phases')
        deadline = n * interval_us
        overdue += max(0, end-deadline)
        # Give capture and the preceding receipt priority over concurrent
        # restart work. Count only the part of a phase after the deadline.
        ready = max(saved, previous)
        totals['capture'] += max(0, saved-deadline)
        totals['prior'] += max(0, previous-max(saved, deadline))
        queued = max(ready, deadline)
        waiting = max(0, start-queued)
        for left, checked, right in windows:
            if left < end and start < right:
                raise ValueError('delivery during restart')
            for name, begin, finish in (('restart', left, checked), ('validation', checked, right)):
                elapsed = max(0, min(start, finish)-max(queued, begin))
                totals[name] += elapsed
                waiting -= elapsed
        totals['waiting'] += waiting
        totals['reserve'] += max(0, sent-max(start, deadline))
        totals['request'] += max(0, reply-max(sent, deadline))
        totals['record'] += max(0, end-max(reply, deadline))
        previous = end
    if min(totals.values()) < 0 or sum(totals.values()) != overdue:
        raise ValueError('incomplete overdue accounting')
    return totals


def main(target):
    r = read('evidence/loopback.json')
    tests = p('evidence/regression.txt').read_text()
    count = int(re.search('Ran (\\d+) tests', tests)[1])
    if not tests.strip().endswith('OK') or r['readiness']['production_ready']:
        raise ValueError('verify the evidence first')
    tasks = list(csv.DictReader(p('pilot-backlog.csv').open()))
    details = data('tasks')
    caps = data('capabilities')
    assert len(tasks) == len(details) == 32 and len(caps) == 16
    output = []
    for i,(row,(title,done,remaining)) in enumerate(zip(tasks,details),1):
        name = re.search('^test_' + str(i).zfill(2) + '_\\w+ .* \\.\\.\\. ok$', tests, re.M)[0].split()[0]
        output.append([row['ID'], row['Work item'], row['Proposed owner'], name, done, remaining])
    html_out="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber Engine · Staging report</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f7f9;color:#123143;font:16px/1.5 system-ui,sans-serif}main,.wrap{max-width:1120px;margin:auto;padding:24px}header{background:#102e40;color:white}header a{color:#8de1d5}header span{color:#94ead7;font-weight:700;letter-spacing:1.4px;font-size:13px}h1{font-size:clamp(27px,4vw,44px);line-height:1.1;letter-spacing:-1px;margin:16px 0}h2{margin:32px 0 8px}h3{margin:8px 0}p{max-width:84ch}article,details{border:1px solid #d4dfe4;background:white;border-radius:10px;padding:15px 18px;margin:8px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:10px}strong{display:block;font-size:27px;color:#006359}summary{cursor:pointer;font-weight:650}b{color:#066e64}.hold{color:#854510;background:#fff1d7;border:1px solid #f6d198;padding:14px 18px;border-radius:10px}small{color:#405e6d;overflow-wrap:anywhere}table{background:white;text-align:left;border-collapse:collapse;width:100%;font-size:14px}td,th{vertical-align:top;border-bottom:1px solid #d8e0e4;padding:11px}th{background:#193f52;color:white}td:first-child{font-weight:650}a{color:#006359}nav{display:flex;gap:16px;flex-wrap:wrap}li{margin:6px 0}details p{margin:6px 0} @media(max-width:640px){table,tbody,td,tr{display:block}th,thead{display:none}td{border:none}tr{border-bottom:2px solid #d8e0e4}td:last-child:before{content:'Pending · ';color:#8e4c16}} @media print{details{break-inside:avoid}tr{break-inside:avoid}header{color:#14344b}}</style>
<header><div class="wrap"><span>NEWWAVE &nbsp; / &nbsp; CYBER ENGINE &nbsp; / &nbsp; SYNTHETIC STAGING</span><h1>Isolated staging results</h1>
<nav><a href="#mitre">MITRE assessment</a><a href="#services">Service tests</a><a href="#assess">Fixture tests</a><a href="#limits">Release conditions</a><a href="#caps">16 capabilities</a><a href="#tasks">32 acceptance items</a><a href="https://github.com/munisp/cyber-engine">Source repository</a></nav></div></header><main>
<div class="hold"><b>Production release on hold.</b> Customer approval and vendor acceptance remain pending. These results apply only to synthetic data and isolated local services.</div><section class="grid">"""
    native = read('evidence/services.json')
    resilience=read('evidence/resilience.json')
    check_resilience(resilience)
    stopped,elected,checked,acked=resilience['kafka']['recovery_marks_us']
    custody=read('evidence/custody.json')
    check_custody(custody)
    pg,kafka=resilience['postgres'],resilience['kafka']
    losses = [f"{w['phase']} / {r['tenant']} / {r['outcome']} / {'closing' if r['ranges'] else 'opening'}"
              for w in kafka['write_checks'] for r in w['readers']
              if r['outcome'] in ('watermark_lost','leader_changed')]
    cluster = read('evidence/cluster.json')
    live = data('service-checks')
    components = sum(len(names.split(', ')) for _,names,_ in live)
    check_services(native,cluster)
    match_kafka(native,resilience)
    scan = r['assessments']
    decisions = r['release_review']
    if (decisions['release']!='held' or decisions['production_accepted']!=0 or
            decisions['examined_locally']!=len(r['readiness']['pending'])):
        raise ValueError('inconsistent release hold')
    desk=read('evidence/desk.json')
    check_console(desk)
    finance=read('evidence/financial.json')
    check_financial(finance)
    nigeria = finance['nigeria']
    finance = finance['ghana_senegal']
    providers = read('evidence/providers.json')
    check_providers(providers)
    stream = read('evidence/stream.json')
    check_stream(stream)
    for value,title in [(count,'Python tests passed'),(scan['checks'],'scheduled checks exercised'),(r['sampled_reads']['completed'],'successful HTTPS reads'),(r['business_recovery']['lost_committed_rows'],'lost synthetic settlement rows')]:
        html_out += f'<article><strong>{value}</strong>{title}</article>'
    catalog = checked_catalog(p('config/mitre.json').read_bytes())
    detection = read('evidence/mitre.json')
    review = read('evidence/frameworks.json')
    linked = sum(v['synthetic_links'] for v in review['domains'].values())
    check_references(detection,review,{d:read('evidence/'+d+'.layer.json')
                                       for d in ('enterprise','mobile','ics')},catalog)
    html_out += f'''</section><h2 id="mitre">MITRE alignment and evidence</h2>
    <p><b>Compliance and control effectiveness remain unassessed.</b> The references below describe the project crosswalk. The denominator includes both parent techniques and sub-techniques. It is not a risk score.</p>
    <table><thead><tr><th>Catalog</th><th>Mapped IDs</th><th>Reference set</th></tr></thead><tbody>'''
    for name,values in catalog['domains'].items():
        title = name.upper() if name=='ics' else name.title()
        html_out += f"<tr><td>ATT&amp;CK {title} {catalog['attack_version']}</td><td>{values['mapped']}</td><td>{values['active']} active IDs</td></tr>"
    html_out += f'''<tr><td>ATLAS {catalog['atlas_version']}</td><td>{len(catalog['mapped_by_domain']['atlas'])}</td><td>{len(catalog['atlas_ids'])} reference IDs</td></tr>
    <tr><td>D3FEND {catalog['d3fend_version']}</td><td>{len(catalog['candidates'])} candidates</td><td>{catalog['d3fend_ids']} reference IDs</td></tr></tbody></table>
    <h3>ARTEX defensive review</h3><p>pySigma and YARA-X checked {detection['gateway_observations']} synthetic gateway observations. The same header indicator triggered both rules and opened {detection['review_cases']} review case. A second review counted one open synthetic runtime alert on the same asset and excluded the alert on another asset. A header can be forged and timestamps cannot establish attribution. No raw header was retained. No offensive software ran.</p>
    <p>A completed exercise comparison linked one signal, found one mapped item without evidence and identified one unmapped item. No case was automatically closed. A separate exercise linked {linked} synthetic signals across four domains and validated {review['schema_checked_objects']} Attack Flow objects. Four draft reports draw on CTI Blueprints. INFORM and Engage inventories require independent assessment.</p>
    <details><summary>Inspect the {len(catalog["contexts"])} context mappings</summary><table><thead><tr><th>Domain</th><th>Topic</th><th>Technique IDs</th><th>D3FEND candidates</th></tr></thead><tbody>'''
    for row in catalog['contexts']:
        html_out += '<tr>'+''.join('<td>'+escape(x)+'</td>' for x in [row['domain'].upper(),row['topic'],', '.join(row['attack']) or 'Context only',', '.join(row['d3fend'])])+'</tr>'
    html_out += f'''</tbody></table></details>
    <p><a href="https://github.com/munisp/cyber-engine/blob/main/ops/mitre.md">Assessment method and sources</a> &nbsp; / &nbsp; <a href="https://attack.mitre.org/software/S9069/">MITRE S9069</a> &nbsp; / &nbsp; <a href="https://ctid.mitre.org/projects/cti-blueprints/">CTI Blueprints</a></p>
    <h2>Continuous risk and assurance</h2>
    <h3>Financial evidence recovery</h3>
    <p>In the Ghana and Senegal fixtures, {finance['tenants']} senders stopped immediately after acceptance.
    After correction and API restart, the original signed extracts recovered {finance['recovered_receipts']} receipts.
    The API rejected {finance['conflicts_rejected']} conflicting retries and {finance['revoked_retries_denied']} retries after withdrawal.
    A missing commission receipt prevented a report substitution in the Senegal fixture.</p>
    <p>Two new Nigerian mandates covered a fictional deposit bank and payment service provider.
    The senders recovered {nigeria['recovered_receipts']} original receipts after restart.
    Offline review after withdrawal matched both corrected closures and preserved
    {nigeria['profiles']['psp']['outstanding']} unresolved payment provider window.
    The audit heads stayed unchanged. A single operator controlled the local keys.</p>
    <p>The browser displayed the Senegal delivery gap and hid the details after withdrawal.
    A separate Nigerian settlement review remained closed across a restart. These are synthetic reviews.
    No financial institution or regulator received a submission.</p>
    <h3>AI agent assurance</h3>
    <p>The browser reviewed {desk['agent_review']['controls']} checks using a signed synthetic observation.
    Duplicate delivery preserved the receipt. The reviewer authorized local counts and the analyst completed
    one read. The owner withdrew access. A repeated request after restart returned HTTP {desk['agent_review']['restart_denial']}.
    No model, skill or external clearance service ran. These checks are separate from the portfolio score.</p>
    <p>The separate Chromium and Keycloak exercise used {desk['accounts']} synthetic accounts.
    Before remediation, the browser fixture scored {desk['score']} out of 100 with {desk['coverage']}% coverage
    across {desk['checks']} enrolled pairs. These figures concern one synthetic portfolio. They do not grade the product or a real organization.
    A restart retained both audit receipts and invalidated the browser session.</p>
    <h2 id="services">{components} components exercised locally</h2>
    <p>Each provider used one approved asset. The table counts successful permission checks during the local drill.
    Retries can increase these counts. They do not measure coverage. Each row represents one synthetic observation.
    Read delays measure seconds from each scheduled evaluation to its signed analyst receipt,
    in order before the stop, after recovery and at the next evaluation.</p>
    <table><thead><tr><th>Provider</th><th>Confirmed grants</th><th>Assessment</th><th>Open cases</th><th>Runs without a report</th><th>Repeat references</th><th>Offline past due (s)</th><th>Recovery (s)</th><th>Next interval (s)</th><th>Read delays (s)</th></tr></thead><tbody>'''
    for key,name in [('misp','MISP'),('opencti','OpenCTI'),('wazuh','Wazuh Indexer'),('velero','Velero CLI')]:
        row=providers['checks'][key]
        quality=row['chain']['history']['quality']
        html_out += (f"<tr><td>{name}</td><td>{row['bound_grants']}</td>"
                     f"<td>{escape(row['result'])}</td><td>{row['review_cases']}</td>"
                     f"<td>{quality['reasons']['missing']}</td><td>{quality['repeat_references']}</td>"
                     f"<td>{row['cadence']['offline_past_due_seconds']}</td>"
                     f"<td>{row['cadence']['recovery_seconds']}</td>"
                     f"<td>{row['cadence']['following_seconds']}</td>"
                     f"<td>{', '.join(map(str, row['cadence']['active_read_lag_seconds']))}</td></tr>")
    html_out += f'''</tbody></table>
    <p>OpenCTI readers recovered the signed lifecycle in four fresh processes. Both application restarts and the handoff to the restricted reader preserved the original revision. The local drill does not establish independent custody.</p>
    <p>The local API stayed offline across a scheduled deadline. Two signed checkpoints showed the same audit head. Recovery time starts at the second checkpoint. The next review was due 60 seconds after recovery. Missing counts show runs before the first report arrived. Repeat references use the original observation time and add no independent evidence. Each case remained open for review.</p>
    <p>After withdrawal, a fresh process matched three scheduled evaluations and four analyst status receipts per provider against a quarantined ledger. It rejected a replacement enrollment, exchanged keys, an incorrect archive digest and a newly signed archive with the last two receipts exchanged. One operator controlled the keys. The copies stayed offline.</p>
    <p>For the same four providers a separate offline review matched
    {sum(row['cadence']['offline_replay']['provenance']['matched_grants'] for row in providers['checks'].values())}
    authorization receipts to four signed deliveries and their evaluation histories. No live journal was needed.
    One local operator controlled the verification inputs. Independent custody remains pending.</p>
    <p>Each schedule review rechecked six files. Each delivery review rechecked four.
    Both used a disposable ledger copy. A write-ahead log beside the original stopped the
    schedule review and a rollback journal stopped the delivery review.</p>
    <p>Each provider also had an encrypted snapshot bound to its original bundle by a sixth signing key.
    The offline reviewer matched {sum(row['cadence']['offline_replay']['snapshot']['revoked_plans'] for row in providers['checks'].values())}
    owner withdrawals across the four copies. A second valid backup of the same ledger failed the original digest check.
    Each verifier rechecked seven private inputs across replay, including both tenant keys.
    Removing the assessed asset or changing pending acceptance blocked each offline review.
    Each offline reviewer stopped a writer midway through each file and again after file sync.
    Neither interruption published a file. Separate exits tested loss of acknowledgement after publication.
    The incomplete journal yielded no findings. Confirmation preserved the recorded receipt.
    No restored enrollment resumed. The snapshot review counts the same four observations.</p>
    <p>The lab forcibly interrupted the local MISP database after each withdrawal.
    Recovery and verification took
    {providers['checks']['misp']['provider']['reader']['storage_interruptions']['one_withdrawn']['verified_ms']} ms
    with one reader withdrawn and
    {providers['checks']['misp']['provider']['reader']['storage_interruptions']['both_withdrawn']['verified_ms']} ms
    with both withdrawn. Both private records survived on the same storage.</p>
    <p>Fresh processes reopened the encrypted MISP export {providers['checks']['misp']['provider']['recovery']['export_opens']} times.
    The lab discarded one response after its headers and restarted the local importer.
    Two verified imports produced one assessment observation. The supervisor retained the recovery key.</p>
    <p>The local Wazuh Indexer drill checked its cluster identity
    {providers['checks']['wazuh']['provider']['lifecycle']['cluster_checks']} times.
    The separate OpenCTI search backend checked its own identity
    {providers['checks']['opencti']['provider']['search']['lifecycle']['cluster_checks']} times.
    Checks bracket each process lifetime. Six planned exits and two deliberate interruptions
    were observed. These are local process checks and do not prove host failover.</p>
    <p>Wazuh Indexer verified the index identity around {providers['checks']['wazuh']['provider']['isolation']['generation_bound_reads']} local reads.
    The reader discarded a control result when the index changed during collection.
    Fresh verifier processes recovered the signed revision {providers['checks']['wazuh']['provider']['receipt']['verified_restarts']} times.
    The first signing process stopped before receipt publication. The second stopped after writing the receipt.
    The supervisor rejected the earlier checkpoint and used its retained digest to verify the completed attempt.
    Independent custody remains open.
    The Indexer denied all three certificate pairs before reassignment.
    Verification took {providers['checks']['wazuh']['provider']['rotation']['cutover_ms']} ms for the role change
    and {providers['checks']['wazuh']['provider']['rotation']['restart_ms']} ms to verify the new roles after forced process loss.
    After withdrawal and a second forced stop, checking both retained revisions and all six access denials took
    {providers['checks']['wazuh']['provider']['rotation']['withdrawn_ms']} ms including recovery. Only one synthetic SCA observation entered assessment.</p>
    <p>The Wazuh initializer verified both synthetic records in each tenant index
    before the final stop, after recovery and again after the six denials.
    Across these checks it matched
    {sum(item['realtime'] for item in providers['checks']['wazuh']['provider']['rotation']['retained_checks'].values())}
    real-time reads and
    {sum(item['refreshed'] for item in providers['checks']['wazuh']['provider']['rotation']['retained_checks'].values())}
    reads from the refreshed indexes. Repeated checks cover the same four records.</p>
    <p>After both readers were withdrawn, the lab restored an etcd snapshot into a new directory.
    The recovered API matched {providers['checks']['velero']['provider']['snapshot']['metadata_revisions']}
    synthetic Velero object revisions and
    {providers['checks']['velero']['provider']['snapshot']['matched_audit_ids']} audited access denials.
    Snapshot export took {providers['checks']['velero']['provider']['snapshot']['export_ms']} ms.
    Restore took {providers['checks']['velero']['provider']['snapshot']['restore_ms']} ms.
    Starting, checking and stopping the copy took
    {providers['checks']['velero']['provider']['snapshot']['startup_and_review_ms']} ms.
    The Velero controller did not run. Workload recovery remains unknown.</p>
    <p>Fresh local processes recovered signed Velero object identities {providers['checks']['velero']['provider']['receipts']['fresh_process_reads']} times. A changed reader binding and a swapped namespace were rejected. The parent retained the original verification key and digests. The lab rejected byte-identical replacements of the reader configuration and the signed receipt. Velero recorded {providers['checks']['velero']['provider']['backup']['metadata_reads']} named Backup metadata reads across {providers['checks']['velero']['provider']['backup']['verified_pairs']} restore reads.
    The CLI classified the separate synthetic control as {providers['checks']['velero']['provider']['failure_control']['result']} before and after restart. Only the default record reached assessment. Its outcome stayed unknown.
    The lab discarded a CLI result when both local servers stopped before confirmation. Recovery and a fresh verified read took {providers['checks']['velero']['provider']['interruption']['recovery_ms']} ms including checks that the retired reader still lacked access to both objects.
    Kubernetes audit metadata corroborated {providers['checks']['velero']['provider']['audit']['matched_pairs']} completed read sequences and {providers['checks']['velero']['provider']['audit']['withdrawal_denials']} denials after withdrawal. These records describe API access only.
    The third Backup check follows Restore confirmation. Losing Backup permission alone stopped the control read even with Restore access intact. A changed Backup, a revised or replaced Restore and withdrawn read access each blocked the affected result. No controller restored data.</p>
    <p>The service drills used upstream servers, command-line tools and libraries. The main service drill produced four passing observations and two deliberate failures. The provider drill added one pass, two deliberate failures and one unknown. Each of the four paths blocked a changed case or unexpected link while the grant was active. The metrics endpoint also refused each inconsistent snapshot. After the test edit was reversed, the original case list and case counts returned and each report replayed as a duplicate. MISP denied four cross-organization reads and four existence checks across a PHP restart. Across four subsequent database restarts with empty caches, the withdrawn keys remained blocked. The second reader retained access until its own key was withdrawn. The excluded fixture failed three comparisons after changes to its event timestamp, attribute timestamp and local row ID. After a fifth database restart both keys remained blocked and the selected record still matched. A fresh process verified the signed Core revision after six restarts and both matching imports. The supervisor retained the digest and public key locally. The dedicated Wazuh Indexer denied four cross-tenant reads and four searches across a restart. Four additional reads of excluded documents in the same tenant indexes returned no record. The original revision check rejected a replacement with identical visible fields. After a second restart the withdrawn role remained blocked and the other reader retained the original revision. OpenCTI returned the same indicator lifecycle and document revision after a planned restart and forced process loss. The application used separate certificates to check the index and the document revision. The document role returned only the selected internal identifier in the source. Both roles remained denied at five checkpoints after withdrawal. From interruption to the verified third read took {providers['checks']['opencti']['provider']['recovered_ms']} ms. This excludes subsequent delivery and review. Before and after the Indexer restart the reader received eight fields for one approved indicator, the second indicator stayed hidden and the retired service account remained blocked. A separate observer checked the index identity around each read. After withdrawal and a second restart the reader and observer remained blocked. The original revision rejected an identical rewrite of the excluded control. The three flagged observations each had a review case. An initial evaluation before OpenCTI delivery recorded missing evidence. The later pass updated the evidence on the same open case. The lab confirmed this link again in the recovered tenant copy. Each of four providers recovered a signed queue before submission, after acceptance and after receipt reconciliation. Each retained one observation. At both interruption points each provider required the observer proof for recovery. A missing proof and an incorrect grant history digest each blocked reconstruction. After withdrawal, the verifier matched the signed grant history to the original observation and rejected signed copies with an omitted grant, reversed order or a changed deadline. After withdrawal, each journal and its matching assessment history agreed at a signed tenant checkpoint. Delivery and signing rejected six damaged copies per provider. Offline review also rejected the four damaged copies with completed queues. After re-enrollment, all four refused the prior plain and signed reports and recorded zero new observations. Each quarantined copy preserved both withdrawals and the delivery receipt. All four rejected a substituted receipt and a reactivated enrollment. After a separate restart with an edited enrollment, each scheduler refused the run. Peer requests succeeded and the affected tenant ledger stayed unchanged. No customer systems participated.</p>
    <p>In the separate HTTPS exercise the server accepted a report when the signature file changed during the reply. The relay withheld confirmation. A verified retry returned a duplicate and the tenant retained one observation.</p>
    <p>Across four native exports, the relays withheld {sum(len(v['signed_queue']['direct_receipts']['withheld']) for v in providers['checks'].values())} duplicate confirmations after file replacement during the reply. With stable files, {sum(v['signed_queue']['direct_receipts']['stable_replays'] for v in providers['checks'].values())} retries confirmed duplicates. Each reply matched a separate tenant audit entry.</p>
    <p>The direct relays stopped {sum(len(v['signed_queue']['publication']['direct_replacements_blocked']) for v in providers['checks'].values())} attempts after input replacement during authorization. Across the four queues, {sum(len(v['signed_queue']['replaced_while_pending']) for v in providers['checks'].values())} replacements during duplicate responses left the reservation pending on read-only reopen. Both delivery signatures used the same checked export bytes. Each native export reached a private inbox through the signed publisher. Replacing a signature during the final grant stopped publication before JSON became visible. Retrying preserved the signature and staging created no server observations.</p>
    <p>Each relay rejected missing and mismatched publisher markers before reservation. Replacing either the signature or the marker during separate delivery retries left the reservation pending. A fresh attempt verified the signed bytes and reconciled the duplicate. Each provider drill verified six planned API shutdowns. Each provider queue restarted twice with both tenant ledgers checked against signed receipts. After the report committed, the API refused to restart with the earlier receipts. Each renewal linked the active tenant to its prior signed position and retained the idle tenant’s original receipt. The two-tenant stream drill advanced both positions before forced termination and checked them on restart. In both drills, each growing ledger required a separate reviewer signature. Restart with a substituted reviewer key failed before serving. One local operator controlled both roles. Independent approval remains pending.</p>
    <p>The synthetic collector drill kept three reservations pending after signature loss or a missing or mismatched confirmation. Verified retries reconciled all three without additional observations.</p>
    <p>One publisher stopped after installing a signature and the relay waited. The second stopped after installing a complete pair. Both retries preserved existing files. The relay handled delivery separately. Before restart each owner paused its plan. Missing and swapped checkpoints blocked startup. Both paused histories matched their signed heads before and after restart. Both collectors were denied until owner resume. The two tenants resumed at sequence 33 and each verified 64 ordered observations and receipts. A deleted receipt stopped one relay at 32 observations while its peer reached 64. Signed recovery let the affected relay finish. One retry produced the first acceptance and the other confirmed a duplicate. Both rejected stale and cross-tenant backups. Both tenants rejected a swapped journal marker during offline review, archive comparison and backup signing after withdrawal. Each tenant resumed an assessment backlog and evaluated 21 failures and 10 unknowns in order before the final pass at sequence 64. Of 128 reports, {sum(t['quality']['distinct_references'] for t in custody['tenants'].values())} were referenced at least once and {sum(t['quality']['superseded_passes'] for t in custody['tenants'].values())} passing reports were superseded before evaluation. After withdrawal, an offline process recovered each tenant database and signed delivery journal without using either original store. Both recovered histories matched the original assessments. Earlier snapshots, peer archives and incorrect snapshot digests were rejected. A single operator controlled all staging keys. Independent custody remains pending.</p>
    <table><thead><tr><th>Path</th><th>Components</th><th>Observed behavior</th></tr></thead><tbody>'''
    for row in live:
        html_out += '<tr>'+''.join('<td>'+escape(x)+'</td>' for x in row)+'</tr>'
    html_out += '''</tbody></table><p><b>Still pending</b> &nbsp; Wazuh manager and agents, managed intelligence feeds, Velero controller recovery, Falco runtime monitoring, managed identity, high availability and independent review. <a href="https://github.com/munisp/cyber-engine/blob/main/ops/services.md">Service test guide</a></p>
    <h2 id="assess">Separate fixture regression</h2>'''
    summary = scan['first']
    totals = {k:list(summary.values()).count(k) for k in ['pass','fail','unknown','deferred']}
    html_out += f"""<p>Of the {len(summary)} deliberately mixed test inputs, {totals['pass']} passed, {totals['fail']} failed and {totals['unknown']} were unknown. The failed controls test whether the service can identify issues. All results apply to synthetic tenants.</p>
    <table><thead><tr><th>Check</th><th>After report intake</th><th>Interpretation</th></tr></thead><tbody>"""
    notes = {
        'image-inventory':'Two duplicate Trivy rows represented one high-severity item.',
        'package-review':'The Grype extract contained one low-severity package match.',
        'exposure-review':'A completed Greenbone export contained a high-severity result.',
        'findings-review':'The DefectDojo export was incomplete. The worker withheld a pass.',
        'cloud-findings':'One ScoutSuite service control had a flagged item.',
        'dependency-review':'The supplied project metrics reported no open dependency findings.',
        'infrastructure-review':'The Checkov example completed with one passing check.',
        'cloud-controls':'The Prowler example reported a passing policy check.',
        'misp-attribute':'The synthetic attribute lacked an explicit deletion flag.',
        'indicator-lifetime':'The synthetic STIX indicator covered the freshness interval.',
        'restore-report':'A synthetic Velero record reported partial failure.',
        'access-policy':'A new passing OPA decision triggered a recheck. The case remained open for a reviewer.',
        'backup-current':'The snapshot exceeded the freshness limit.',
        'workload-policy':'A warning in the sample policy report cannot establish a pass.',
        'gateway-reporting':'No recent event for the enrolled gateway asset.',
        'database-reporting':'No recent event for the enrolled database asset.',
        'build-policy':'An existing SARIF report contained a policy result for review.',
        'sbom-inventory':'The local CycloneDX inventory included names and versions.'}
    for control, outcome in sorted(summary.items(),key=lambda e:(['fail','unknown','deferred','pass'].index(e[1]),e[0])):
        color = {'pass':'#006359','fail':'#962a38','unknown':'#8a4800','deferred':'#345568'}[outcome]
        explanation = notes.get(control,'An event was received within the coverage window.' if control.endswith('reporting') else 'The test attestation met this policy.')
        html_out += f'<tr><td>{escape(control.replace("-"," ").capitalize())}</td><td style="color:{color}"><strong style="color:inherit;font-size:14px">{outcome.upper()}</strong></td><td>{explanation}</td></tr>'
    html_out += f"""</tbody></table><p>The worker ran {scan['runs']} times without a manual run command. The first evaluation opened {len(scan['late_reports'])} cases for missing reports. After all reports arrived and the access policy was corrected, {scan['overview']['awaiting_review']} passing results still required review. The API rejected closure against a replaced report (HTTP {scan['review']['stale_closure']}) and required another verification. Revoking the plan blocked new collection. The second tenant stayed disabled. Nineteen report formats and four event streams were tested in addition to the original {len(r['synthetic_profiles'])} event profiles.</p>
    <p><a href="https://github.com/munisp/cyber-engine/blob/main/ops/assessments.md">Enrollment and workflow guide</a></p>
    <h2>Fixture and recovery test details</h2><p>Two test tenants used separate databases and keys. Local package inventory and a real file change fed the API. The exercise linked four behavior patterns, obtained approval, applied and rolled back a local decision, checked a replay and closed one case. The separate policy endpoint used a test double.</p>
<p>Three quarantined restores covered approval, replay after dispatch and rollback. The first had one pending action and no receipt. Each later copy held one receipt. All three detected an edited decision or receipt. Recovery refused the earlier applied copy against the later rollback head. This test retained the head locally. Independent custody is pending.</p>
<p>Separate response-loss trials closed an HTTPS reply after successful headers, once per tenant. The other sender finished {sum(r['peer_batches_after_loss'] for r in stream['lost_replies'].values())} more batches across the two trials. Separate processes verified four encrypted copies against the stopped histories. Both interrupted submissions appeared in the ledgers. Their receipts remain unknown and neither can retry automatically. These batches are excluded from the paced totals.</p>
<p>After the reviewer and its handoff supervisor exited, fresh offline reviewers matched {sum(r['after_exit']['matched_receipts'] for name in ('interrupted_senders','partial_senders') for r in stream[name]['tenants'].values())} existing receipts in the two interruption drills. Each verifier rejected a different tenant, changed digest, different authority, missing or truncated endorsement and alternate encrypted snapshot. The lab driver remained available. All stopped histories still require review. These are the same deliveries counted below.</p>
<p>In the two interruption drills, {sum(r['handoff']['copy_exit']==75 for name in ('interrupted_senders','partial_senders') for r in stream[name]['tenants'].values())} replacement processes refused copied sender stores before refill. The supervisor compared the original files across offline review and the replacement checked the same prefix again before the next claim. The supervisor remained available throughout.</p>
<p>In a separate delivery drill, both senders exited after recording their first receipt. Each replacement preserved two saved batches, recovered one acknowledged batch and appended the third batch from the frozen export. It received no position from its predecessor. One stopped before sending batch two and the other stopped after receiving its response headers. The signed histories showed one and two committed events respectively. Each sender saved only one receipt. Both unresolved batches require review. The API denied both revoked tokens after restart.</p>
<p>Before each pause, at final close and on both sides of the last sender reopen,
the supervisor compared delivery files with their original local revisions.
Each tenant finished with {stream['witness']['delivery_origins']['harbor']['closing']['delivery_files']}
claims and tags combined, {stream['witness']['delivery_origins']['harbor']['closing']['journal_files']}
witness and pin files and three manifest files. These checks share one supervisor.</p>
<p>Across two synthetic tenants, {stream['batches']} paced batches delivered {stream['rows_per_tenant']} events per tenant in {stream['duration_seconds']} seconds with {stream['clean_restarts']} clean API restarts. The 95th percentile batch duration was {stream['p95_batch_ms']} ms. Both ledgers verified. Offline review matched {sum(t['verified_capture_pins'] for t in stream['crash_recovery']['sender_history'].values())} stored batch digests separately from API receipts. It also checked {sum(t['verified_witness_records'] for t in stream['crash_recovery']['sender_history'].values())} signed journal entries across the two tenants. One operator controlled all three key roles. After a separate forced API stop, the two offline restores recovered {sum(stream['crash_recovery']['recovered'].values()):,} events. Each rejected a missing event and a changed hold flag. Before restoration, signed sender records and saved API tags matched {sum(t['matched_receipts'] for t in stream['crash_recovery']['sender_history'].values())} ordered batch receipts across both tenants. At the same signed checkpoints, the reviewer recomputed {sum(t['retention']['reverified_batches'] for t in stream['crash_recovery']['sender_history'].values())} complete batch receipts from stored payloads. Retired events totaled {sum(t['retention']['retired_events'] for t in stream['crash_recovery']['sender_history'].values())}. Only Harbor had an active hold. The separate Kubernetes audit-file drill matched {sum(t['history']['matched_receipts'] for t in cluster['tenants'].values())} tags and rejected swapped tags. No host workloads were monitored. One lab operator controlled the keys.</p>
"""
    html_out += """<table><caption>Batch round trips by tenant and API process lifetime</caption>
<thead><tr><th>Tenant</th><th>Batch range</th><th>p95 (ms)</th><th>Maximum (ms)</th><th>Above 600 ms</th></tr></thead><tbody>"""
    for tenant, groups in stream['latency_windows'].items():
        for row in groups:
            start=row['first_batch']
            html_out += (f"<tr><td>{escape(tenant)}</td><td>{start}–{start+row['batches']-1}</td>"
                         f"<td>{row['p95_ms']:.2f}</td><td>{row['max_ms']:.2f}</td>"
                         f"<td>{row['above_interval']}</td></tr>")
    html_out += f"""</tbody></table><p>The sender scheduled one batch per tenant every 600 ms.
Batch duration includes local readback, claim and receipt storage. It excludes restart downtime. The interval describes the test schedule. Production targets remain open.</p>
<h3>Recovery from the pre-interruption copy</h3>
<p>A separate local process checked {sum(r['matched_receipts'] for r in stream['crash_recovery']['pre_loss_images'].values())}
receipts against the encrypted tenant snapshots, original sender journals and retained final digests.
The reviewer and custodian signatures came from the same lab operator. These are the same deliveries counted above.
No restored database was promoted.</p>
<h3>Local capture while delivery pauses</h3>
<p>Offline review verified {sum(t['verified_capture_seals'] for t in stream['crash_recovery']['sender_history'].values())} capture signatures. In a separate interruption drill, {sum(t['paired_loss_rejected'] for t in stream['interrupted_senders']['tenants'].values())} tenants rejected recovery when an unsent batch and its digest were removed together from a copy. After removing the signature too, {sum(t['triple_loss_rejected'] for t in stream['interrupted_senders']['tenants'].values())} tenants still blocked recovery using the signed count. Before restart, the offline reviewer matched {sum(t['prefix_review']['matched_receipts'] for t in stream['interrupted_senders']['tenants'].values())} receipts across both tenants. Each tenant had one additional saved batch without a receipt and one unverified batch. The original files survived restart. In the four-batch drill, {sum(t['review']['ledger_status']=='committed' for t in stream['partial_senders']['tenants'].values())} of two open claims appeared in the signed ledgers. Both receipts remained unknown. Each tenant had one later signed capture and one unverified batch. The operator retained all signing keys. A capture signature cannot confirm delivery or approve a retry.</p>
<p>Capture time starts at the scheduled slot and ends after the local file and directory sync. Peak unconfirmed batches include requests in flight. The final columns count batches saved during each restart check.</p>
<table><thead><tr><th>Tenant</th><th>Capture p95 (ms)</th><th>Late captures</th><th>Peak unconfirmed</th><th>First pause</th><th>Second pause</th></tr></thead><tbody>"""
    for tenant, row in stream['capture'].items():
        first, second = row['during_restart']
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{row['p95_due_to_disk_us']/1000:.2f}</td>"
                     f"<td>{row['late']}</td><td>{row['peak_unconfirmed']}</td>"
                     f"<td>{first}</td><td>{second}</td></tr>")
    html_out += """</tbody></table>
<h3>Delivery from the scheduled slot through receipt storage</h3>
<p>Both senders kept the original schedule through the two guarded restarts. A receipt arriving more than 600 ms after its slot is late. The last two columns show the first on-time batch after each restart.</p>
<table><thead><tr><th>Tenant</th><th>p95 (ms)</th><th>Worst (ms)</th><th>Late receipts</th><th>After 66</th><th>After 133</th></tr></thead><tbody>"""
    for tenant, row in stream['pacing']['tenants'].items():
        recoveries = ''.join(f"<td>{n if n is not None else 'None in window'}</td>"
                             for n in row['first_on_time_after_restart'])
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{row['p95_due_to_receipt_us']/1000:.2f}</td>"
                     f"<td>{row['worst_due_to_receipt_us']/1000:.2f}</td>"
                     f"<td>{row['missed_slots']} of 200</td>{recoveries}</tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>Delivery at the end of the 120-second schedule</h3>
<p>Each row accounts for 200 batches. A receipt saved exactly at the cutoff counts as confirmed.
Drain time measures the additional wait for the final receipt. A missing receipt at the cutoff leaves the server outcome uncertain.</p>
<table><thead><tr><th>Tenant</th><th>Awaiting capture</th><th>Saved, awaiting send</th>
<th>Sent, awaiting receipt</th><th>Confirmed</th><th>Drain time (ms)</th></tr></thead><tbody>"""
    for tenant, track in stream['pacing']['send_and_receipt_us'].items():
        row=window_close(stream['capture'][tenant]['captured_us'],track,stream['interval_ms']*1000)
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{row['uncaptured']}</td><td>{row['queued']}</td>"
                     f"<td>{row['awaiting_receipt']}</td><td>{row['confirmed']}</td>"
                     f"<td>{row['drain_us']/1000:.2f}</td></tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>Delivery phases for 200 batches per tenant</h3>
<p>Client measurements start after local capture and any wait to resume.
The request includes client work, loopback transport and response validation.
Each column reports a separate 95th percentile. Adding the columns would mix different batches.</p>
<table><thead><tr><th>Tenant</th><th>Reserve (ms)</th><th>Request (ms)</th>
<th>Store receipt (ms)</th></tr></thead><tbody>"""
    for tenant, row in stream['delivery_phases'].items():
        cells = ''.join(f"<td>{row['p95_us'][phase]/1000:.3f}</td>"
                        for phase in ('reserve', 'request', 'record'))
        html_out += f"<tr><td>{escape(tenant)}</td>{cells}</tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Late batches by tenant</h3>
<p>Peak overdue counts scheduled batches past deadline without a stored receipt at the same time.
The next two columns split late receipts by whether the sender still had time when it started.
The final column counts consecutive on-time receipts at the end of the run.</p>
<table><thead><tr><th>Tenant</th><th>Peak overdue</th><th>No time left at send</th>
<th>Late after send</th><th>On-time finish (batches)</th></tr></thead><tbody>"""
    for tenant, track in stream['pacing']['send_and_receipt_us'].items():
        summary=receipt_backlog(track,stream['interval_ms']*1000)
        if summary['at_send']+summary['in_flight']!=stream['pacing']['tenants'][tenant]['missed_slots']:
            raise ValueError('late receipt count mismatch')
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{summary['peak']}</td>"
                     f"<td>{summary['at_send']}</td><td>{summary['in_flight']}</td>"
                     f"<td>{summary['on_time_tail']}</td></tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>Where each late batch was at its deadline</h3>
<p>Each miss appears once. A capture at the deadline counts as saved. A send starting at the
deadline has no time left. Restart checks include shutdown and validation up to resumption.
These observations describe client state and cannot establish the cause of a delay.</p>
<table><thead><tr><th>Tenant</th><th>Capture incomplete</th><th>Saved and paused</th>
<th>Behind prior receipt</th><th>Otherwise waiting to send</th><th>Send started earlier</th></tr></thead><tbody>"""
    for tenant, track in stream['pacing']['send_and_receipt_us'].items():
        states = deadline_states(stream['capture'][tenant]['captured_us'], track,
                                 stream['interval_ms']*1000, stream['pacing']['restart_checks_us'])
        if sum(states.values()) != stream['pacing']['tenants'][tenant]['missed_slots']:
            raise ValueError('incomplete deadline accounting')
        html_out += f"<tr><td>{escape(tenant)}</td>" + ''.join(f'<td>{n}</td>' for n in states.values()) + '</tr>'
    html_out += "</tbody></table>"
    html_out += """<h3>Time past receipt deadlines by tenant</h3>
<p>Each row sums milliseconds past individual batch deadlines. Overlapping late batches
count separately. Time first goes to unfinished capture, then to a prior receipt,
then to restart and validation while queued. Request includes local response checks.
These totals do not measure service downtime.</p>
<table><thead><tr><th>Tenant</th><th>Capture</th><th>Prior receipt</th><th>Restart before validation</th>
<th>Validation</th><th>Other wait</th><th>Reserve</th><th>Request</th><th>Store receipt</th>
<th>Total (ms)</th></tr></thead><tbody>"""
    pacing = stream['pacing']
    for tenant, track in pacing['send_and_receipt_us'].items():
        totals = overdue_time(stream['capture'][tenant]['captured_us'], track,
                              stream['delivery_phases'][tenant]['submit_and_reply_us'],
                              stream['interval_ms']*1000, pacing['restart_checks_us'],
                              [row['validation'] for row in pacing['restart_phases_us']])
        cells = ''.join(f'<td>{value/1000:.3f}</td>' for value in (*totals.values(), sum(totals.values())))
        html_out += f"<tr><td>{escape(tenant)}</td>{cells}</tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Outstanding receipts when sending resumes</h3>
<p>Each row covers the next 67 batches. Overdue counts deadlines strictly before the end of the restart checks.
Saved counts those overdue batches already captured locally by then. Drain time ends at their final stored receipt.
Later misses include deadlines at or after resumption. These client timings cannot establish server downtime.</p>
<table><thead><tr><th>Tenant</th><th>After batch</th><th>Overdue</th>
<th>Saved</th><th>Drain time (ms)</th><th>Later misses</th></tr></thead><tbody>"""
    for tenant, capture in stream['capture'].items():
        for batch, row in zip((66,133), capture['resume_windows'], strict=True):
            html_out += (f"<tr><td>{escape(tenant)}</td><td>{batch}</td><td>{row['overdue']}</td>"
                         f"<td>{row['saved']}</td><td>{row['drain_us']/1000:.2f}</td>"
                         f"<td>{row['later_misses']}</td></tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>When restart checks used the delivery window (ms)</h3>
<p>The gap starts at the later of the two preceding receipts and ends when checks begin.
The next three columns divide each pause at the next batch’s original due time and deadline.
They describe the same pause as the phase table below. Neither capture nor delivery starts early.</p>
<table><thead><tr><th>After batch</th><th>Gap before checks</th><th>Before next batch due</th>
<th>During next slot</th><th>After next deadline</th></tr></thead><tbody>"""
    for batch, row in zip((66,133), stream['pacing']['restart_schedule'], strict=True):
        html_out += f"<tr><td>{batch}</td>"
        for field in ('gap_us','before_due_us','first_slot_us','beyond_first_slot_us'):
            html_out += f"<td>{row[field]/1000:.2f}</td>"
        html_out += "</tr>"
    html_out += "</tbody></table>"
    html_out += f"""<h3>Planned restart timing (ms)</h3>
<p>The replacement interpreters loaded code during ingestion in
{(stream['planned_imports_us'][0][1]-stream['planned_imports_us'][0][0])/1000:.2f} and
{(stream['planned_imports_us'][1][1]-stream['planned_imports_us'][1][0])/1000:.2f} ms.
This work counts toward the original schedule and precedes the pauses.
Each replacement waited for a private signed handoff before guarded startup.
Both planned stops completed application shutdown. For the second pause, two more processes imported the restart checks during delivery.
They took {(stream['refusal_checks']['stale']['imports_us'][1]-stream['refusal_checks']['stale']['imports_us'][0])/1000:.2f} and
{(stream['refusal_checks']['reviewer']['imports_us'][1]-stream['refusal_checks']['reviewer']['imports_us'][0])/1000:.2f} ms respectively.
After shutdown they verified rejection of the stale audit position and the changed reviewer signature.
Import durations can overlap. Successful starts still verify both complete ledgers. The total covers every check until the senders can resume.</p>
<table><thead><tr><th>After batch</th><th>Pin files</th><th>Drain and stop</th><th>Finish file checks</th><th>Reject stale</th><th>Sign</th><th>Reject reviewer change</th><th>Start</th><th>Validate</th><th>Total</th></tr></thead><tbody>"""
    for batch, phase in zip((66,133), stream['pacing']['restart_phases_us'], strict=True):
        html_out += f"<tr><td>{batch}</td>"
        for name in ('pinning','shutdown','file_join','stale_refusal','signing','reviewer_refusal','startup','validation'):
            value = f"{phase[name]/1000:.2f}" if phase[name] else 'N/A'
            html_out += f"<td>{value}</td>"
        html_out += f"<td>{sum(phase.values())/1000:.2f}</td></tr>"
    html_out += "</tbody></table>"
    renewal = stream['renewal']
    phase = stream['pacing']['restart_phases_us'][1]
    drained = stream['pacing']['restart_checks_us'][1][0] + phase['pinning'] + phase['shutdown'] + phase['file_join']
    refused = drained + phase['stale_refusal']
    begin, finish = renewal['review_us']
    overlap = max(0, min(finish, refused) - begin)
    html_out += f"""<p>After batch 133, reading and reviewing both predecessor checkpoints took
    {(finish-begin)/1000:.2f} ms. This included {overlap/1000:.2f} ms within the stale refusal window.
    Approval became eligible {(renewal['approval_us']-drained)/1000:.2f} ms after both file checks and shutdown.
    The Sign column includes any remaining review time after refusal. These intervals are already
    in the pause total. Overlap alone does not measure time saved.</p>"""
    html_out += """<h3>Guarded startup breakdown (ms)</h3>
<p>Startup includes the private listener notification and the subsequent handoff and HTTPS checks.
The notification alone cannot release a sender. Both rows are included in the startup totals above.</p>
<table><thead><tr><th>After batch</th><th>Dispatch</th><th>Wait for listener</th>
<th>Recheck handoff</th><th>HTTPS health and return</th></tr></thead><tbody>"""
    pacing = stream['pacing']
    for batch, marks, notified, phase, (_, end) in zip((66,133), stream['startup_checks'],
            stream['listener_notified_us'], pacing['restart_phases_us'], pacing['restart_checks_us'], strict=True):
        ready = end - phase['validation']
        points = [ready-phase['startup'], marks['dispatched_us'], notified, marks['rechecked_us'], ready]
        html_out += f"<tr><td>{batch}</td>"
        for left,right in zip(points,points[1:]):
            html_out += f"<td>{(right-left)/1000:.2f}</td>"
        html_out += "</tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Inventory verified before resuming delivery</h3>
<p>Each restart checks the full history up to that pause. The second row includes the first.
These are repeated checks of existing deliveries.</p>
<table><thead><tr><th>After batch</th><th>Harbor batches</th><th>Harbor events</th>
<th>Summit batches</th><th>Summit events</th></tr></thead><tbody>"""
    for batch, restart in zip((66,133), stream['guarded_restarts'], strict=True):
        html_out += f"<tr><td>{batch}</td>"
        for tenant in ('harbor','summit'):
            counts = restart['matched_prefix'][tenant]['rebuilt']
            html_out += f"<td>{counts['batches']}</td><td>{counts['events']:,}</td>"
        html_out += "</tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Live checks before delivery resumes</h3>
<p>HTTPS checks ran one tenant at a time. One ledger replay could overlap the other tenant’s HTTPS checks. Overlap is included in both durations. The supervisor rechecked both stores and sealed receipts on every review pass. It matched each audit response and both metrics responses to consecutive ledger entries after the checkpoint. A rejected mixed batch between the metrics reads added no receipt. For each tenant, the supervisor also verified the signed batches due but unsent through the final decision. A new slot during review required checking both queues again. These checks did not issue delivery receipts. Times below are part of validation.</p>
<table><thead><tr><th>After batch</th><th>First tenant</th><th>Harbor HTTPS (ms)</th><th>Summit HTTPS (ms)</th><th>Harbor replay (ms)</th><th>Summit replay (ms)</th><th>Final review (ms)</th><th>Verified reads</th><th>Extra queue checks</th><th>Unsent batches checked per tenant</th></tr></thead><tbody>"""
    for batch, group in zip((66,133), stream['release_checks'], strict=True):
        live = group['live_us']
        html_out += f"<tr><td>{batch}</td><td>{escape(min(live,key=live.get))}</td>"
        ledger = group['ledger_us']
        for start, end in (live['harbor'], live['summit'], ledger['harbor'], ledger['summit'], group['review_us']):
            html_out += f"<td>{(end-start)/1000:.2f}</td>"
        html_out += f"<td>{sum(group['verified_reads'].values())}</td>"
        html_out += f"<td>{len(group['extensions_us'])}</td>"
        html_out += f"<td>{group['verified_backlog']['harbor']['batches']}</td></tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Recovered restart receipts</h3>
<p>Each row covers one serial live check. Times include request and local validation work.
The rejected batch generated no receipt. After the API interruption the supervisor
compared the three signed read references with the quarantined ledger.
The supervisor then exited and the lab removed the original working directory.
Two fresh processes repeated the comparison using the encrypted pre-interruption
copies. Withholding a trust record or substituting a peer receipt or manifest blocked review.
An independently supplied digest selected each tenant anchor. For both journal files the drill stopped
a writer midway through writing, after file sync and after publication.
Only the published pair confirmed, with no rewrite.
One lab operator controlled all inputs. Independent custody remains pending.</p>
<table><thead><tr><th>After batch</th><th>Tenant</th><th>Audit (ms)</th>
<th>Metrics before (ms)</th><th>Mixed rejection (ms)</th><th>Metrics after (ms)</th>
<th>Recovered reads</th></tr></thead><tbody>"""
    for i, group in enumerate(stream['release_checks']):
        for tenant, row in sorted(group['completed_us'].items()):
            recovered = stream['crash_recovery']['retained_reads'][tenant][i]
            html_out += f"<tr><td>{recovered['after_batch']}</td><td>{escape(tenant)}</td>"
            prior = group['live_us'][tenant][0]
            for name in ('audit','before','rejection','after'):
                html_out += f"<td>{(row[name]-prior)/1000:.2f}</td>"
                prior = row[name]
            html_out += f"<td>{recovered['verified_reads']}</td></tr>"
    html_out += "</tbody></table>"
    html_out += """<h3>Interrupted archive publication</h3>
<p>Each tenant used four separate copies. Two stopped before the trust record appeared.
The other writers stopped just before and after directory sync. Read-only confirmation
used a digest retained by the parent. No recovery authorized delivery or demonstrated
power-loss durability.</p>
<table><thead><tr><th>Tenant</th><th>Incomplete copies refused</th><th>Receipts before directory sync</th><th>Receipts after directory sync</th>
<th>Replacement refused</th></tr></thead><tbody>"""
    for tenant, result in sorted(stream['crash_recovery']['publication'].items()):
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{result['incomplete_rejected']}</td>"
                     f"<td>{result['reconstructed']['linked']['receipts']}</td>"
                     f"<td>{result['reconstructed']['published']['receipts']}</td>"
                     f"<td>{result['replacement_rejected']}</td></tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>Inventory reconstructed after supervisor exit</h3>
<p>These are the original deliveries. Offline review grants no permission to resume.</p>
<table><thead><tr><th>Tenant</th><th>Batches</th><th>Events</th><th>Matched receipts</th><th>Signed sender records</th><th>Verified captures</th></tr></thead><tbody>"""
    for tenant, result in sorted(stream['crash_recovery']['supervisor']['tenants'].items()):
        rebuilt = result['rebuilt']
        html_out += (f"<tr><td>{escape(tenant)}</td><td>{rebuilt['batches']}</td>"
                     f"<td>{rebuilt['events']:,}</td><td>{rebuilt['receipts']}</td>"
                     f"<td>{result['delivery']['signed_records']}</td><td>{result['delivery']['verified_captures']}</td></tr>")
    html_out += "</tbody></table>"
    html_out += """<h3>Sender checks during startup</h3>
<p>Local file replay could overlap API shutdown. Checkpoint preparation waited for shutdown and both file checks. Ledger comparisons waited for review. Workers took turns replaying files and comparing ledgers. Each worker checked the original files again on entering its ledger turn. Queue time excludes the wait for checkpoint review. Before resuming, the first audit read for each tenant had to match the final signed position. Overlap is already included in the pause above. Normal delivery remained concurrent. These durations do not measure time saved.</p>
<table><thead><tr><th>After batch</th><th>Tenant</th><th>Signed records</th><th>Matched receipts</th>
<th>Waiting for turn (ms)</th><th>Replay and ledger check (ms)</th><th>During shutdown (ms)</th><th>After shutdown (ms)</th><th>Total before launch (ms)</th><th>Overlap with startup (ms)</th></tr></thead><tbody>"""
    for batch, group in zip((66,133), stream['pacing']['sender_replay'], strict=True):
        matched = stream['guarded_restarts'][0 if batch == 66 else 1]['matched_prefix']
        for tenant, check in sorted(group.items()):
            elapsed = check['replayed_us']-check['first_us'] + check['last_us']-check['joining_us']
            html_out += (f"<tr><td>{batch}</td><td>{escape(tenant)}</td><td>{check['records']}</td>"
                         f"<td>{matched[tenant]['receipts']}</td><td>{check['turn_wait_us']/1000:.2f}</td><td>{elapsed/1000:.2f}</td><td>{check['drain_overlap_us']/1000:.2f}</td><td>{check['post_shutdown_us']/1000:.2f}</td><td>{check['review_overlap_us']/1000:.2f}</td><td>{check['overlap_us']/1000:.2f}</td></tr>")
    html_out += "</tbody></table>"
    html_out += f"""<p>After recovery with 10,000 events per tenant, one signed delivery took {stream['loaded_assessments']['harbor']['signed_delivery_ms']:.2f} ms for Harbor and {stream['loaded_assessments']['summit']['signed_delivery_ms']:.2f} ms for Summit. Harbor passed its policy check. Summit supplied no decision, so its result stayed unknown and opened a review case. Both rejected new grants after revocation. Each timing covers a single sample.</p>
<p>With eight concurrent clients, all 16 authorized metrics responses matched separate audit receipts before and after a forced API stop. Each tenant then appended one new receipt. The slowest took {stream['loaded_metrics']['max_ms']:.2f} ms. The API rejected two logged-out tokens and two cross-tenant requests on both sides of the restart. These samples do not establish a production latency objective.</p>
<p>Eight concurrent clients completed 80 reads. Each response matched its own audit receipt.
Harbor and Summit each verified 40 receipts. Their 95th percentiles were {r['sampled_reads']['tenants']['harbor']['p95_ms']} ms and {r['sampled_reads']['tenants']['summit']['p95_ms']} ms respectively, with a pooled 95th percentile of {r['sampled_reads']['p95_ms']} ms. This short run cannot establish capacity. An encrypted restore preserved one operation for reconciliation. A second drill reconciled three payments in two currencies and denied a restricted appointment read. The separate fixture run used local test responses for provider endpoints.</p>
<h2>Passive event review</h2>
<p>After withdrawal, {r['source_recovery']['passive_review']['history']['matched_receipts']} signed-manifest batches
matched their API receipts and retained records. Replay confirmed the event references in
{r['source_recovery']['passive_review']['history']['confirmed']} evaluations, including two evaluations with both events
at the same second. The initial gap stayed unknown. A repeat evaluation adds no new telemetry.</p>
<h2>Single-host recovery drills</h2>
<table><thead><tr><th>Service</th><th>Observed result</th><th>Scope limit</th></tr></thead><tbody>
<tr><td>Kafka provenance</td><td>Both drills checked the same pinned {native['kafka_origin']['source']} and {native['kafka_origin']['files']} installed files before formatting, before each broker launch and after shutdown. Independent distribution review is pending.</td></tr>
<tr><td>Kafka</td><td>{sum(row['verified'] for row in kafka['tenants'].values())} receipts matched after leader loss and rejoin. All {sum(sum(row['verified_reports'].values()) for row in kafka['write_checks'])} delivery reports matched. Degraded writes confirmed in {kafka['write_recovery_ms']/1000:.3f} s.</td><td>Three brokers shared one host.</td></tr>
<tr><td>Kafka reader routing</td><td>{sum(len(w['routes']) for w in kafka['write_checks'])} readers confirmed current replication before reading. Prior topology replies during leader loss and rejoin were {sum(len(r['observations'])-1 for r in kafka['write_checks'][1]['routes'])} and {sum(len(r['observations'])-1 for r in kafka['write_checks'][2]['routes'])}, respectively.</td><td>Metadata checks give no credit for receipt delivery.</td></tr>
<tr><td>Kafka reader recovery</td><td>Summit closed after verifying 12 of 24 retained receipts. Both readers then verified all 24 each from offset zero. Interrupted range checks ({len(losses)}) — {escape(', '.join(losses)) if losses else 'none observed'}.</td><td>Planned reader closure is separate from broker failure. Replayed receipts are excluded from delivery totals.</td></tr>
<tr><td>Kafka recovery timing</td><td>Stop {stopped/1000:.2f} ms, observe new leaders {(elected-stopped)/1000:.2f} ms, verify prior receipts {(checked-elected)/1000:.2f} ms, publish and check acknowledgements {(acked-checked)/1000:.2f} ms.</td><td>Includes local checks and client waits. The leadership interval measures when the client observed both leaders.</td></tr>
<tr><td>Kafka access</td><td>Both publishers saw their own topic at all three brokers before sending. Initial denials during propagation totaled {sum(state=='denied' for rows in kafka['publisher_observations'].values() for _,state in rows)}. {sum(len(decisions) for phase in kafka['broker_denials'].values() for decisions in phase.values())} broker denials across three phases under mutual TLS. All three brokers denied Harbor metadata after convergence. Observed visible replies during withdrawal: {sum(status=='visible' for _,status in kafka['withdrawal_observations']['after'])}. Summit still read its signed receipt.</td><td>Disposable certificates and new connections only. Independent key custody remains open.</td></tr>
<tr><td>Kafka to PostgreSQL</td><td>Consumers resumed from offsets {kafka['inbox']['harbor']['start_positions'][1]} and {kafka['inbox']['summit']['start_positions'][1]} after promotion. They reconciled {sum(row['committed'] for row in kafka['inbox'].values())} receipts and {sum(row['redeliveries'] for row in kafka['inbox'].values())} deliberate redeliveries.</td><td>One host and a supervised switch. Sender history remained available.</td></tr>
<tr><td>OpenSearch</td><td>Both receipt indexes retained their identities and original documents. A controlled stop, startup and two readbacks took {native['search_recovery']['recovery_ms']} ms. Exact replay left each revision intact. Changed priorities were rejected.</td><td>Single local node. Index permissions and multi-node failover remain unverified.</td></tr>
<tr><td>PostgreSQL</td><td>{sum(row['committed'] for row in pg['tenants'].values())} receipts survived standby promotion. Both pairs checked role-bound TLS 1.3, standby reconnection and replay. The interruption and validation took {pg['recovery_ms']} ms.</td><td>Supervised promotion with no client routing test.</td></tr>
<tr><td>Keycloak readiness</td><td>The browser realm took {desk['issuer_start']['ready_ms']} ms and the gateway realm took {native['issuer_start']['ready_ms']} ms from launch to verified local metadata and signing key. The rollover drill measured {resilience['keycloak']['issuer_start']['initial']['ready_ms']} and {resilience['keycloak']['issuer_start']['rollover']['ready_ms']} ms.</td><td>The browser image build took {desk['issuer_start']['build_ms']} ms during preparation. Readiness excludes the build and copying. All four launches used fresh local realm data.</td></tr>
<tr><td>Keycloak</td><td>Initial issuer handoff took {resilience['keycloak']['handoff_ms']['initial']} ms and rollover took {resilience['keycloak']['handoff_ms']['rollover']} ms. At their respective denials the retired key’s token had {resilience['keycloak']['denial_windows']['retired']['remaining_seconds']} seconds left and the disabled collector’s token had {resilience['keycloak']['denial_windows']['disabled']['remaining_seconds']} seconds left.</td><td>Two disposable realm imports. Human MFA remains pending.</td></tr>
<tr><td>Health monitoring</td><td>Four status changes persisted. A repeated outage produced no additional entry.</td><td>Local journal only. No on-call delivery.</td></tr></tbody></table>
<h2 id="limits">Release conditions</h2>
<p>All {decisions['examined_locally']} evidence reviews were exercised with separate synthetic owner and reviewer identities. For every gate the old signed packet stayed invalid after withdrawal and a new review. Zero gates received production acceptance. The service rejected an outdated decision and kept the second tenant independent.</p>
<table><thead><tr><th>Gate</th><th>Required evidence or decision</th><th>Acceptance</th></tr></thead><tbody>"""
    for name,reason in r['readiness']['pending'].items():
        html_out += '<tr><td>'+escape(name.replace('_',' ').title())+'</td><td>'+escape(reason)+'</td><td>Pending</td></tr>'
    html_out += '</tbody></table><h2 id="caps">Capability coverage</h2><table><thead><tr><th>Function</th><th>Local implementation</th><th>Remaining work</th></tr></thead><tbody>'
    for cap in caps:
        html_out += '<tr>' + ''.join(('<td>' + escape(s) + '</td>' for s in cap)) + '</tr>'
    html_out += '</tbody></table><h2 id="tasks">Acceptance register</h2><p>Open a row to inspect its test, owner and outstanding requirement. Passing a scoped test does not confer production acceptance.</p>'
    for key,title,owner,test,done,pending in output:
        html_out += f'<details><summary><b>{key}</b> &nbsp; {escape(title)}</summary><p>{escape(done)}</p><p><b>Pending</b> &nbsp;{escape(pending)}</p><small>{escape(owner)} &nbsp; / &nbsp; {escape(test)}</small></details>'
    with open('evidence/acceptance.csv','w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['ID', 'Work item', 'Responsible role', 'Passing scoped test', 'Local evidence', 'Remaining acceptance'])
        writer.writerows(output)
    p(target).write_text(html_out + '</main></html>')
if __name__ == '__main__':
    main(sys.argv[1])
