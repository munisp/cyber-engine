"""Offline consistency checks. A valid staging inventory always remains held for production."""
import argparse
import csv
from hashlib import sha256
import io
import json
import math
from pathlib import Path
import re
import subprocess

from cyberengine.assurance import GATES
from cyberengine.stakeholders import LINKS
from cyberengine.reports import POLICIES
from legacy.defense import unique_keys
from scripts.checkpoint import verify
from scripts.issuer_runtime import ARCHIVE, distribution
from scripts.release import contents
from scripts import kafka_runtime, native_inputs


def require(condition):
    if not condition:
        raise ValueError('inconsistent staging evidence')


def integers(values):
    return all(type(value) is int for value in values)


def retained(events, batches, held=False):
    return dict(stored_events=events, retired_events=0, reverified_batches=batches,
                partially_retired_batches=0, fully_retired_batches=0, tenant_hold=held)


def check_pacing(pacing, duration, windows, latency):
    """Recompute the published observations without importing the sender."""
    require(type(pacing) is dict and set(pacing) == {
        'elapsed_us','restart_checks_us','restart_phases_us','sender_replay','send_and_receipt_us','tenants',
        'restart_schedule'})
    elapsed = pacing['elapsed_us']
    require(type(elapsed) is int and 120_000_000 <= elapsed < 2**63
            and round(elapsed / 1_000_000, 2) == duration)
    pauses = pacing['restart_checks_us']
    tracks = pacing['send_and_receipt_us']
    require(type(pauses) is list and len(pauses) == 2)
    require(type(tracks) is dict and set(tracks) == {'harbor','summit'})

    def pair(row, earliest):
        require(type(row) is list and len(row) == 2 and integers(row)
                and earliest <= row[0] < row[1] <= elapsed)
        return row

    phases = pacing['restart_phases_us']
    require(type(phases) is list and len(phases) == len(pauses))
    replays = pacing['sender_replay']
    require(type(replays) is list and len(replays) == 2)
    for index, phase in enumerate(phases):
        start, end = pair(pauses[index], 0)
        require(type(phase) is dict and set(phase) == {
            'pinning','shutdown','file_join','stale_refusal','signing','reviewer_refusal','startup','validation'})
        require(integers(phase.values()) and sum(phase.values()) == end-start)
        for name, value in phase.items():
            skipped = index == 0 and name in ('stale_refusal','reviewer_refusal')
            require(value == 0 if skipped else value > 0)

        ready = end - phase['validation']
        launch = ready - phase['startup']
        replay = replays[index]
        require(type(replay) is dict and set(replay) == set(tracks))
        drain = start + phase['pinning']
        closed = drain + phase['shutdown']
        joined = closed + phase['file_join']
        intervals = []
        for row in replay.values():
            require(type(row) is dict and set(row) == {
                'queued_us','first_us','replayed_us','permitted_us','joining_us','last_us',
                'turn_wait_us','records','review_overlap_us','overlap_us',
                'drain_overlap_us','post_shutdown_us'}
                and integers(row.values()))
            first, last = row['first_us'], row['last_us']
            replayed, joining = row['replayed_us'], row['joining_us']
            queued, permitted = row['queued_us'], row['permitted_us']
            intervals.extend([(first,replayed), (joining,last)])
            require(drain <= queued <= first < replayed <= joined <= permitted <= joining < last <= end
                    and permitted >= launch and row['turn_wait_us'] == first-queued+joining-permitted
                    and row['records'] == (133,267)[index]
                    and row['drain_overlap_us'] == max(0,min(replayed,closed)-first)
                    and row['post_shutdown_us'] == max(0,replayed-max(first,closed))
                    and row['review_overlap_us'] == max(0,min(replayed,launch)-first)
                    and row['overlap_us'] == max(0,min(replayed,ready)-max(first,launch))
                                              + max(0,min(last,ready)-joining))
        intervals.sort()
        require(all(a[1] <= b[0] for a,b in zip(intervals,intervals[1:])))

    totals = {}
    pooled = []
    for t, track in tracks.items():
        require(type(track) is list and len(track) == 200)
        last = 0
        ages = []
        catches = []
        for index, (start, end) in enumerate(((0,66),(66,133),(133,200))):
            if index:
                # Each track must finish before the shared pause. The next
                # batch still cannot start before its original due time.
                _, last = pair(pauses[index-1], last)
                catches.append(None)
            durations = []
            for i in range(start, end):
                due = i*600_000
                sent, last = pair(track[i], max(due, last))
                ages.append(last-due)
                durations.append(round((last-sent)/1_000_000*1000, 2))
                if index and catches[-1] is None and last <= due+600_000:
                    catches[-1] = i+1
            pooled.extend(durations)
            exact(windows[t][index], dict(first_batch=start+1, batches=end-start,
                  p95_ms=sorted(durations)[-4], max_ms=max(durations),
                  above_interval=sum(v > 600 for v in durations)))
        totals[t] = dict(p95_due_to_receipt_us=sorted(ages)[189],
                         worst_due_to_receipt_us=max(ages),
                         missed_slots=sum(v > 600_000 for v in ages),
                         first_on_time_after_restart=catches)
    schedule = []
    for count, (start, end) in zip((66, 133), pauses, strict=True):
        latest = max(track[count-1][1] for track in tracks.values())
        due = count * 600_000
        # Clamp both slot edges to the measured interval. A late preceding
        # receipt can place even the first deadline before the pause.
        left = min(end, max(start, due))
        right = min(end, max(start, due + 600_000))
        schedule.append(dict(last_receipt_us=latest, gap_us=start-latest, before_due_us=left-start,
                             first_slot_us=right-left, beyond_first_slot_us=end-right))
    exact(pacing['restart_schedule'], schedule)
    exact(pacing['tenants'], totals)
    exact(latency, sorted(pooled)[379])


def check_capture(capture, pacing):
    """Reconstruct persistence deadlines and unacknowledged depth from both timelines."""
    require(type(capture) is dict and set(capture)=={'harbor','summit'})
    for tenant, summary in capture.items():
        require(type(summary) is dict)
        stamps = summary.get('captured_us')
        require(type(stamps) is list and len(stamps)==200 and integers(stamps))
        track = pacing['send_and_receipt_us'][tenant]
        require(all(i*600_000 <= at <= track[i][0] and (i==0 or at>stamps[i-1])
                    for i,at in enumerate(stamps)))
        ages = sorted(at-i*600_000 for i,at in enumerate(stamps))
        depth = max(sum(when<=at<end for when,(_,end) in zip(stamps,track)) for at in stamps)
        counts = [sum(start<=at<end for at in stamps) for start,end in pacing['restart_checks_us']]
        # Derive the split independently from individual deadlines, including
        # a batch exactly at its deadline when publishing can resume.
        windows = []
        for first, end, (_, resume) in zip((66,133), (133,200), pacing['restart_checks_us'], strict=True):
            overdue = saved = drain = later = 0
            for i in range(first, end):
                deadline = (i+1)*600_000
                if deadline < resume:
                    overdue += 1
                    saved += int(stamps[i] <= resume)
                    drain = track[i][1] - resume
                elif track[i][1] > deadline:
                    later += 1
            windows.append(dict(overdue=overdue, saved=saved, drain_us=drain, later_misses=later))
        exact(summary,dict(captured_us=stamps, resume_windows=windows, late=sum(v>600_000 for v in ages),
                           p95_due_to_disk_us=ages[189],peak_unconfirmed=depth,during_restart=counts))


def check_release_windows(checks, pacing, capture):
    """The two live checks must finish before the final review and resumption."""
    require(type(checks) is list and len(checks) == 2)
    for i, group in enumerate(checks):
        require(type(group) is dict and set(group) == {'live_us','review_us','verified_reads','verified_backlog','completed_us','extensions_us',
                                                     'ledger_us','guarded_passes'})
        exact(group['verified_reads'], dict(harbor=3, summit=3))
        live = group['live_us']
        require(type(live) is dict and set(live) == {'harbor','summit'})
        end = pacing['restart_checks_us'][i][1]
        ready = end - pacing['restart_phases_us'][i]['validation']
        earliest = max(ready, *(row['last_us'] for row in pacing['sender_replay'][i].values()))
        review = group['review_us']
        for pair in [*live.values(), review]:
            require(type(pair) is list and len(pair) == 2 and integers(pair)
                    and earliest <= pair[0] < pair[1] <= end)
        completed = group['completed_us']
        require(type(completed) is dict and set(completed) == set(live))
        operations = ('audit', 'before', 'rejection', 'after')
        for tenant, (begin, finish) in live.items():
            row = completed[tenant]
            require(type(row) is dict and set(row) == set(operations) and integers(row.values()))
            points = [begin] + [row[name] for name in operations]
            require(points[-1] == finish and all(a < b for a,b in zip(points, points[1:])))
        first, second = sorted(live.values())
        require(first[1] <= second[0] and second[1] <= review[0])
        # A replay starts only after its own complete HTTPS sequence.
        # It may run during the peer's live requests. Both must finish
        # before any decision about releasing captured batches.
        ledgers = group['ledger_us']
        require(type(ledgers) is dict and set(ledgers) == set(live))
        for tenant, interval in ledgers.items():
            require(type(interval) is list and len(interval) == 2 and integers(interval)
                    and live[tenant][1] <= interval[0] < interval[1] <= review[0])
        sent = (66, 133)[i]
        # Independently count scheduled slots, including one exactly at decision time.
        def due(stamp):
            return sum(n * 600_000 <= stamp for n in range(sent, 200))

        extensions = group['extensions_us']
        require(type(extensions) is list and len(extensions) <= 200 - sent and integers(extensions))
        exact(group["guarded_passes"], 1+len(extensions))
        last = review[0]
        for stamp in extensions:
            require(last < stamp <= review[1] and due(stamp) > due(last))
            last = stamp
        require(due(last) == due(review[1]))
        stop = sent + due(last)
        expected = {}
        for tenant in ('harbor','summit'):
            times = capture[tenant]['captured_us'][sent:stop]
            require(all(at <= review[1] for at in times))
            expected[tenant] = dict(batches=len(times), events=50*len(times))
        exact(group['verified_backlog'], expected)


def check_delivery_phases(report, pacing):
    tracks = pacing['send_and_receipt_us']
    require(type(report) is dict and set(report) == set(tracks))
    for tenant, track in tracks.items():
        row = report[tenant]
        require(type(row) is dict)
        calls = row.get('submit_and_reply_us')
        require(type(calls) is list and len(calls) == len(track) == 200)
        samples = dict(reserve=[], request=[], record=[])
        for pair, bounds in zip(calls, track, strict=True):
            require(type(pair) is list and len(pair) == 2 and integers(pair))
            times = [bounds[0], *pair, bounds[1]]
            for phase, left, right in zip(samples, times[:-1], times[1:], strict=True):
                require(left < right)
                samples[phase].append(right - left)
        percentiles = {k: sorted(v)[(95*len(v)+99)//100-1] for k,v in samples.items()}
        exact(row, dict(submit_and_reply_us=calls, p95_us=percentiles))


def expected_review_handoff():
    return dict(writer_exits=[78,79], incomplete_rejected=True, confirmed_without_rewrite=True,
                pinned=dict(writer_exit=86, confirmed=True, downgrade_rejected=True, rewrite_rejected=True, independent_custody=False),
                linked=dict(exits=[84,85], read_only_confirmation=True, copy_rejected=True),
                unpublished_exits=dict(prepare=dict(partial=80, synced=82), record=dict(partial=81, synced=83)),
                resume_authorized=False)


def check_stream(report):
    stream=report.copy()
    duration=stream.pop('duration_seconds')
    latency=stream.pop('p95_batch_ms')
    require(type(duration) is float and math.isfinite(duration) and duration>=120 and
            type(latency) is float and math.isfinite(latency) and 0<latency<=duration*1000)
    windows=stream.pop('latency_windows',None)
    require(type(windows) is dict and set(windows)=={'harbor','summit'})
    exact(stream.pop('interval_ms',None),600)
    percentiles=[]
    above=0
    for groups in windows.values():
        require(type(groups) is list and len(groups)==3)
        for row,(first,size) in zip(groups,[(1,66),(67,67),(134,67)]):
            require(type(row) is dict and set(row)=={
                'first_batch','batches','p95_ms','max_ms','above_interval'})
            exact([row['first_batch'],row['batches']],[first,size])
            p95,peak,count=row['p95_ms'],row['max_ms'],row['above_interval']
            require(all(type(v) is float and math.isfinite(v) for v in (p95,peak))
                    and 0<p95<=peak<=duration*1000)
            require(type(count) is int and 0<=count<=size)
            # Both 66 and 67 observations leave three above the p95 rank.
            require((count>0)==(peak>600) and (count>3)==(p95>600))
            above+=count
            percentiles.append(p95)
    require(min(percentiles)<=latency<=max(percentiles) and (above>20)==(latency>600))
    pacing=stream.pop('pacing',None)
    check_pacing(pacing, duration, windows, latency)
    renewal = stream.pop('renewal', None)
    require(type(renewal) is dict and set(renewal) == {'review_us','approval_us'})
    review = renewal['review_us']
    approval = renewal['approval_us']
    phase = pacing['restart_phases_us'][1]
    drained = pacing['restart_checks_us'][1][0] + phase['pinning'] + phase['shutdown'] + phase['file_join']
    refused = drained + phase['stale_refusal']
    require(type(review) is list and len(review) == 2 and integers(review) and type(approval) is int
            and drained <= review[0] < review[1] <= approval
            and refused <= approval < refused + phase['signing'])
    notices = stream.pop('listener_notified_us', None)
    require(type(notices) is list and len(notices) == 2 and integers(notices))
    startup = stream.pop('startup_checks', None)
    require(type(startup) is list and len(startup) == 2)
    for notified, marks, phase, (_, end) in zip(notices, startup, pacing['restart_phases_us'],
                                                pacing['restart_checks_us'], strict=True):
        ready = end - phase['validation']
        require(type(marks) is dict and set(marks) == {'dispatched_us','rechecked_us'}
                and integers(marks.values()) and ready - phase['startup'] < marks['dispatched_us']
                < notified < marks['rechecked_us'] < ready)
    imports = stream.pop('planned_imports_us', None)
    require(type(imports) is list and len(imports) == 2)
    exact(stream.pop('signed_handoffs', None), 2)
    exact(stream.pop('read_file_checks', None), dict(before_archive=4, after_archive=4,
          before_recovery_start=4, after_recovery_start=4, closing=4))
    earliest = 0
    for stamps, (pause, resumed), first in zip(imports, pacing['restart_checks_us'], (0, 66), strict=True):
        require(type(stamps) is list and len(stamps) == 2 and all(type(x) is int for x in stamps))
        start, ready = stamps
        require(earliest <= start < ready <= pause)
        require(all(start <= row[first][0] for row in pacing['send_and_receipt_us'].values()))
        earliest = resumed
    # Both refusal processes import only during the second delivery window.
    # Their distinct launches precede the first resumed batch on either track.
    trials = stream.pop('refusal_checks', None)
    require(type(trials) is dict and set(trials) == {'stale', 'reviewer'})
    earliest = imports[1][0]
    for role, reason in (('stale', 'audit_tail'), ('reviewer', 'signature')):
        trial = trials[role]
        require(type(trial) is dict and set(trial) == {'imports_us', 'reason'}
                and trial['reason'] == reason)
        stamps = trial['imports_us']
        require(type(stamps) is list and len(stamps) == 2 and integers(stamps))
        start, ready = stamps
        require(earliest < start < ready <= pacing['restart_checks_us'][1][0])
        require(all(start <= row[66][0] for row in pacing['send_and_receipt_us'].values()))
        earliest = start
    capture = stream.pop('capture',None)
    check_capture(capture,pacing)
    check_delivery_phases(stream.pop('delivery_phases',None), pacing)
    check_release_windows(stream.pop('release_checks', None), pacing, capture)
    reads=stream.pop('loaded_metrics').copy()
    slowest=reads.pop('max_ms',None)
    require(type(slowest) is float and math.isfinite(slowest) and slowest>0)
    restart=dict(termination='after_ack',continuity=dict(harbor='reviewer_signed',summit='reviewer_signed'),
                 checkpoint_tenants=2,stale_exit=3,verified_receipts=dict(harbor=8,summit=8),
                 verified_with_new=dict(harbor=9,summit=9),revoked_denials=2,cross_tenant_denials=2)
    exact(reads,dict(after_restart=restart,verified_receipts=dict(harbor=8,summit=8),revoked_denials=2,
                     cross_tenant_denials=2,concurrency=8))
    assessed=stream.pop('loaded_assessments')
    require(type(assessed) is dict and set(assessed)=={'harbor','summit'})
    for name,verdict in [('harbor','pass'),('summit','unknown')]:
        require(type(assessed[name]) is dict)
        row=assessed[name].copy()
        ms=row.pop('signed_delivery_ms',None)
        require(type(ms) is float and math.isfinite(ms) and ms>0)
        exact(row,dict(replay='duplicate',result=verdict,review_case=verdict=='unknown',revoked_grant=403))
    histories={t:dict(verified_witness_records=401,verified_capture_pins=200,verified_capture_seals=200,witnessed_capture_floor=200,captured_batches=200,resume_authorized=False,
                      matched_batches=200,matched_receipts=200,matched_events=10000,retention=retained(10000,200,t=='harbor'),release='held',
                      customer_acceptance='pending') for t in ('summit','harbor')}
    advanced=dict(harbor='reviewer_signed',summit='reviewer_signed')
    recovery=dict(termination='after_ack',continuity=advanced,checkpoint_tenants=2,stale_exit=3,reviewer_exit=3,sender_history=histories,recovered=dict(harbor=10000,summit=10000),
                  offline_deletions_rejected=2,source_edits_rejected=6,hold_edits_rejected=2,hold_denials=2,
                  peer_expiry='no_pruning',cross_tenant_release=403,authorized_release=True)
    recovery['retained_reads'] = {
        tenant:[dict(after_batch=n, verified_reads=3) for n in (66,133)]
        for tenant in ('harbor','summit')}
    recovery['publication'] = {
        t:dict(exits=dict(partial=71, synced=72, linked=73, published=74), incomplete_rejected=2,
               reconstructed={phase:dict(batches=200, events=10000, receipts=200)
                              for phase in ('linked','published')},
               replacement_rejected=True, resume_authorized=False)
        for t in ('harbor','summit')}
    recovery['supervisor'] = dict(exit_code=75, original_removed=True, tenants={
        t:dict(tenant=t, events=10000, windows=recovery['retained_reads'][t],
               rebuilt=dict(batches=200, events=10000, receipts=200),
               delivery=dict(signed_records=401, verified_captures=200, final_tip_matched=True),
               rechecked_files=8, promoted=False, resume_authorized=False,
               independent_custody=False, rejected=['missing_anchor','peer_receipt','peer_manifest','peer_anchor'],
               handoff=expected_review_handoff())
        for t in ('harbor','summit')})
    recovery['pre_loss_images'] = {
        t: dict(row, final_tip_matched=True, reviewer_signed=True, image_verified=True,
                pending_operations=0, promoted=False) for t, row in histories.items()}
    # One claim and tag per batch, two signed journal entries with pins
    # per batch, a pinned genesis entry and three manifest files.
    delivery_origins = {phase:dict(batches=n, delivery_files=2*n, journal_files=4*n+2, manifest_files=3)
                        for phase,n in (('pause_66',66),('pause_133',133),('before_reopen',200),
                                        ('reopened',200),('closing',200))}
    exact(stream.pop('witness', None), dict(verified_records={t:[133,267,401] for t in ('harbor','summit')},
                                            delivery_origins={t:delivery_origins for t in ('harbor','summit')},
                                            original_captures=dict(harbor=200, summit=200),
                                            independent_custody=False))
    provisional = dict(interrupted_at=2, planned_batches=2, committed_batches=2, committed_events=2,
                       matched_receipts=1, provisional_tag_matched=True, receipt_status='unknown',
                       ledger_status='committed', review_required=True, resume_authorized=False,
                       release='held', customer_acceptance='pending', retention=retained(2,2),
                       verified_capture_pins=2, verified_capture_seals=2, witnessed_capture_floor=2,
                       captured_batches=2, verified_witness_records=4, witness_tip_matched=True,
                       unverified_batches=0, captured_not_attempted=0)
    exact(stream.pop('provisional_senders', None), dict(checkpoint_tenants=2, tenants={
        t:dict(sender_exit=78, replay_blocked=True, revoked_status=401, review=provisional)
        for t in ('harbor','summit')}))
    common = dict(verified_capture_pins=6, verified_capture_seals=6, witnessed_capture_floor=6,
                  captured_batches=6, resume_authorized=False, release='held', customer_acceptance='pending')
    unresolved = dict(common, interrupted_at=2, planned_batches=6, committed_batches=2,
                      committed_events=8, matched_receipts=1, verified_witness_records=4,
                      retention=retained(8,2), receipt_status='unknown', ledger_status='committed',
                      review_required=True)
    complete = dict(common, matched_batches=6, matched_events=24, matched_receipts=6,
                    verified_witness_records=13, final_tip_matched=True, retention=retained(24,6))
    verified_image = dict(image_verified=True, reviewer_signed=True, promoted=False, pending_operations=0)
    exact(stream.pop('lost_replies', None), {
        blocked:dict(blocked=blocked, peer=peer, closed_after_headers=200, shutdown='lifespan_complete',
                     checkpoint_tenants=2, revoked_denials=2, retry_blocked=True, peer_batches_after_loss=5,
                     reviews={blocked:unresolved, peer:complete},
                     images={blocked:dict(unresolved, **verified_image, intent_tip_matched=True,
                                          captured_not_attempted=4),
                             peer:dict(complete, **verified_image)})
        for blocked,peer in [('harbor','summit'),('summit','harbor')]})
    interruptions = {}
    for tenant, code, count, status in [('harbor',74,2,'committed'), ('summit',73,1,'absent_at_checkpoint')]:
        review = dict(verified_witness_records=4, verified_capture_pins=3, verified_capture_seals=3, witnessed_capture_floor=3, captured_batches=3, interrupted_at=2, planned_batches=3, committed_batches=count,
                      committed_events=count, retention=retained(count,count), matched_receipts=1, receipt_status='unknown',
                      ledger_status=status, review_required=True, resume_authorized=False,
                      release='held', customer_acceptance='pending')
        prefix = dict(planned_batches=3, committed_batches=1, committed_events=1, matched_receipts=1,
                      verified_witness_records=3, verified_capture_pins=2, verified_capture_seals=2,
                      captured_batches=2, witnessed_capture_floor=2, captured_without_receipt=1,
                      unverified_batches=1, witness_tip_matched=True, retention=retained(1,1),
                      review_required=True, resume_authorized=False, release='held', customer_acceptance='pending')
        rollback = dict(blocked=['different','identical'], events_per_attempt=50, retained_events=1,
                        unchanged_head=True, unchanged_health=True)
        archive = dict(archive_preserved=True, empty_target_preserved=True, invalid_ledger_hidden=True,
                       restored_events=1, promoted=False)
        interruptions[tenant] = dict(after_exit=dict(reviewer_exit=76, supervisor_exit=77, review_exit=3,
                                      rejected=['peer','pin','authority','missing','truncated','image'], promoted=False,
                                      resume_authorized=False, matched_receipts=1),
                                      handoff=dict(copy_exit=75,copy_unchanged=True,prefix_matched=True),
                                      archive=archive, key_rollback=rollback, sender_exit=code, review=review, prefix_review=prefix, replay_blocked=True, revoked_status=401,
                                      first_exit=72, recovered_prefix=1, position_handoff=False,
                                      capture_floor_before_restart=2, triple_loss_rejected=True,
                                      paired_loss_rejected=True, preserved_captures=2, appended_after_restart=1,
                                      recovered_events=count)
    exact(stream.pop('interrupted_senders', None), dict(checkpoint_tenants=2, tenants=interruptions))
    for row in interruptions.values():
        row['prefix_review'].update(planned_batches=4, unverified_batches=2)
        row['review'].update(planned_batches=4, captured_not_attempted=1,
                             unverified_batches=1, witness_tip_matched=True)
    exact(stream.pop('partial_senders', None), dict(checkpoint_tenants=2, tenants=interruptions))
    def prefix(batches):
        return {t:dict(receipts=batches, original_deliveries=batches, events=batches*50, live_tail=True,
                       rebuilt=dict(batches=batches,events=batches*50)) for t in ('harbor','summit')}

    expected_stream=dict(crash_recovery=recovery,scope='isolated synthetic API',tenants=2,verified_ledgers=2,
                         batches=400,batch_size=50,rows_per_tenant=10000,missing_or_extra_rows=0,
                         guarded_restarts=[
                             dict(matched_prefix=prefix(66),shutdown='lifespan_complete',checkpoint_tenants=2,stale_exit=None,reviewer_exit=None,continuity=dict(harbor='initial',summit='initial')),
                             dict(matched_prefix=prefix(133),shutdown='lifespan_complete',checkpoint_tenants=2,stale_exit=3,reviewer_exit=3,continuity=advanced)],
                         clean_restarts=2,restart_rows_per_tenant=[3300,6650],restart_ledger_checks=4,
                         rejected_mixed_batches=4,tenant_denials=2)
    require(json.dumps(stream,sort_keys=True)==json.dumps(expected_stream,sort_keys=True))


def exact(actual,expected):
    # Evidence equality includes scalar types. Python considers False, 0 and 0.0 equal.
    require(json.dumps(actual,sort_keys=True)==json.dumps(expected,sort_keys=True))


def check_delivery(routes):
    route=dict(audit=['INSERT','SELECT'],committed_before_exit=True,cross_tenant_read_rows=0,
               cross_tenant_write='denied',indexed_receipts=1,kafka_messages=2,postgres_rows=1,
               redis='expiring marker',restarted_consumer_offsets=[0,1],temporal_attempts=[2,1],
               temporal_worker_replaced=True)
    exact(routes,dict(harbor=route,summit=route))


def check_issuer_start(record, realm):
    require(type(record) is dict and set(record) == {
        'build_ms','copy_ms','ready_ms','realm','distribution','metadata_bound','signing_bits'})
    require(record['realm'] == realm and record['distribution'] == distribution()
            and record['metadata_bound'] is True
            and type(record['signing_bits']) is int and record['signing_bits'] in (2048, 3072, 4096))
    for key in ('build_ms', 'copy_ms', 'ready_ms'):
        require(type(record[key]) is int and record[key] > 0)
    require(record['ready_ms'] <= 90_000 and record['build_ms'] <= 240_000)


def check_kafka_origin(record, quorum):
    launches = ['broker-1','broker-2','broker-3','broker-1'] if quorum else ['standalone']
    require(type(record) is dict and set(record)=={'source','sha256','inventory','files','checks'})
    source = record['source']
    require(type(source) is str and source in kafka_runtime.PINS
            and record['sha256']==kafka_runtime.PINS[source]
            and type(record['inventory']) is str and re.fullmatch('[0-9a-f]{64}',record['inventory'])
            and type(record['files']) is int and len(kafka_runtime.REQUIRED)<=record['files']<=512)
    exact(record['checks'], ['format', *launches, 'shutdown'])
    if source=='layer':
        require(record['files']==199 and record['inventory']==kafka_runtime.LAYER_INVENTORY)
    return {k:v for k,v in record.items() if k!='checks'}


def match_kafka(services,resilience):
    exact(check_kafka_origin(services.get('kafka_origin'),False),
          check_kafka_origin(resilience.get('kafka_origin'),True))


def check_services(report,cluster):
    evidence=report.copy()
    check_kafka_origin(evidence.pop('kafka_origin',None),False)
    check_issuer_start(evidence.pop('issuer_start', None), 'engine')
    check_delivery(evidence.pop('delivery',None))
    search = evidence.pop('search_recovery', None)
    require(type(search) is dict and type(search.get('recovery_ms')) is int and search['recovery_ms'] > 0)
    projection = dict(version=1, replay_status=409, same_index=True, same_revision=True, changed_rejected=True)
    exact(search, dict(recovery_ms=search['recovery_ms'], cluster_preserved=True, migration_restart=True,
                       read_before_replay=True, distinct_indexes=2, tenants=dict(harbor=projection, summit=projection)))
    assessments={'access-policy':'fail','backup-current':'pass','build-policy':'fail',
                 'endpoint-baseline':'pass','sbom-inventory':'pass','workload-policy':'pass'}
    exact(evidence,dict(scope='isolated synthetic staging',production='held',customer_acceptance='pending',
        assessments=assessments,coraza='normal 204, marker 403, audit event ingested',
        keycloak=['scoped collector','cross-tenant denial','read denial','revocation'],
        netbox='1 of 2 sites visible, writes denied',offline_sensors=['Suricata EVE','Zeek JSON'],
        opa=['dispatch','reconciliation','rollback','self-approval denied','outage blocked dispatch'],
        openbao=['version rotation','stale write denial','cross-tenant denial','revocation'],
        prometheus=dict(current=1,failed_controls=list(assessments.values()).count('fail')),
        recovery='verified dump, rows and RLS'))
    history=dict(matched_batches=1,matched_receipts=1,matched_events=1,retention=retained(1,1),release='held',customer_acceptance='pending')
    tenant=dict(history=history,peer_manifest_rejected=True,peer_receipt_rejected=True,cross_tenant=403,duplicate=409,stored_events=1)
    exact(cluster,dict(inputs=native_inputs.expected_inputs('cluster'),audit='metadata',cases=2,components=['etcd','kube-apiserver','Falco k8saudit'],
                       cross_tenant=403,duplicate=409,falco_alerts=2,rbac_denial=403,workloads=0,
                       runtime_monitoring=False,tenants=dict(harbor=tenant,summit=tenant),checkpoint_tenants=2,
                       interruption='after_ack',peer_receipts_rejected=2,
                       release='held',customer_acceptance='pending'))


def checked_catalog(raw):
    # Digest of the independently regenerated catalog for the pinned upstream inputs.
    from scripts.mitre_catalog import PINS
    require(sha256(raw).hexdigest()=='2f55c82d79fd0dbe842e5fdc381d331c709b7e1652b9ff32f0f74918f001b394')
    catalog=json.loads(raw,object_pairs_hook=unique_keys)
    require(catalog['sha256']==PINS)
    return catalog


def check_references(detection,frameworks,layers,catalog):
    from cyberengine.mitre import CATALOG,SIGNALS,layer
    # Independently reconcile the pinned exercise with the local catalog. Navigator layers
    # are reference-only. They must never imply a reviewer attached any signal.
    domains={}
    flow_objects=0
    exact(catalog,CATALOG)
    mapped=catalog['mapped_by_domain']
    require(set(mapped)=={'enterprise','ics','mobile','atlas'} and set(layers)==set(mapped)-{'atlas'})
    for domain,ids in mapped.items():
        references={tid for row in CATALOG['contexts'] if row['domain']==domain for tid in row['attack']}
        require(ids==sorted(references) and references<=set(CATALOG[domain+'_ids']))
        linked=sum(bool(SIGNALS.get(tid)) for tid in ids)
        domains[domain]=dict(mapped=len(ids),synthetic_links=linked,context_only=len(ids)-linked)
        if domain!='atlas':
            exact(layers[domain],layer(dict.fromkeys(ids,'mapped'),domain))
            flow_objects+=1+linked
    defenses={code for row in CATALOG['contexts'] for code in row['d3fend']}
    require(CATALOG['candidates']==sorted(defenses))
    exact(frameworks,dict(environment='isolated',synthetic=True,domains=domains,flow_bundles=len(layers),
          schema_checked_objects=flow_objects,invalid_extensions_rejected=flow_objects,
          d3fend_reference_ids=len(defenses),effectiveness='unassessed'))
    review=dict(additional_open_alerts=dict(identity=0,network=0,runtime=1),attribution='unknown',
                authorization='unknown',automated_action=False,context='related alerts for review',
                software_reference=CATALOG['artex_id'],window_complete=False)
    exact(detection,dict(certification=False,synthetic=True,environment='isolated',effectiveness='unassessed',
        comparison=dict(T1003='unmapped',T1190='no_link',T1595='linked'),cross_tenant=403,duplicate=409,
        detection_engines=['pySigma SQLite','YARA-X'],gateway_observations=6,gateway_review=review,
        invalid_batches_rejected=6,matching_signals=1,raw_header_retained=False,review_cases=1,
        tool_execution=False))


def provider_quality(row, verdict):
    """Reconcile the observed restart interval with independently replayed evaluations."""
    timing = row['cadence']
    require(type(timing) is dict)
    generation = timing.get('generation')
    elapsed = timing.get('elapsed_seconds')
    # The original plan lasts 900 seconds. Each normal run adds 60 seconds.
    # An initial explicit gap and one report arrival can both advance the schedule.
    lead, offline, recovery, following = (timing.get(k) for k in
        ('before_due_seconds','offline_past_due_seconds','recovery_seconds','following_seconds'))
    require(all(type(n) is int for n in (generation,elapsed,lead,offline,recovery,following))
            and 3 <= generation <= 17 and 1 <= lead <= 60 and offline >= 3
            and recovery >= 0 and elapsed == 60+offline+recovery
            and following >= 60 and elapsed+following < 900)
    lags = timing.get('active_read_lag_seconds')
    require(type(lags) is list and len(lags) == 3 and integers(lags)
            and all(0 <= lag < 60 for lag in lags) and lags[0] <= 60-lead
            and elapsed + following + lags[2] < 900)
    guard = dict(checkpoint_tenants=2, stale_exit=3, missing_peer_exit=3, reviewer_exit=3,
                 matched_deadline=True, continuity=dict(harbor='reviewer_signed', summit='unchanged'))
    replay = dict(rejected=['different_enrollment','swapped_keys','wrong_digest','swapped_status','wal_present'], rechecked_files=6,
                  matched_generations=3, promoted=False, independent_custody=False,
                  snapshot=dict(rechecked_files=7,revoked_plans=2,result=verdict,pending_operations=0,distinct_keys=6,
                                promoted=False,resume_authorized=False,
                                handoff=expected_review_handoff(), rejected=['different_image','different_pin','peer_tenant',
                                          'removed_asset','changed_acceptance']),
                  provenance=dict(matched_grants=row['bound_grants'],deliveries=1,distinct_keys=5,
                                  same_terminal_head=True,journal_required=False,independent_custody=False,
                                  rejected=['missing_grants','swapped_status','grant_as_delivery','resigned_order','journal_present'],
                                  rechecked_files=4),
                  release='held', customer_acceptance='pending')
    require(type(row.get('chain')) is dict and type(row['chain'].get('history')) is dict)
    quality = row['chain']['history'].get('quality')
    require(type(quality) is dict and type(quality.get('reasons')) is dict)
    missing = quality['reasons'].get('missing')
    require(type(missing) is int and int(verdict=='pass') <= missing <= generation-3)
    reported = generation-missing
    gaps = int(missing > 0)
    lineage = dict(report_events=1,gap_events=gaps,reused_reports=reported-1,
                   passes_before_case=0,scheduler_updates=gaps)
    exact(timing, dict(offline_replay=replay, guard=guard, shutdown='lifespan_complete', interval_seconds=60, elapsed_seconds=elapsed,
                       late_seconds=elapsed-60, generation=generation, same_report=True,
                       before_due_seconds=lead, offline_past_due_seconds=offline,
                       recovery_seconds=recovery, following_seconds=following, verified_stopped_checkpoints=2,
                       case_history=lineage, same_open_case=True, manual_run=False, new_observations=0,
                       matched_status_reads=4, active_read_lag_seconds=lags))
    outcomes = dict.fromkeys(('pass','fail','unknown','deferred'), 0)
    outcomes['unknown'] = missing
    outcomes[verdict] += reported
    expected = dict(distinct_references=1, repeat_references=reported-1,
                    superseded_passes=0, pending_latest_pass=False, outcomes=outcomes,
                    reasons=dict(missing=missing,reported=reported,stale=0,maintenance=0),
                    last_evaluation=dict(result=verdict,reason='reported'))
    exact(quality,expected)
    return expected


def check_providers(report):
    require(set(report)=={'scope','production','customer_acceptance','checks'})
    require(report['scope']=='isolated synthetic staging' and report['production']=='held' and
            report['customer_acceptance']=='pending')
    checks = report['checks']
    expected = {'misp':('misp-attribute','fail'), 'opencti':('indicator-lifetime','pass'),
                'wazuh':('host-configuration','fail'), 'velero':('restore-report','unknown')}
    require(set(checks)==set(expected))
    # Two outer confirmations plus mandatory checks inside each adapter.
    # Polling can add checks. The 600-second grant intersects at most 11
    # minute windows, each limited to 600 requests by the staging API.
    # Velero adds 36 to the previous 209 exchanges. Nine precede the lost
    # confirmation, one authorizes reboot, three cover the retired reader
    # and 23 verify the surviving reader from its signed receipt.
    minimum = {'misp':249,'opencti':141,'wazuh':248,'velero':245}
    for name,(control,verdict) in expected.items():
        row = checks[name]
        require(type(row.get('bound_grants')) is int and minimum[name]<=row['bound_grants']<=6600)
        exact(row.get('inputs'),native_inputs.expected_inputs(name))
        exact(row.get('grant_tls_connections'), row['bound_grants'])
        require(set(row)=={'inputs','provider','cadence','drained_recovery','bound_grants','grant_tls_connections','grant_rejections','chain','control','result','review_cases','audit_verified','scheduled',
                           'before_opt_in','cross_tenant','relay_blocked_before_read','replay_after_restart',
                           'revoked_grant','revoked_report','signed_queue','enrollment_check','quarantine','scope_fault','case_fault'})
        require(integers(row[k] for k in ('before_opt_in','cross_tenant','revoked_grant','revoked_report')))
        stops = dict(before_fault='lifespan_complete',before_restore='lifespan_complete',
                     fault_copy=True, corrupt_exit=3, checkpoint_tenants=2,
                     continuity=dict(harbor='reviewer_signed', summit='unchanged'))
        exact(row['case_fault'],dict(**stops,change='extra_binding' if verdict=='pass' else 'false_closure',
              scheduler='blocked',grant=503,report=503,cases=503,overview=503,command=503,
              peer='disabled',ledger_unchanged=True,restored_grant=200,cases_restored=True,metrics=503,metrics_restored=True,replay='duplicate'))
        exact(row['scope_fault'],dict(**stops,scheduler='blocked',grant=503,report=503,command=503,
              overview=503,peer='disabled',ledger_unchanged=True,restored_grant=403,restored_report=404))
        exact(row['quarantine'],dict(history_rows=1,withdrawals=2,duplicate_linked=True,
              evaluated=verdict,case_checked=True,wrong_tenant='denied',rejected=['receipt','reactivation','case']))
        exact(row['enrollment_check'],dict(signed_replay='duplicate',prior_rejected=['plain','signed'],
                                           new_rows=0,revoked_before_read=True))
        exact(row['grant_rejections'],['missing','reordered','deadline'])
        exact(row['drained_recovery'],dict(after_withdrawal=True,rejected=['omitted','wrong_pin','new_observer']))
        exact(row['chain'],dict(grant_bound=True,grant_history=dict(packets=1,matched_grants=row['bound_grants'],
              ordered=True,release='held'),matched_rows=1,acknowledged_rows=1,pending_sequence=None,
              release='held',customer_acceptance='pending',
              history=dict(quality=provider_quality(row,verdict),reports=1,failures=int(verdict=='fail'),unknowns=int(verdict=='unknown'),
                           outstanding_adverse=0,latest_referenced=True)))
        queue=row['signed_queue']
        drained=['changed_duplicate','lost_database','invalidated_cursor','changed_identity']
        damaged=['lost_reservation','invented_receipt',*drained]
        require(queue.get('journal_rejections')==damaged and queue.get('seal_denials')==damaged
                and queue.get('review_denials')==drained)
        exact(queue.get('replaced_while_pending'),['signature','scope','packet','pin','journal_marker'])
        exact(queue.get('scope_denials'),['missing','different'])
        exact(queue.get('publication'),dict(blocked_before_visibility=['signature'],retry='staged',
              direct_replacements_blocked=['plain','signed','signature','pin'],
              repeat='unchanged',preserved_pair=True,reservations=0,observations=0))
        exact(queue.get('direct_receipts'),dict(withheld=['plain','signed','signature','pin'],
                                                 matched_duplicates=6,stable_replays=2))
        require(set(queue)=={'scope_denials','publication','direct_receipts','replaced_while_pending','journal_rejections','seal_denials','review_denials','interruptions','child_exit','committed_before_exit','history_rows','receipt_linked',
                             'reconciled','revoked_before_read','restored_sequence','restored_receipt'})
        stages=[dict(shutdown='lifespan_complete',child_exit=73,server='reserved',history_rows=0,pending_preserved=True,checkpoint_tenants=2,
                     stale_exit=None,reviewer_exit=None,continuity=dict(harbor='initial',summit='initial')),
                dict(shutdown='lifespan_complete',child_exit=74,server='committed',history_rows=1,pending_preserved=True,checkpoint_tenants=2,
                     stale_exit=3,reviewer_exit=3,continuity=dict(harbor='reviewer_signed',summit='unchanged'))]
        for stage in stages:
            stage.update(grant_history=dict(packets=1,matched_grants=row['bound_grants'],ordered=True,
                                            release='held'),rejected_inputs=['omitted','wrong_pin'])
        exact(queue['interruptions'],stages)
        require(queue['restored_receipt'] is True and type(queue['restored_sequence']) is int
                and queue['restored_sequence']==2)
        require(integers([queue['child_exit'],queue['history_rows']]) and
                queue['child_exit']==74 and queue['history_rows']==1 and
                queue['committed_before_exit'] is True and queue['receipt_linked'] is True and
                queue['revoked_before_read'] is True and queue['reconciled']=='duplicate')
        require(row['control']==control and row['result']==verdict and
                row['scheduled'] is True and row['audit_verified'] is True and row['relay_blocked_before_read'] is True and
                row['replay_after_restart']=='duplicate' and
                row['before_opt_in']==row['cross_tenant']==row['revoked_grant']==403 and
                row['revoked_report']==404 and type(row['review_cases']) is int and
                row['review_cases']==1)
    # In addition to 201 baseline confirmations, each forced recovery checks
    # restart and receipt twice each. The two phases have 12 and 8 API calls
    # respectively, each bracketed by a grant check.
    exact(checks['misp']['bound_grants'],201+2*4+2*(12+8))
    misp = checks['misp']['provider']
    require(set(misp)=={'attribute_readback','core_server','empty_results','imported','metadata_source',
                        'module','unauthenticated','version','reader','module_restarts','import_checks','empty_checks','receipt_checks','recovery'})
    require(type(misp['reader']) is dict)
    interruptions=misp['reader'].get('storage_interruptions')
    require(type(interruptions) is dict and set(interruptions)=={'one_withdrawn','both_withdrawn'})
    for phase,entry in interruptions.items():
        require(type(entry) is dict)
        elapsed=entry.get('verified_ms')
        require(type(elapsed) is int and 0<elapsed<300_000)
        expected=dict(restarts=1,storage_restarts=1,receipt_reopens=1,setup_reads=2,
                      ownership_checks=4,recovered_denials=2)
        if phase=='one_withdrawn':
            expected.update(reads=1,peer_recoveries=1,ownership_checks=6,recovered_denials=1)
        exact(entry,dict(exit_status=-9,verified_ms=elapsed,checks=expected))
    require(sum(row['verified_ms'] for row in interruptions.values())<300_000)
    reader=dict(storage_interruptions=interruptions,distinct_key=True,read_only=True,loopback_only=True,lifetime_seconds=300,reads=7,
                restarts=6,storage_restarts=5,receipt_reopens=6,ownership_checks=36,recovered_denials=8,peer_recoveries=2,
                revision_denials=['event_time','row_time','row_id'],
                unchanged=True,revoked='denied',setup_control=200,organizations=2,
                private_events=2,anonymous_denials=4,cross_org_denials=4,existence_denials=4,
                existence_controls=4,retired_denials=2,peer_preserved=True,setup_reads=11)
    require(json.dumps(misp['reader'],sort_keys=True)==json.dumps(reader,sort_keys=True))
    exact(misp['recovery'], dict(export_opens=5, interruption_exit=-9,
                                 discarded_responses=1, independent_custody=False))
    exact(misp['receipt_checks'],2)
    exact([misp['module_restarts'],misp['import_checks'],misp['empty_checks']],[2,2,3])
    require(misp['metadata_source']=='MISP Core' and integers([misp['imported'],misp['empty_results']]))
    require(misp['core_server'] is True and misp['attribute_readback'] is True and
            misp['version']=='3.0.2' and misp['unauthenticated']=='denied' and
            misp['module']=='mispjson' and misp['imported']==1 and misp['empty_results']==0)
    intel = checks['opencti']['provider']
    reader=dict(scoped_read=200,excluded=404,search=403,fields=8,lifecycle_matched=True,retired=403,
                restarts=2,scoped_reads=2,fixture_checks=6,exclusions=2,search_denials=2,retired_service_denials=4,
                revision_bound_reads=2,observer_checks=4,separation_checks=6,retired_observer_denials=2,
                retired_reader_denials=2,identical_rewrites_rejected=1,application_withdrawals_checked=5)
    # Check both endpoints of each process lifetime. The JVM reports 143
    # after TERM. A forced stop is expected only for the two SCA fault drills.
    lifecycle=dict(cluster_checks=6, exits=[dict(phase=p,status=143) for p in ('reader','retired','final')])
    search=dict(engine='2.19.8',verified_tls=True,wrong_ca_rejected=True,anonymous=401,lifecycle=lifecycle,
                separate_index=403,service_access=200,retired=401,reader=reader)
    # Three pairs of launch grants, four fixture grants, thirty grants
    # around three GraphQL reads, 37 Indexer checks and two outer grants.
    # Add two grants for the role change, seven for each of three
    # isolation checks and three for each of five withdrawal checks.
    # Two grants for each of two signer exits and two for each independent read.
    # Six identity reads each require a fresh grant on both sides.
    exact(checks['opencti']['bound_grants'],141)
    phases=('initial','planned_restart','after_interruption')
    starts=intel.get('launches')
    require(type(starts) is list and len(starts)==3 and all(type(x) is dict for x in starts))
    times=[x.get('ready_ms') for x in starts]
    recovered=intel.get('recovered_ms')
    require(integers([*times,recovered]) and min(times)>0 and recovered>=times[-1]
            and sum(times[:-1])+recovered<600_000)
    expected_intel=dict(initial_gap=dict(result='unknown',reason='missing',same_case=True,
                                         new_evidence=True,state='open'),
                        version='7.261224.0',indicator_readback=True,unauthenticated='denied',search=search,
                        platform_restarts=2,graphql_reads=3,anonymous_denials=3,lifecycle_preserved=True,
                        interruption_exit=-9,application_position_checks=6,application_scope_checks=3,
                        reader_handoff_verified=True,
                        receipt=dict(verified_phases=['planned_restart','after_interruption',
                                                      'reader_handoff','after_withdrawal'],
                                     writer_exits=[73,74],incomplete_refusals=1,
                                     independent_custody=False),
                        launches=[dict(phase=name,ready_ms=ms) for name,ms in zip(phases,times)],
                        recovered_ms=recovered)
    exact(intel,expected_intel)
    indexer = checks['wazuh']['provider']
    require(set(indexer)=={'plugins','agent','manager','duplicate','engine','isolation','rotation','receipt','lifecycle'})
    exact(indexer['lifecycle'],dict(cluster_checks=10,exits=[
        dict(phase='initial',status=143), dict(phase='restricted',status=143),
        dict(phase='rotated',status=-9), dict(phase='withdrawn',status=-9),
        dict(phase='final',status=143)]))
    exact(indexer['receipt'],dict(writer_exits=[73,74],prior_checkpoint_rejections=1,
                                  unbound_checkpoint_rejections=1,role_swap=1,premature_rotation=1,verified_restarts=4,stable_input_checks=5,
                                  closing_checks=1,independent_custody=False))
    # No SCA grant-bearing polls. Two forced stops, three restart
    # checks for the additional restart, four checks around retained
    # records and nine around the three final denied pairs add 18.
    # Ten identity reads each require a fresh grant on both sides.
    # Three retained checks, each with two tenants, two generation reads
    # and four document reads per tenant. Each read has two grant checks.
    exact(checks['wazuh']['bound_grants'],176+3*2*6*2)
    rotation=indexer['rotation']
    require(type(rotation) is dict)
    durations=[rotation.get(name) for name in ('cutover_ms','restart_ms','withdrawn_ms')]
    require(integers(durations) and min(durations)>0 and sum(durations)<600_000)
    exact(rotation,dict(denied_pairs=dict(before=1,gap=3,switched=2,restarted=2,closed=3,recovered_closed=3),
                        retained_checks={phase:dict(realtime=4,refreshed=4,stable_indexes=2)
                                         for phase in ('before_stop','recovered','after_denials')},
                        permission_denials=10,excluded_documents=2,scoped_reads=2,
                        cutover_ms=durations[0],restart_ms=durations[1],withdrawn_ms=durations[2]))
    require(indexer['plugins']==['job-scheduler','index-management','security'])
    isolation=indexer['isolation']
    expected=dict(document_denials=4,fields=6,tls_denials=2,unassigned_denials=2,tenant_denials=4,search_denials=4,
                  scoped_reads=4,restarts=4,revoked=403,remaining_reader=200,generation_checks=8,
                  rotated_exit=-9,withdrawn_exit=-9,
                  replacement_rejections=1,retired_denials=2,retained_reads=2,
                  generation_bound_reads=11,mid_read_rejections=1,stale_generation_rejections=1,
                  identical_recreations=1,reader_settings_denials=4,observer_retired_denials=2,
                  observer_document_denials=4,observer_tenant_denials=4)
    require(isolation==expected and integers(isolation.values()))
    require(indexer['agent'] is False and indexer['manager'] is False and
            type(indexer['duplicate']) is int and indexer['duplicate']==409 and indexer['engine']=='2.19.8')
    restore = checks['velero']['provider']
    require(set(restore)=={'controller','crds','list_denied','other_resource','phase','restored_data',
                           'workloads','isolation','backup','receipts','failure_control','interruption','snapshot','audit','audit_replay'})
    # 73 HTTP receipts in the scheduled windows, six readiness responses,
    # 17 further control responses and nine control CLI reads.
    require(type(restore['audit']) is dict)
    http = restore['audit'].get('http_receipts')
    retries = restore['audit'].get('retry_responses')
    require(type(retries) is int and retries>=0 and type(http) is int and http==96+retries)
    # Each response and CLI result adds two grant checks. The interrupted
    # closing GET adds only its opening check to the prior 245-check minimum.
    # Two offline grant checks bracket the identical receipt replacement.
    # Bind the observer once and fence four publications, live reconciliation and three offline checks.
    # One closing check after publisher loss and four around recovery and substitution.
    # One signed-pair recheck and 14 operations bracketed by independent grants
    # for snapshot export, refusal, recovery, launch, empty check, eight GETs and audit.
    require(checks['velero']['bound_grants']>=245+2*(http+16)+1+2+14+5+29)
    snapshot = restore['snapshot']
    require(type(snapshot) is dict)
    elapsed = {k:snapshot.get(k) for k in ('export_ms','restore_ms','startup_and_review_ms')}
    require(integers(elapsed.values()) and min(elapsed.values()) > 0 and sum(elapsed.values()) < 600000)
    exact(snapshot,dict(metadata_revisions=4,withdrawn_denials=4,matched_audit_ids=4,
                        damaged_snapshot_rejected=True,nodes=0,workloads=0,controller=False,
                        scope='synthetic etcd metadata',resume_authorized=False,
                        **elapsed))
    handoff = dict(publisher_exit=86,recovered_boots=4,matched_pairs=6,replacement_rejected=True,
                   independent_custody=False,resume_authorized=False)
    exact(restore['audit_replay'],dict(handoff=handoff,signed_boots=4,verified_http=http,verified_cli=16,
                                      matched_pairs=6,stale_rejected=True,wrong_scope_rejected=True,
                                      isolated_process=True,
                                      independent_custody=False,resume_authorized=False))
    exact(restore['audit'],dict(level='Metadata',boots=4,matched_pairs=6,cli_reads=16,
                               http_receipts=http,list_denials=12,closed_files=4,policy_rechecked=True,
                               ready_reads=6,control_reads=26,retry_responses=retries,
                               bracketed_cli_reads=6,metadata_reads=24,withdrawal_denials=8,
                               scope_denials=24,partial_denials=2,retained_restore=1,
                               prefix_reads=3,interrupted_prefixes=1))
    outage=restore['interruption']
    require(type(outage) is dict and type(outage.get('recovery_ms')) is int and
            0 < outage['recovery_ms'] < 600000)
    exact(outage,dict(exits=dict(kubernetes=-9,etcd=-9),discarded_reads=1,peer_denials=2,
                      recovery_ms=outage['recovery_ms']))
    exact(restore['failure_control'],dict(phase='Failed',result='fail',before_restart=1,after_restart=1))
    exact(restore['receipts'],dict(sealed=2,fresh_process_reads=4,closing_checks=6,
                                    cli_reads_checked=16,config_replacements_rejected=1,receipt_replacements_rejected=1,
                                    swapped_namespace=1,swapped_reader=1,independent_custody=False))
    exact(restore['backup'],dict(metadata_only=True,revision_rejected=True,replacement_rejected=True,
                                 metadata_reads=18,backup_only_denial=403,restore_still_readable=1,
                                 changes_during_read_rejected=1,verified_pairs=6,name_denials=6,namespace_denials=6,list_denials=6,
                                 retired_denials=4))
    scope=dict(closing_metadata_checks=6,late_revision_rejected=1,late_replacement_rejected=1,
               late_withdrawal_rejected=1,restarts=3,scoped_reads=6,namespace_denials=6,name_denials=6,list_denials=6,nodes=0,
               retired=403,revision_preserved=True,replacement_rejected=True,readers=2,empty_checks=4,
               revision_rejected=True,peer_preserved=True,retired_denials=4)
    require(json.dumps(restore['isolation'],sort_keys=True)==json.dumps(scope,sort_keys=True))
    require(integers(restore[k] for k in ('crds','workloads','list_denied','other_resource')))
    require(restore['controller'] is False and restore['restored_data'] is False and
            restore['phase']=='unreported' and restore['crds']==13 and restore['workloads']==0 and
            restore['list_denied']==restore['other_resource']==403)


def check_custody(report):
    # Keep this expectation independent of the drill and distinguish 1 from true.
    tenant=dict(offline_review=dict(swapped_marker_denials=['review','compare','seal'],original_receipts=64,
                    archive_match=dict(matched_rows=64,acknowledged_rows=64,pending_sequence=None,release='held')),
                restored_next=33,ordered_rows=64,verified_receipts=64,stale_rejected=True,
                history=dict(reports=64,failures=21,unknowns=10,outstanding_adverse=0,latest_referenced=True),
                assessments=dict(failures=21,unknowns=10,ordered_references=31,
                                 partial_restart=True,final_pass_sequence=64,drained_gauges=2),
                cross_tenant_rejected=True,revoked_before_read=True,post_revocation_review='metadata only')
    tenant['paired_restore']=dict(matched_rows=64,acknowledged_rows=64,pending_sequence=None,
        history=dict(reports=64,failures=21,unknowns=10,outstanding_adverse=0,latest_referenced=True),
        revoked=True,promoted=False,pending_operations=0,release='held',customer_acceptance='pending',
        rejected=['before_withdrawal','peer_archive','image_digest'])
    publication=dict(packets=64,existing_files_preserved=True,revoked_before_read=True,
                     restore_denials=['missing','peer'])
    expected=dict(scope='isolated synthetic HTTPS',api_restarts=1,production='held',
                  guarded_resume=dict(checkpoint_tenants=2,missing_exit=3,swapped_exit=3,
                      paused_replays=4,denied_grants=4,owner_resumes=2,shutdown='lifespan_complete'),
                  journal_damage=dict(tenant='harbor',missing_sequence=16,server_rows=32,peer_rows=64,
                                      delivery_blocked=True,seal_blocked=True),
                  independent_custody=False,customer_acceptance='pending',
                  tenants=dict(
                      harbor=tenant|dict(publication=dict(**publication,child_exit=75,
                          retry='staged',waiting_checked=True),interruption=dict(child_exit=73,status='reserved',
                          retry='accepted',sequence=33,stale_rejected=True)),
                      summit=tenant|dict(publication=dict(**publication,child_exit=76,
                          retry='unchanged',waiting_checked=False),interruption=dict(child_exit=74,status='committed',
                          retry='duplicate',sequence=33,stale_rejected=True))))
    expected['aging'] = {
        name:dict(evaluations=['unknown','deferred'],source_failures=failures,
                  matched_rows=1,revoked=True,promoted=False,pending=0,
                  case_history=dict(stale_events=1,stale_evaluations=1,deferred_evaluations=1,
                                    report_events=0,gap_events=0,reused_reports=0,
                                    passes_before_case=0,scheduler_updates=0))
        for name,failures in [('harbor',0),('summit',1)]}
    # Of the first 32 packets, ten fail and five are unknown. Timing can
    # vary, but the restart must split those fifteen between both states.
    require(type(report) is dict and type(report.get('tenants')) is dict
            and set(report['tenants']) == set(expected['tenants']))
    window=report.get('contention')
    require(type(window) is dict)
    submitted,confirmed=(window.get(k) for k in ('submitted_after_due_ms','confirmed_after_due_ms'))
    require(integers([submitted,confirmed]) and 1000<=submitted<confirmed<5000 and
            confirmed//1000>=submitted//1000+2)
    expected['contention']=dict(blocked='harbor',peer='summit',submitted_after_due_ms=submitted,
        confirmed_after_due_ms=confirmed,peer_result='unknown',recovered_result='fail',
        matched_reports=2,withdrawals=2,shutdown='lifespan_complete')
    for name, row in expected['tenants'].items():
        measured = report['tenants'][name]
        require(type(measured) is dict and type(measured.get('assessments')) is dict)
        # A pass may be superseded before the next poll. Initial missing
        # evidence and repeated polls cannot count as fresh observations.
        quality=measured.get('quality')
        require(type(quality) is dict and type(quality.get('reasons')) is dict)
        linked=quality.get('distinct_references')
        repeats=quality.get('repeat_references')
        missing=quality['reasons'].get('missing')
        require(integers([linked,repeats,missing]) and 32<=linked<=64 and
                repeats>=0 and missing>=0 and repeats+missing<=15)
        row['quality']=dict(distinct_references=linked,repeat_references=repeats,
            superseded_passes=64-linked,pending_latest_pass=False,
            outcomes={'pass':linked+repeats-31,'fail':21,'unknown':10+missing,'deferred':0},
            reasons=dict(reported=linked+repeats,missing=missing,stale=0,maintenance=0),
            last_evaluation=dict(reason='reported',result='pass'))
        # Before the first failure, only packets 1 and 2 could pass without
        # an open case. Every later distinct report requires its own event.
        lineage=measured.get('case_history')
        require(type(lineage) is dict)
        prior=lineage.get('passes_before_case')
        gaps=int(missing>0)
        require(type(prior) is int and 0<=prior<=min(2,linked-32) and not (gaps and prior))
        row['case_history']=dict(report_events=linked-prior,gap_events=gaps,
            reused_reports=repeats,passes_before_case=prior,scheduler_updates=linked-prior+gaps-1)
        row['paired_restore']=dict(row['paired_restore'],case_history=row['case_history'])
        sample = measured['assessments']
        consumed, pending = sample.get('restart_consumed'), sample.get('restart_pending')
        require(type(consumed) is int and type(pending) is int and
                consumed > 0 and pending > 0 and consumed + pending == 15)
        # Ordered non-passing source verdicts from the first 32 packets.
        remaining=(['fail','unknown','fail']*5)[consumed:]
        queue=dict(failures=remaining.count('fail'),unknowns=remaining.count('unknown'),
                   latest_pass_pending=True,next_report=remaining[0])
        row['assessments']=dict(row['assessments'],restart_consumed=consumed,
                                restart_pending=pending,paused_queue=queue)
    require(json.dumps(report,sort_keys=True)==json.dumps(expected,sort_keys=True))


def check_history_readers(records, phase):
    """Derive permissible progress independently from the write phase and reader order."""
    require(type(records) is list and 2 <= len(records) <= 6)
    size = phase*12
    lost = retired = finished = False
    expected = 'harbor'
    for row in records:
        require(not finished and type(row) is dict and
                set(row) == {'tenant','verified','ranges','outcome'} and row['tenant'] == expected)
        verified, ranges = row['verified'], row['ranges']
        require(integers([verified,ranges]))
        if row['outcome'] in ('watermark_lost','leader_changed'):
            require(row['outcome']!='leader_changed' or phase==1)
            # Only opening and closing bounds can be retried. Never a partial poll.
            require(not lost and (ranges,verified) in ((0,0),(1,size)))
            lost = True
        elif row['outcome'] == 'retired':
            require(phase == 2 and expected == 'summit' and not retired and (ranges,verified) == (1,12))
            retired = True
        else:
            require(row['outcome'] == 'complete' and (ranges,verified) == (2,size))
            if expected == 'harbor':
                expected = 'summit'
                continue
            finished = True
        expected = 'harbor'
    require(finished and retired == (phase == 2))


def check_kafka_writes(kafka):
    marks=kafka['recovery_marks_us']
    require(type(marks) is list and len(marks)==4 and integers(marks)
            and 0<marks[0]<marks[1]<marks[2]<marks[3]<2**63
            and round(marks[3]/1000)==kafka['write_recovery_ms'])
    writes=kafka['write_checks']
    require(type(writes) is list and len(writes)==3)
    for i,(phase,allowed) in enumerate([('initial',{1}),('leader_loss',{2,3}),('rejoined',{1,2,3})]):
        row=writes[i]
        require(type(row) is dict and set(row)=={'leaders','prefixes','verified_reports','phase','readers','routes'}
                and row['phase']==phase and type(row['leaders']) is dict
                and set(row['leaders'])=={'harbor','summit'} and integers(row['leaders'].values())
                and set(row['leaders'].values())<=allowed)
        check_history_readers(row['readers'],i)
        routes=row['routes']
        require(type(routes) is list and len(routes)==len(row['readers']))
        for reader,route in zip(row['readers'],routes,strict=True):
            tenant=reader['tenant']
            require(type(route) is dict and type(route.get('observations')) is list)
            count=len(route['observations'])
            require(1<=count<=20 and (i or count==1))
            current=dict(leader=row['leaders'][tenant], in_sync=[2,3] if i==1 else [1,2,3])
            prior=[]
            if i:
                prior=[dict(leader=writes[i-1]['leaders'][tenant],
                            in_sync=[2,3] if i==2 else [1,2,3])]*(count-1)
            exact(route,dict(tenant=tenant,observations=[*prior,current]))
        exact(row['prefixes'],dict(harbor=12*i,summit=12*i))
        exact(row['verified_reports'],dict(harbor=12,summit=12))


def check_resilience(report):
    require(set(report)=={'scope','production','customer_acceptance','postgres','kafka','keycloak','watchdog','kafka_origin'})
    check_kafka_origin(report['kafka_origin'],True)
    require(report['production']=='held' and report['customer_acceptance']=='pending'
            and report['scope']=='single-host synthetic loopback')
    pg=report['postgres']
    kafka=report['kafka']
    require(set(pg)=={'transport','mode','primary_stopped','standby_promoted','tenants','recovery_ms'} and
            set(kafka)=={'write_checks','recovery_marks_us','publisher_observations','withdrawal_observations','database_transport','inbox','broker_denials','reader_withdrawal','brokers','setup_origins','topic_setup_attempts','initial_metadata_attempts','verified_topology','minimum_in_sync','leader_loss','replicas_after_rejoin','tenants','write_recovery_ms'})
    check_kafka_writes(kafka)
    for transport in (pg['transport'],kafka['database_transport']):
        exact(transport,dict(protocol='TLSv1.3',server_verification='verify-full',role_bound=True,
                             synchronous_sessions=2,replay_barrier=True,
                             access_rules_checked=['primary','standby','promoted']))
    require(pg['mode']=='remote_apply' and pg['primary_stopped'] is True and pg['standby_promoted'] is True)
    require(type(kafka['initial_metadata_attempts']) is int and kafka['initial_metadata_attempts'] in range(1,5))
    require(type(kafka['topic_setup_attempts']) is int and kafka['topic_setup_attempts'] in (1,2))
    origins=kafka['setup_origins']
    require(type(origins) is list and len(origins)==kafka['topic_setup_attempts'])
    for pair in origins:
        require(type(pair) is list and len(pair)==2 and integers(pair) and set(pair)<={1,2,3})
    require(kafka['verified_topology']==['initial','leader_loss','rejoined'])
    require(kafka['leader_loss'] is True and kafka['brokers']==kafka['replicas_after_rejoin']==3 and
            kafka['minimum_in_sync']==2 and integers([kafka[k] for k in
            ('brokers','replicas_after_rejoin','minimum_in_sync')]))
    for duration in (pg['recovery_ms'],kafka['write_recovery_ms']):
        require(type(duration) is int and duration>0)
    for provider,target in [(pg,dict(committed=32,missing=0,duplicates=0,other_rows=0,
                                    other_write='denied',new_writes=1)),
                            (kafka,dict(before=12,degraded=12,rejoined=12,verified=36,missing=0,
                                        duplicates=0,wrong_binding='denied'))]:
        require(set(provider['tenants'])=={'harbor','summit'})
        for result in provider['tenants'].values():
            require(result==target and all(type(result[k]) is type(v) for k,v in target.items()))
    exact(kafka['broker_denials'],{
        phase:{t:['reader_peer_metadata','publisher_peer_metadata','publisher_read','reader_write'] for t in ('harbor','summit')}
        for phase in ('initial','leader_loss','rejoined')})
    observations=kafka['withdrawal_observations']
    require(type(observations) is dict and set(observations)=={'before','after'})
    grants=kafka['publisher_observations']
    require(type(grants) is dict and set(grants)=={'harbor','summit'})
    checks=[(observations['before'],'visible',None), (observations['after'],'denied','visible')]
    checks.extend((rows,'visible','denied') for rows in grants.values())
    for rows,expected,transient in checks:
        require(type(rows) is list and 3<=len(rows)<=36)
        seen=set()
        for row in rows:
            require(type(row) is list and len(row)==2 and len(seen)<3)
            broker,status=row
            require(type(broker) is int and broker in (1,2,3))
            if status==expected:
                seen.add(broker)
            else:
                require(transient is not None and status==transient and broker not in seen)
        require(seen=={1,2,3})
    exact(kafka['reader_withdrawal'],dict(harbor='metadata_denied',summit='receipt_verified'))
    exact(kafka['inbox'],{
        t:dict(start_positions=[0,first,24],committed=36,redeliveries=2,rollback_verified=True,
               concurrent_first_delivery=True,gap_denied=True,peer_denied=True,changed_generation_denied=True)
        for t,first in [('harbor',7),('summit',10)]})
    kc=report['keycloak'].copy()
    elapsed=kc.pop('handoff_ms',None)
    require(type(elapsed) is dict and set(elapsed)=={'initial','rollover'} and
            all(type(n) is int and n>0 for n in elapsed.values()))
    starts = kc.pop('issuer_start', None)
    require(type(starts) is dict and set(starts) == set(elapsed))
    for stage, row in starts.items():
        check_issuer_start(row, 'engine')
        require(row['copy_ms'] + row['ready_ms'] <= elapsed[stage])
    require(starts['initial']['build_ms'] == starts['rollover']['build_ms'])
    windows=kc.pop('denial_windows',None)
    require(type(windows) is dict and set(windows)=={'before_pin','retired','disabled'})
    for row in windows.values():
        require(type(row) is dict and set(row)=={'lifetime_seconds','remaining_seconds'}
                and integers(row.values()) and 0 < row['remaining_seconds'] <= row['lifetime_seconds'] <= 300)
    require(windows['disabled']['lifetime_seconds']==windows['before_pin']['lifetime_seconds']
            and windows['disabled']['remaining_seconds'] <= windows['before_pin']['remaining_seconds'])
    exact(kc,dict(issuer='local Keycloak re-import',new_before_pin=401,overlap=[200,200],
                     retired=401,current=200,other_tenant=403,disabled=403,human_mfa=False))
    monitor=report['watchdog']
    require(monitor==dict(transitions=4,repeated_outage_suppressed=True,recovery='healthy',
                         wrong_tenant='denied',external_delivery=False)
            and monitor['repeated_outage_suppressed'] is True and monitor['external_delivery'] is False)


def check_financial(report):
    common = dict(release='held', customer_acceptance='pending')
    profiles = dict(
        deposit_bank=dict(**common, withdrawn=True, revisions=2, closed=1, outstanding=0,
                          historical_failures=1, historical_unknowns=1),
        psp=dict(**common, withdrawn=True, revisions=3, closed=1, outstanding=1,
                 historical_failures=2, historical_unknowns=2))
    nigeria = dict(profiles=profiles, signed_extracts=6, sender_interruptions=2, recovered_receipts=2,
                   peer_pins_denied=2, changed_pins_denied=2, revoked_retries_denied=2,
                   unchanged_heads=2)
    first = dict(scope='synthetic loopback TLS', tenants=2, countries=['GH','SN'],
          signed_extracts=6, duplicate_retries=2, sender_exit_codes=[74,74], corrected_windows=2, restart_reviews=2,
          recovered_receipts=2, conflicts_rejected=2, revoked_retries_denied=2,
          pending_replacements_blocked=1, withdrawals=2, customer_acceptance='pending', external_actions=0, release='held')
    exact(report, dict(**common, scope='synthetic loopback TLS', external_actions=0,
                       ghana_senegal=first, nigeria=nigeria))


def check_console(report):
    report = report.copy()
    check_issuer_start(report.pop('issuer_start', None), 'assurance')
    # Expected outcomes for the fixed 23-check browser fixture, before remediation.
    # Compare canonical JSON to avoid accepting booleans as counts.
    expected=dict(scope='isolated synthetic browser',identity='Keycloak 26.4.7',second_factor='TOTP',
                  financial=dict(country='NG', domains=5, languages=3, gap_visible_then_revoked='SN', restart='closed',
                                 submitted=False, member_denied=403),
                  agent_review=dict(prior_gap_acknowledged=True,synthetic=True,controls=16,replay='duplicate',local_reads=1,
                                    revoked=True,restart_denial=403,member_denial=403,external_execution=False),
                  accounts=5,invalid_code=401,csrf=403,tenant_denial=403,member_denial=403,
                  withdrawal=403,stale_withdrawal=409,logout=401,restart_session=401,
                  grant_continuity=dict(paused=403, revoked=403, prior_attestation_blocked=True,
                                        prior_seal_blocked=True, matched_grants=3, recovered_reports=1),
                  receipts_recovered=2,case='verified then closed',report_printed=True,
                  stale_closure=409,replacement_reverified=True,
                  capabilities=len(LINKS),checks=len(POLICIES),packages=4,synthetic_peers=24,
                  coverage=round(100*19/23,1),score=54.5,scenario_net_usd=500,
                  production='held',customer_acceptance='pending')
    require(json.dumps(report,sort_keys=True)==json.dumps(expected,sort_keys=True))


def inspect(files):
    verify(files)
    native_inputs.verify_locks(files)
    # A re-sealed candidate must name the same pinned issuer as the verifier.
    rows = json.loads(files['ops/services.lock.json'], object_pairs_hook=unique_keys)
    require([r['sha256'] for r in rows if r['url'].endswith('/'+kafka_runtime.ARCHIVE)]
            == [kafka_runtime.PINS['archive']])
    require([r['sha256'] for r in rows if r['url'].endswith('/'+ARCHIVE)] == [distribution()])

    def report(name):
        return json.loads(files['evidence/'+name+'.json'],object_pairs_hook=unique_keys)

    loop = report('loopback')
    readiness = loop['readiness'].copy()
    version=readiness.pop('scope_version',None)
    require(type(version) is str and re.fullmatch('[0-9a-f]{64}',version))
    exact(readiness,dict(production_ready=False,customer_acceptance='pending',
                        environment='isolated',pending=GATES,supplier_access_current=True,
                        expired_subjects=[],unowned_assets=[]))
    require(set(loop)=={'environment','tenants','local_integrations','synthetic_profiles',
                        'live_vendor_services','paired_rules','metrics','capabilities','policy',
                        'workflow','recovery','business_recovery','sampled_reads','stakeholders',
                        'readiness','release_review','assessments','custody','source_recovery'})
    exact(loop['source_recovery'],dict(api_restarts=2,denied_writes=[503,503],dropped=2,
              head_preserved=True,peer='healthy',
              collector_recovery=dict(scope='synthetic exports over local HTTPS',expired_posts=4,
                  committed_before_renewal=0,reconciled=4,revoked=True,
                  rejected_receipts=['other_queue','missing'],
                  missing_signature_pending=['host-configuration'],
                  recovered_duplicates=['host-configuration','indicator-lifetime','restore-report'],
                  outcomes={'host-configuration':'fail','indicator-lifetime':'pass',
                            'misp-attribute':'unknown','restore-report':'fail'}),
              passive_review=dict(after_restart=True,same_second=True,pending='unknown',
                  prior_closure=409,prior_verification=409,unreviewed_closure=403,
                  unchanged_reused=True,reviewed_case='closed',revoked=True,
                  history=dict(evaluations=4,confirmed=3,unknown=1,deferred=0,tied_evaluations=2,
                               matched_receipts=2,retained_batches=2)),
              monitor=dict(stopped='stale',coverage='unknown',resumed='current',
                           gap_over_one_second=True,polls=2,transitions=1,old_pin='unverified'),
              transitions=['alarm','maintenance','unavailable','maintenance']))
    exact([loop['capabilities'],loop['tenants'],loop['paired_rules'],loop['live_vendor_services']],
          [16,2,4,[]])
    require(loop['environment']=='isolated TLS loopback' and
            loop['policy']=='test decision, approved local effect, replay, rollback, verified close')
    exact(loop['local_integrations'],['filesystem changes','package inventory','API','SQLite backup',
                                      'TLS policy contract fixture'])
    exact(loop['synthetic_profiles'],['coraza','falco','gitleaks','ingress-review','keycloak',
          'kubernetes','netbox','pgaudit','restic','stix-match','suricata','wazuh','zeek'])
    exact(loop['workflow'],dict(copies=[
          dict(state=state,receipts=n,witnesses=count,edit_rejected=True,head_verified=True)
          for state,n,count in [('approved',0,2),('applied',1,4),('rolled_back',1,5)]],
          older_copy_rejected=True,independent_anchor=False,external_effects=0))
    # The snapshot includes 13 provider batches, two local batches and three case fixtures.
    source_receipts = 13 + 2 + 3
    exact(loop['recovery'],dict(incident=21,operation=1,event=18,audit=45+source_receipts,receipt=0,revoked=0,
                                policy_matches=True,pending_reconciliation=1))
    metrics=loop['metrics'].copy()
    for key in ('event_bytes','p95_seconds'):
        value=metrics.pop(key)
        require(type(value) is int and value>=int(key=='event_bytes'))
    # 19 source events, 18 initial report gaps, one failed policy, two silent
    # sources, 18 late reports and three policy updates. The four unknown
    # reports have their own evidence alongside the initial gaps. Eight report
    # passes now retain their open cases from the initial gap.
    exact(metrics,dict(events=61,by_state=dict(acknowledged=1,closed=1,open=40),
                       p1_ack_missed=0,pending=0))
    exact(loop['release_review'],dict(examined_locally=len(GATES),production_accepted=0,
            stale_replay=409,other_tenant='unreviewed',release='held'))
    recovery=loop['business_recovery'].copy()
    reads=loop['sampled_reads'].copy()
    groups=reads.pop('tenants',None)
    require(type(groups) is dict and set(groups)=={'harbor','summit'})
    combined=[]
    for group in groups.values():
        require(type(group) is dict)
        tail=group.get('slowest_ms')
        require(type(tail) is list and len(tail)==5 and
                all(type(v) is float and math.isfinite(v) and v>0 for v in tail)
                and tail==sorted(tail,reverse=True))
        exact(group,dict(verified_receipts=40,slowest_ms=tail,p95_ms=tail[2]))
        combined.extend(tail)
    require(reads.get('p95_ms')==sorted(combined,reverse=True)[4])
    for duration in (recovery.pop('restore_seconds'),reads.pop('p95_ms')):
        require(type(duration) is float and math.isfinite(duration) and duration>0)
    exact(recovery,dict(lost_committed_rows=0,totals=dict(STN=[1,990],USD=[2,2480]),
                        replay_idempotent=True,appointment_reconciled=True,unauthorized_read_denied=True,
                        scope='synthetic only',customer_signoff='pending'))
    exact(reads,dict(completed=80,concurrency=8,errors=0))
    denials=dict.fromkeys(('tenant','gate','withdrawn','superseded'),len(GATES))
    exact(loop['custody'],dict(local_packets=len(GATES),rejected_packets=denials,distinct_keys_required=True,
                               audit_prefix_checked=True,independent_custody=False,production_approved=False))
    scope=loop['stakeholders']
    mapped={str(i):[f'NW-{j:03d}' for j in ids] for i,(ids,_) in enumerate(LINKS,1)}
    require(len(mapped)==16 and sorted(k for group in mapped.values() for k in group)==
            [f'NW-{i:03d}' for i in range(1,33)])
    require(scope==dict(assigned=[7,16],before_acceptance=403,raw_cases=403,cross_tenant=403,
            revoked=403,stale_approval=409,wrong_evidence=409,owner_confirmation=403,
            stale_confirmation=409,local_retests=32,production_accepted=0,other_tenant_verified=0,coverage=mapped))
    require(integers([value for value in scope.values() if not isinstance(value,(dict,list))]))
    assessments = loop['assessments']
    exact(assessments.get('first_receipt'),dict(server='accepted',local='unconfirmed',
                                                retry='duplicate',history_rows=1))
    require(set(assessments)=={'late_reports','first_receipt','overview','additional_extracts','signed_extracts','signed_reports',
             'modified_export_rejected','duplicate_recognized','profiles','checks','first','runs',
             'retest','review','human_review_required','revoked','other_tenant'})
    require(assessments['revoked'] is True and assessments['other_tenant']=='disabled' and
            assessments['human_review_required'] is True and len(assessments['first'])==assessments['checks'])
    expected={'image-inventory':'fail','package-review':'fail','exposure-review':'fail',
              'cloud-findings':'fail','dependency-review':'pass','infrastructure-review':'pass',
              'cloud-controls':'pass','findings-review':'unknown'}
    # These fixture verdicts are intentionally independent of the native services.
    initial=expected|{'access-policy':'fail','backup-current':'unknown','build-policy':'fail',
            'cloud-compliance':'pass','database-reporting':'unknown','endpoint-baseline':'pass',
            'gateway-reporting':'unknown','host-configuration':'pass','indicator-lifetime':'pass',
            'misp-attribute':'unknown','network-reporting':'pass','restore-report':'fail',
            'sbom-inventory':'pass','storage-reporting':'pass','workload-policy':'unknown'}
    exact(assessments['first'],initial)
    require(integers([assessments['signed_extracts'],assessments['signed_reports'],assessments['checks']]))
    require(assessments['signed_extracts']==8 and assessments['signed_reports']==19 and assessments['modified_export_rejected'] is True)
    require(assessments['additional_extracts']==expected and assessments['checks']==23 and
            assessments['duplicate_recognized'] is True and assessments['retest']=='pass')
    review=dict(intermediate_gaps=1,stale_closure=409,stale_verification=409,
                unverified_closure=403,verification_reset=True)
    require(json.dumps(assessments.get('review'),sort_keys=True)==json.dumps(review,sort_keys=True))
    require(type(assessments['runs']) is int and assessments['runs']>=5)
    overview=assessments['overview']
    after=assessments['first']|{'access-policy':assessments['retest']}
    require(set(after)==set(POLICIES) and assessments['first']['access-policy']=='fail')
    completed=sorted(name for name,rule in POLICIES.items() if rule['profile']!='heartbeat')
    exact(assessments['profiles'],completed)
    arrivals={k:initial[k] for k in completed if k!='access-policy'}
    exact(assessments['late_reports'],arrivals)
    require(assessments['signed_reports']==len(completed))
    counts={status:list(after.values()).count(status) for status in ('fail','pass','unknown','deferred')}
    # Recompute the two reported rates from the synthetic plan independently of the dashboard.
    critical={'web','node','app','db','backup'}
    weights={control:1+int(POLICIES[control]['assets'][0] in critical)
             for control,value in after.items() if value in ('fail','pass')}
    failed=sum(weight for name,weight in weights.items() if after[name]=='fail')
    require(sum(counts.values())==23)
    exact(overview,dict(counts=counts,awaiting_review=1+list(arrivals.values()).count("pass"),overdue=0,
          coverage_percent=round(100*(counts['pass']+counts['fail'])/23,1),
          failed_weight_percent=round(100*failed/sum(weights.values()),1)))
    check_services(report('services'),report('cluster'))
    check_providers(report('providers'))
    check_custody(report('custody'))
    check_console(report('desk'))
    check_financial(report('financial'))
    check_resilience(report('resilience'))
    match_kafka(report('services'),report('resilience'))
    check_stream(report('stream'))
    check_references(report('mitre'),report('frameworks'),
                     {d:report(d+'.layer') for d in ('enterprise','mobile','ics')},
                     checked_catalog(files['config/mitre.json']))
    tests = files['evidence/regression.txt'].decode()
    passed = re.findall(r'^(test_\w+) \([^)]+\) \.\.\. ok$',tests,re.M)
    require(len(passed)==len(re.findall('^test_',tests,re.M)) and
            re.search(rf'Ran {len(passed)} tests in [0-9.]+s\s+OK\s*\Z',tests))
    table = list(csv.DictReader(io.StringIO(files['evidence/acceptance.csv'].decode())))
    backlog=list(csv.DictReader(io.StringIO(files['pilot-backlog.csv'].decode())))
    details=files['ops/tasks.txt'].decode().splitlines()
    require(len(table)==len(backlog)==len(details)==32)
    for i,(row,task,detail) in enumerate(zip(table,backlog,details),1):
        _,local,remaining=detail.split('|')
        name = row['Passing scoped test']
        require(row=={'ID':task['ID'],'Work item':task['Work item'],'Responsible role':task['Proposed owner'],
                      'Passing scoped test':name,'Local evidence':local,'Remaining acceptance':remaining})
        require(row['ID']==f'NW-{i:03d}' and remaining.strip() and local.strip()
                and name.startswith(f'test_{i:02d}_') and passed.count(name)==1 and
                tests.splitlines().count(f'{name} (tests.test_service.Platform.{name}) ... ok')==1)
    return dict(release='held',production_ready=False,customer_acceptance='pending',
                pending=GATES,inventory='consistent',local_tests=len(passed))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-production',action='store_true')
    args = parser.parse_args()
    try:
        outcome = inspect(contents(Path.cwd()))
    except (OSError,ValueError,KeyError,TypeError,AttributeError,csv.Error,subprocess.SubprocessError):
        print(json.dumps(dict(release='held',production_ready=False,inventory='invalid')))
        return 2
    print(json.dumps(outcome,indent=2,sort_keys=True))
    return 3 if args.require_production else 0


if __name__=='__main__':
    raise SystemExit(main())
