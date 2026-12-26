"""Synthetic contracts and accounting invariants independent of the native browser check."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from unittest import TestCase
from unittest.mock import patch

from cyberengine import financial as fs
from cyberengine.financial_service import report_due
from cyberengine.stakeholders import latest
from cyberengine.store import digest, now, txn
from scripts.financial_lab import enrollment, sign, window
from scripts.release import check_source
from tests import test_service


class Finance(TestCase):
    setUpClass = classmethod(test_service.Platform.setUpClass.__func__)
    tearDownClass = classmethod(test_service.Platform.tearDownClass.__func__)
    setUp = test_service.Platform.setUp
    token = test_service.Platform.token
    request = test_service.Platform.request

    def enroll(self, country="NG", **options):
        self.plan, self.keys = enrollment(country, **options)
        self.key = self.request("owner", "fs-plan", self.plan)["enrollment"]
        self.stamp = now()
        self.raw = window(self.key, self.keys, self.stamp, country)

    def send(self, status=200, **changes):
        return self.request("database", "fs-batch", sign(self.raw | changes, self.keys), status)

    def view(self):
        return self.request("analyst", "fs-status")

    def target(self):
        entry = self.view()["oldest"]
        return dict(enrollment=self.key, receipt=entry["receipt"], finding=entry["finding"])

    def test_scope_requires_separate_keys_tier_and_complete_asset_consent(self):
        self.assertEqual(self.view()["state"], "disabled")
        plan, _ = enrollment()
        for changes in [dict(institution="payment_provider"), dict(tier=2),
                        dict(core_key=plan["rail_key"]), dict(assets=["app"]*5),
                        dict(expires=now()-1), dict(country="GH", institution="regulated_institution"),
                        dict(loss_high=1), dict(country="SL"), dict(tier=True)]:
            self.request("owner", "fs-plan", plan | changes, 422)
        self.request("analyst", "fs-plan", plan, 403)
        self.enroll()
        self.request("owner", "fs-plan", plan, 409)
        self.assertIsNone(self.view()["latest"])
        self.scope["assets"]["db"]["owner"] = "dev"
        self.assertEqual(self.view()["state"], "scope_changed")
        self.send(403)

    def test_wrong_collectors_swapped_keys_tenant_and_replay(self):
        self.enroll()
        self.request("identity", "fs-batch", self.raw, 403)
        self.request("owner", "fs-batch", self.raw, 403)
        self.request("database", "fs-batch", self.raw, 403, t="summit")
        self.send(403, tenant="summit")
        self.send(403, currency="XOF")
        for part in ("core", "rail", "assurance"):
            self.request("database", "fs-batch", self.raw | {part+"_signature": "1"*128}, 403)
        self.request("database", "fs-batch", self.raw | {"rail_signature": self.raw["core_signature"]}, 403)
        self.send(409, sequence=2)
        original = self.send()
        self.assertEqual(self.send(), dict(duplicate=True, receipt=original["receipt"]))
        self.send(409, rail=dict(complete=False, rows=[]))
        self.assertEqual(self.view()["windows"], 1)

    def test_forbid_raw_identifiers_floats_duplicates_and_future_records(self):
        self.enroll()
        row = self.raw["rail"]["rows"][0]
        for rows in [[row, row], [row | {"account":"fictional"}], [row | {"ref":True}],
                     [row | {"amount_minor": 1.5}], [row | {"amount_minor": -1}], [row]*65]:
            self.send(422, rail=dict(complete=True, rows=rows))
        self.send(422, observed_at=now()+3600)
        self.send(422, assurance=self.raw["assurance"] | {"red":self.raw["assurance"]["red"] | {"linked":4}})
        self.assertEqual(self.view()["windows"], 0)

    def test_equal_totals_reversals_and_unknowns(self):
        self.enroll()
        broken = deepcopy(self.raw["rail"])
        broken["rows"][0]["amount_minor"] += 55
        broken["rows"][1]["amount_minor"] -= 55
        self.send(rail=broken)
        view = self.view()
        self.assertEqual(view["latest"]["settlement"],
                         dict(comparable=2, mismatched=2, unmatched=0, net_difference_minor=0,
                              alerts=1, complete=True))
        self.assertEqual(view["csat_draft"]["risk_management"], "fail")
        self.assertEqual(view["annual_scenario_units"], [25000, 200000])
        self.assertNotIn("amount_minor", json.dumps(view))
        self.assertEqual(len(view["gates"]), 8)
        self.assertFalse(view["submitted"])
        with patch("cyberengine.financial_service.now", return_value=self.stamp+2):
            self.send(revision=2, observed_at=self.stamp+1, rail=self.raw["rail"] | {"complete":False})
            self.assertEqual(self.view()["latest"]["controls"]["payments"], "unknown")
            self.assertIsNone(self.view()["latest"]["settlement"]["net_difference_minor"])
            rev = deepcopy(self.raw["rail"])
            rev["rows"][0]["reversed"] = True
            self.send(revision=3, observed_at=self.stamp+2, rail=rev)
            self.assertEqual(self.view()["latest"]["settlement"]["net_difference_minor"], 51000)

    def test_new_window_cannot_bypass_gap_and_retest_invalidates_review(self):
        self.enroll()
        self.send(assurance=self.raw["assurance"] | dict(supplier_exit_test=None))
        first = self.target()
        self.request("reviewer", "fs-verify", first, 409)
        with patch("cyberengine.financial_service.now", return_value=self.stamp+5):
            self.send(sequence=2, observed_at=self.stamp+1)
            self.assertEqual(self.view()["outstanding"], 2)
            self.assertEqual(self.target(), first)
            self.send(revision=2, observed_at=self.stamp+2)
            self.request("reviewer", "fs-verify", first, 409)
            revised = self.target()
            self.request("owner", "fs-verify", revised, 403)
            self.request("reviewer", "fs-verify", revised)
            self.send(revision=3, observed_at=self.stamp+3)
            self.request("owner", "fs-close", revised, 409)
            current = self.target()
            self.request("owner", "fs-close", current, 409)
            self.request("reviewer", "fs-verify", current)
            self.request("reviewer", "fs-close", current, 403)
            self.request("owner", "fs-close", current)
            self.assertEqual(self.view()["oldest"]["sequence"], 2)
            self.send(409, revision=4, observed_at=self.stamp+4)

    def test_replay_after_correction_cannot_refresh_or_reopen(self):
        self.enroll(max_age_seconds=60)
        first = self.send()
        with patch("cyberengine.financial_service.now", return_value=self.stamp+5):
            self.send(revision=2, observed_at=self.stamp+1)
            target = self.target()
            self.request("reviewer", "fs-verify", target)
            self.request("owner", "fs-close", target)
        with patch("cyberengine.financial_service.now", return_value=self.stamp+62):
            before = self.view()
            self.assertEqual(self.send(), dict(duplicate=True, receipt=first["receipt"]))
            self.send(409, assurance=self.raw["assurance"] | dict(model_bias=False))
            self.request("database", "fs-batch", self.raw | dict(core_signature="0"*128), 403)
            self.assertEqual(self.view(), before)
            self.assertTrue(before["latest"]["stale"])
            self.assertEqual(before["latest"]["state"], "closed")
            self.assertEqual(before["counts"]["pass"], 0)
            self.request("owner", "fs-revoke", dict(enrollment=self.key))
            self.send(403)

    def test_report_identity_survives_rotation_and_new_windows(self):
        self.enroll("SN")
        self.send()
        evidence = self.raw["assurance"]
        old = evidence["internal"]
        changed = old | dict(report_ref="b"*64)
        with patch("cyberengine.financial_service.now", return_value=self.stamp+10):
            self.send(revision=2, observed_at=self.stamp+1, assurance=evidence | dict(internal=changed))
            for changes in (dict(completed=old["completed"]+1), dict(authorized=False),
                            dict(exercised=4), dict(findings_open=1), dict(linked=2),
                            dict(central_bank_at=None), dict(commission_at=self.stamp)):
                self.send(409, sequence=2, observed_at=self.stamp+2,
                          assurance=evidence | dict(internal=old | changes))
            self.send(409, sequence=2, observed_at=self.stamp+2,
                      assurance=evidence | dict(internal=changed, external=old))
            self.send(sequence=2, observed_at=self.stamp+2)
            self.assertEqual(self.view()["windows"], 2)

    def test_missing_receipt_in_middle_window_remains_visible_until_corrected(self):
        self.enroll("SN")
        self.send()
        evidence = self.raw["assurance"]
        pending = evidence["internal"] | dict(commission_at=None, report_ref="1"*64)
        with patch("cyberengine.financial_service.now", return_value=self.stamp+10):
            self.send(sequence=2, observed_at=self.stamp+1, assurance=evidence | dict(internal=pending))
            self.send(sequence=3, observed_at=self.stamp+2)
            view = self.view()
            self.assertEqual(view["oldest"]["sequence"], 1)
            self.assertEqual(view["latest"]["sequence"], 3)
            self.assertEqual(view["receipt_gaps"]["counts"], dict(pending=1, overdue=0, late=0))
            self.assertEqual(view["receipt_gaps"]["earliest"]["sequence"], 2)
            self.assertTrue(report_due(self.cfg, "harbor"))
            self.send(409, sequence=2, revision=2, observed_at=self.stamp+3)
            self.send(sequence=2, revision=2, observed_at=self.stamp+3,
                      assurance=evidence | dict(internal=pending | dict(commission_at=self.stamp)))
            self.assertIsNone(self.view()["receipt_gaps"]["earliest"])
            self.assertTrue(report_due(self.cfg, "harbor"))
            self.assertFalse(report_due(self.cfg, "harbor"))

    def test_overdue_and_late_receipts_cannot_be_papered_over(self):
        self.enroll("CI")
        evidence = self.raw["assurance"]
        original = evidence["external"] | dict(completed=self.stamp-32*86400,
                                                commission_at=None, central_bank_at=None)
        self.send(assurance=evidence | dict(external=original))
        self.assertEqual(self.view()["receipt_gaps"]["counts"]["overdue"], 2)
        with patch("cyberengine.financial_service.now", return_value=self.stamp+10):
            settled = original | dict(central_bank_at=self.stamp, commission_at=self.stamp)
            self.send(revision=2, observed_at=self.stamp+1, assurance=evidence | dict(external=settled))
            self.assertEqual(self.view()["receipt_gaps"]["counts"]["late"], 2)
            replacement = evidence["external"] | dict(report_ref="2"*64)
            self.send(409, revision=3, observed_at=self.stamp+2, assurance=evidence | dict(external=replacement))
            self.request("reviewer", "fs-verify", self.target(), 409)
            self.assertEqual(self.view()["latest"]["controls"]["external"], "fail")

    def test_retest_cannot_omit_original_postings(self):
        self.enroll()
        self.send()
        short = dict(complete=True, rows=self.raw["rail"]["rows"][:1])
        with patch("cyberengine.financial_service.now", return_value=self.stamp+2):
            self.send(409, revision=2, observed_at=self.stamp+1, core=short, rail=short)

    def test_withdrawal_and_expiration_hide_details_and_keep_prior_count(self):
        self.enroll()
        old = self.raw
        self.send()
        self.request("owner", "fs-revoke", dict(enrollment=self.key))
        self.assertEqual(self.view(), dict(state="revoked", release="held", customer_acceptance="pending"))
        self.send(403)
        self.enroll()
        self.request("database", "fs-batch", old, 409)
        self.assertEqual(self.view()["prior_outstanding"], 1)
        with patch("cyberengine.financial_service.now", return_value=self.plan["expires"]):
            self.assertEqual(self.view()["state"], "expired")
            self.send(403)

    def test_recurring_report_dedup_staleness_and_lost_history(self):
        self.enroll(max_age_seconds=60)
        self.send()
        current = self.target()
        self.request("reviewer", "fs-verify", current)
        self.assertTrue(report_due(self.cfg, "harbor"))
        self.assertFalse(report_due(self.cfg, "harbor"))
        with patch("cyberengine.financial_service.now", return_value=self.stamp+61):
            self.assertTrue(report_due(self.cfg, "harbor"))
            self.assertEqual(self.view()["counts"]["pass"], 0)
            self.request("owner", "fs-close", current, 409)
        with txn(self.cfg, "harbor") as db:
            entry = latest(db, "fs_summary")[self.key]
            db.execute("DELETE FROM assurance_history WHERE tag=?", (entry["tag"],))
        self.request("analyst", "fs-status", code=503)

    def test_control_failures_and_insufficient_evidence_are_distinct(self):
        self.enroll()
        result = self.send(assurance=self.raw["assurance"] | dict(
            recovery_seconds=61, data_loss_seconds=None, cloud_baseline=None, model_bias=False,
            privileged_review=False, alert_review_complete=False, channel_auth=None, board_review=None))
        for k in ("recovery", "model", "privilege", "fraud_review"):
            self.assertEqual(result["controls"][k], "fail")
        for k in ("cloud_api", "channels", "governance"):
            self.assertEqual(result["controls"][k], "unknown")

    def test_release_excludes_unsigned_postings_plans_and_signed_packets(self):
        self.enroll()
        for payload in (self.plan, self.raw, self.raw["core"], {"content":self.raw["assurance_signature"],
                                                               "purpose":fs.PURPOSE}):
            with self.assertRaises(ValueError):
                check_source("record.json", json.dumps(payload).encode())


class Calendar(TestCase):
    def test_ghana_all_tiers_and_leap_anniversary(self):
        start = int(datetime(2024,2,29, tzinfo=timezone.utc).timestamp())
        e = fs.FinancialEvidence(red=fs.Exercise(completed=start, report_ref="1"*64, authorized=True,
            independent=True, exercised=1, linked=0, findings_open=1))
        for tier, year in enumerate((2025,2025,2026,2027,2027), 1):
            p = fs.FinancialPlan.model_validate(enrollment("GH", tier=tier)[0])
            result, = fs.calendar_review(p,e,start)
            self.assertEqual(result["next_due"], f"{year}-02-28")
            self.assertEqual(fs.calendar_review(p,e,start+4*366*86400)[0]["state"],"overdue")

    def test_union_receipts_date_boundary_no_submission_inference(self):
        start = int(datetime(2026,1,1,23,30,tzinfo=timezone.utc).timestamp())
        e = fs.FinancialEvidence(internal=fs.Exercise(completed=start, report_ref="1"*64, authorized=True,
             independent=True, exercised=1, linked=1, findings_open=0, central_bank_at=start+30*86400,
             commission_at=start+31*86400))
        for country in "BJ BF CI GW ML NE SN TG".split():
            p = fs.FinancialPlan.model_validate(enrollment(country)[0])
            internal, external = fs.calendar_review(p,e,start+32*86400)
            self.assertEqual(external["state"],"unknown")
            self.assertEqual([r["state"] for r in internal["delivery"]],["recorded","late"])
            due = "2026-02-01" if country in ("BJ","NE") else "2026-01-31"
            self.assertEqual(internal["delivery"][0]["due"],due)
        e.internal.commission_at = None
        self.assertEqual(fs.calendar_review(p,e,start+30*86400)[0]["delivery"][1]["state"],"pending")
        self.assertEqual(fs.calendar_review(p,e,start+31*86400)[0]["delivery"][1]["state"],"overdue")


class FinancialExchange(TestCase):
    def test_grant_before_each_private_read_and_after_assembly(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.financial_exchange import assemble, extract
        from cyberengine.stage import write_private
        from cryptography.exceptions import InvalidSignature
        plan, keys = enrollment()
        key = "f"*64
        raw = window(key, keys, now())
        grant = dict(state="active", enrollment=key, country="NG", expires=plan["expires"])
        with TemporaryDirectory() as folder:
            paths = {k: Path(folder)/k for k in keys}
            def join(auth):
                return assemble(paths, "harbor", key, fs.FinancialPlan.model_validate(plan), auth)
            with self.assertRaises(PermissionError):
                join(lambda: dict(state="revoked"))
            for k, path in paths.items():
                write_private(path, json.dumps(extract(raw, k)).encode())
            self.assertEqual(join(lambda: grant), raw)
            def recover():
                return assemble(paths, "harbor", key, fs.FinancialPlan.model_validate(plan),
                                lambda: grant, pin=digest(raw))
            self.assertEqual(recover(), raw)
            # A valid producer signature alone cannot identify an interrupted delivery.
            other = sign(raw | dict(core=raw["core"] | dict(complete=False)), keys)
            paths["core"].write_text(json.dumps(extract(other, "core")))
            with self.assertRaisesRegex(ValueError, "unexpected signed"):
                recover()
            paths["core"].write_text(json.dumps(extract(raw, "core")))
            sequence = iter([grant]*3+[dict(state="revoked")])
            with self.assertRaises(PermissionError):
                join(lambda: next(sequence))
            part = extract(raw, "core")
            paths["core"].write_text(json.dumps(part | dict(sequence=2)))
            with self.assertRaises(ValueError):
                join(lambda: grant)
            paths["core"].write_text(json.dumps(part | dict(core_signature="2"*128)))
            with self.assertRaises(InvalidSignature):
                join(lambda: grant)
            paths["core"].write_text(json.dumps(part))
            paths["core"].chmod(0o644)
            with self.assertRaises(ValueError):
                join(lambda: grant)

    def test_readiness_fails_closed_for_unmapped_markets(self):
        from scripts import financial_readiness as r
        from cyberengine.assurance import GATES
        files = {"evidence/checkpoint.json": b'{"source_sha256":"example"}'}
        baseline = dict(release="held", production_ready=False, customer_acceptance="pending",
                        local_tests=1, pending=GATES)
        # Pure routing test. The release check separately runs against the full verified tree.
        with patch.object(r,"inspect",return_value=baseline), patch.object(r,"verify_results"):
            for country in r.MARKETS:
                doc = r.package(files, country)
                self.assertEqual(doc["profile"], "partial draft" if country in fs.CURRENCY else "unmapped")
                self.assertEqual(len(doc["tasks"]), 13)
                self.assertTrue(all(i["status"]=="pending" for i in doc["tasks"].values()))
            with self.assertRaises(ValueError):
                r.package(files, "XX")
            baseline["production_ready"] = True
            with self.assertRaises(ValueError):
                r.package(files, "NG")
