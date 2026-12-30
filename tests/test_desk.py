"""Synthetic console tests, independent of the native browser/Keycloak drill."""

import json
import tempfile
import unittest
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from assurance.portal import create, factor, identify
from assurance.posture import (
    CATALOG,
    WEIGHTS,
    Scenario,
    advise,
    aggregate,
    benchmark,
    loss,
    score,
)
from assurance.service import dispatch, report_due, seats
from cyberengine.assessment import cycle
from cyberengine.reports import POLICIES
from cyberengine.store import digest, now, txn, verify
from tests import test_assessment, test_service


def full_scope():
    return [
        dict(control=k, asset=v["assets"][0], high=False, result="pass") for k, v in POLICIES.items()
    ]


class Model(unittest.TestCase):
    def test_weighted_and_critical(self):
        self.assertEqual(sum(WEIGHTS.values()), 100)
        first = {
            d: next(i for i in full_scope() if CATALOG[i["control"]]["dimension"] == d)
            for d in WEIGHTS
        }
        items = list(first.values())
        self.assertEqual(score(items)["score"], 100)
        first["Prevent"].update(high=True, result="fail")
        self.assertEqual(score(items)["score"], 70)
        self.assertEqual(
            score(items + [dict(first["Prevent"], result="pass", high=False)])["score"], 80
        )

    def test_suppress_sparse_and_unknown(self):
        items = full_scope()
        self.assertIsNone(score([])["score"])
        self.assertIsNone(
            score([i for i in items if CATALOG[i["control"]]["dimension"] != "Govern"])["score"]
        )
        for i in items[:5]:
            i["result"] = "unknown"
        self.assertEqual(score(items)["coverage"], 78.3)
        self.assertIsNone(score(items)["score"])
        items = full_scope()
        items[0]["result"] = "deferred"
        self.assertLess(score(items)["score"], 100)
        self.assertEqual(score(items)["confidence"], "partial")

    def test_only_fixed_aggregate(self):
        self.assertIsNone(aggregate([(i, 50) for i in range(9)]))
        self.assertIsNone(aggregate([(1, 50)] * 11))
        self.assertIsNone(aggregate([(i, True) for i in range(10)]))
        items = full_scope()
        peer = benchmark(items, score(items), "healthcare")
        self.assertEqual(set(peer), {"size", "median", "sector", "synthetic", "difference"})
        self.assertEqual(peer["size"], 24)
        self.assertTrue(peer["synthetic"])
        self.assertIsNone(benchmark(items[:-1], score(items[:-1]), "healthcare"))
        self.assertIsNone(benchmark(items, score(items), "custom"))

    def test_financial_model(self):
        data = dict(
            enrollment=digest("test"),
            previous=None,
            hourly_usd=500,
            recovery_usd=5000,
            downtime_hours=10,
            before_percent=30,
            after_percent=5,
            annual_cost_usd=3000,
        )
        self.assertEqual(
            loss(Scenario(**data)),
            dict(impact_usd=10000, annual_before_usd=3000, annual_after_usd=500, net_benefit_usd=-500),
        )
        for edit in (
            dict(hourly_usd=True),
            dict(after_percent=40),
            dict(annual_cost_usd=-1),
            dict(before_percent=101),
        ):
            with self.assertRaises(ValidationError):
                Scenario(**(data | edit))

    def test_advisory_scope(self):
        item = dict(result="unknown", high=True, overdue=False)
        self.assertEqual(advise(item)["label"], "restore evidence")
        urgent = advise(item | dict(result="fail", urgent=2))
        self.assertEqual(urgent["label"], "expedite review")
        self.assertTrue(urgent["advisory_only"])
        self.assertIsNone(advise(item | dict(result="pass")))
        self.assertIsNone(advise(item | dict(result="deferred")))


class Identity(unittest.TestCase):
    def test_totp_known_answer_replay_throttle_and_isolation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "session.db"
            key = b"12345678901234567890123456789012".hex()
            # Six trailing digits of the RFC 6238 SHA-256 example at t=59.
            factor(path, "a", key, "119246", 59)
            with self.assertRaises(HTTPException) as denied:
                factor(path, "a", key, "119246", 59)
            self.assertEqual(denied.exception.status_code, 401)
            for _ in range(4):
                with self.assertRaises(HTTPException):
                    factor(path, "a", key, "000000", 59)
            with self.assertRaises(HTTPException) as locked:
                factor(path, "a", key, "119246", 59)
            self.assertEqual(locked.exception.status_code, 429)
            factor(path, "b", key, "119246", 59)

    def test_oidc_pins_and_context(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | dict(
            alg="RS256", kid="one", use="sig"
        )
        config = dict(
            key=pub, issuer="https://127.0.0.1:23456/realms/assurance", accounts={"person": {}}
        )
        at = now()
        claims = dict(
            iss=config["issuer"],
            aud="assurance",
            azp="assurance",
            nonce="n",
            sub="person",
            auth_time=at,
            iat=at,
            exp=at + 300,
        )

        def token(kid="one", **changes):
            return jwt.encode(claims | changes, key, algorithm="RS256", headers={"kid": kid})

        self.assertEqual(identify(config, token(), "n")["sub"], "person")
        for change in (
            dict(kid="two"),
            dict(sub="other"),
            dict(nonce="other"),
            dict(auth_time=at - 180),
            dict(azp="foreign"),
            dict(aud="foreign"),
            dict(iss="wrong"),
            dict(exp=at - 1),
        ):
            with self.subTest(change=change), self.assertRaises((HTTPException, jwt.PyJWTError)):
                identify(config, token(**change), "n")


class Desk(unittest.TestCase):
    setUpClass = classmethod(test_service.Platform.setUpClass.__func__)
    tearDownClass = classmethod(test_service.Platform.tearDownClass.__func__)
    setUp = test_service.Platform.setUp
    request = test_service.Platform.request
    token = test_service.Platform.token
    enroll = test_assessment.ScanSuite.enroll
    act = test_assessment.ScanSuite.act

    def actor(self, name="owner"):
        return dict(
            exp=now() + 300, jti="example", seats=seats(self.cfg, {"harbor": "harbor-" + name})
        )

    def call(self, op="overview", data=None, name="owner"):
        return dispatch(self.cfg, self.actor(name), "harbor", op, data or {})["data"]

    def test_origin_csrf_callback_and_no_default_login(self):
        opts = dict(
            origin="https://127.0.0.1:12345",
            issuer="https://127.0.0.1:23456/realms/assurance",
            accounts={},
        )
        with self.assertRaises(HTTPException):
            create(self.path, opts | dict(issuer="https://external.invalid"))
        app = create(self.path, opts)
        with TestClient(app, base_url=opts["origin"]) as c:
            self.assertEqual(c.get("/session").json(), {"stage": "signed-out"})
            self.assertEqual(c.get("/login", follow_redirects=False).status_code, 307)
            self.assertEqual(c.get("/callback?state=bad&code=wrong").status_code, 401)
            self.assertEqual(c.get("/session").json()["stage"], "signed-out")
            self.assertEqual(c.post("/desk", json={}).status_code, 401)
            self.assertNotIn("unsafe-inline", c.get("/").headers["content-security-policy"])
            self.assertEqual(c.get("/session", headers={"Host": "other.invalid"}).status_code, 403)

    def test_grant_isolation_and_disabled(self):
        self.assertIsNone(self.call()["summary"]["score"])
        self.assertEqual(len(self.call()["library"]), 23)
        self.assertEqual(len(self.call()["domains"]), 16)
        self.assertEqual(len(self.call()["references"]), 4)
        self.assertFalse(report_due(self.cfg, "harbor"))
        for role in ["admin", "member-1", "worker", "identity"]:
            with self.assertRaises(HTTPException):
                self.call("overview", name=role)
        actor = self.actor()
        for t, session in [("summit", actor), ("harbor", actor | dict(exp=now()))]:
            with self.assertRaises(HTTPException):
                dispatch(self.cfg, session, t, "portfolio", {})
        self.scope["access"]["harbor-owner"]["until"] = now() - 1
        with self.assertRaises(HTTPException):
            dispatch(self.cfg, actor, "harbor", "overview", {})

    def test_reports_once_and_history_integrity(self):
        plan = self.enroll()
        self.act(plan, "run")
        cycle(self.cfg, "harbor")
        self.assertTrue(report_due(self.cfg, "harbor"))
        self.assertFalse(report_due(self.cfg, "harbor"))
        doc = self.call()
        self.assertEqual(doc["report"]["generation"], 1)
        self.assertEqual(doc["counts"]["unknown"], 1)
        self.assertIsNone(doc["summary"]["score"])
        self.assertEqual(len(doc["trend"]), 1)
        self.assertIsNone(doc["benchmark"])
        with txn(self.cfg, "harbor") as db:
            verify(db, self.cfg, "harbor")
            db.execute("UPDATE assurance_history SET body='{}'")
        with self.assertRaises(ValueError):
            self.call()
        with self.assertRaises(ValueError):
            report_due(self.cfg, "harbor")

    def test_scope_loss_and_scenario_replay(self):
        plan = self.enroll()
        data = dict(
            enrollment=plan,
            previous=None,
            hourly_usd=200,
            recovery_usd=1000,
            downtime_hours=8,
            before_percent=40,
            after_percent=10,
            annual_cost_usd=100,
        )
        self.call("scenario", data)
        self.assertEqual(self.call()["scenario"]["estimate"]["net_benefit_usd"], 680)
        with self.assertRaises(HTTPException):
            self.call("scenario", data)
        with self.assertRaises(HTTPException):
            self.call("scenario", data, "reviewer")
        self.act(plan, "pause")
        self.assertIsNone(self.call()["scenario"])
        self.act(plan, "revoke")
        self.assertEqual(self.call()["controls"], [])
        self.assertIsNone(self.call()["report"])
        self.assertFalse(report_due(self.cfg, "harbor"))
        self.enroll()
        with self.assertRaises(HTTPException):
            self.call("scenario", data)
        self.assertIsNone(self.call()["scenario"])

    def test_bad_case_and_impersonation(self):
        plan = self.enroll()
        self.act(plan, "run")
        cycle(self.cfg, "harbor")
        control = self.call()["controls"][0]
        action = dict(
            case=control["case"], evidence=control["evidence"], enrollment=plan, action="ack"
        )
        for role in ("owner", "reviewer", "admin", "member-1"):
            with self.assertRaises(HTTPException):
                self.call("work", action, role)
        with self.assertRaises(HTTPException):
            self.call("work", action | dict(evidence=digest("other")), "analyst")
        self.call("work", action, "analyst")
        with self.assertRaises(HTTPException):
            self.call("work", action | dict(action="verify"), "reviewer")
        with self.assertRaises(HTTPException):
            self.call("decision", action)
        with self.assertRaises(HTTPException):
            self.call("release-review", {})

    def test_provisional_desk_receipt_respects_plan_and_session_deadlines(self):
        from unittest.mock import patch
        from assurance import service
        from cyberengine.store import txn, verify
        end = now()+90
        data = dict(bindings=[dict(control='access-policy', asset='app')],
                    interval_seconds=60, expires=end)
        session = self.actor()
        with txn(self.cfg, 'harbor', False) as db:
            before = verify(db, self.cfg, 'harbor')
        write = service.audit
        for deadline, code in [(end, 409), (session['exp'], 403)]:
            with self.subTest(code=code), patch.object(service, 'now', return_value=now()) as clock:
                def delay(*args):
                    tag = write(*args)
                    clock.return_value = deadline
                    return tag
                with patch.object(service, 'audit', side_effect=delay), self.assertRaises(HTTPException) as error:
                    service.dispatch(self.cfg, session, 'harbor', 'assessment-plan', data)
                self.assertEqual(error.exception.status_code, code)
            with txn(self.cfg, 'harbor', False) as db:
                self.assertEqual(verify(db, self.cfg, 'harbor'), before)
                self.assertEqual(db.execute('SELECT count(*) FROM plan').fetchone()[0], 0)
        self.assertEqual(self.call('assessment-plan', data)['pairs'], 1)

    def test_desk_verification_requires_current_pass_after_audit(self):
        from unittest.mock import patch
        from assurance import service
        from cyberengine.store import txn, verify
        plan = self.enroll()
        self.act(plan, 'run')
        gap, = cycle(self.cfg, 'harbor')
        job = dict(enrollment=plan, case=gap['incident'], evidence=gap['evidence'], action='ack')
        self.call('work', job, 'analyst')
        self.request('identity', 'assessment-report', dict(
            enrollment=plan, control='access-policy', asset='app', result='pass', observed_at=now()))
        self.act(plan, 'run')
        proof, = cycle(self.cfg, 'harbor')
        job.update(evidence=proof['evidence'], action='verify')
        due = self.request('analyst', 'assessment-status')['due']
        with txn(self.cfg, 'harbor', False) as db:
            before = verify(db, self.cfg, 'harbor')
        write = service.audit
        with patch.object(service, 'now', return_value=now()) as clock:
            def delay(*args):
                tag = write(*args)
                clock.return_value = due+1
                return tag
            with patch.object(service, 'audit', side_effect=delay) as hook, self.assertRaises(HTTPException) as error:
                self.call('work', job, 'reviewer')
            hook.assert_called_once()
            self.assertEqual(error.exception.status_code, 409)
        with txn(self.cfg, 'harbor', False) as db:
            self.assertEqual(verify(db, self.cfg, 'harbor'), before)
        self.assertEqual(self.call('work', job, 'reviewer')['state'], 'verified')
        self.assertEqual(self.call('work', job | dict(action='close'))['state'], 'closed')
