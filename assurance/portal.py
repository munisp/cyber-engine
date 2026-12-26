"""Disposable single-process HTTPS console. Only one pinned local identity provider."""

import asyncio
import base64
import json
import logging
import re
import secrets
import sqlite3
import ssl
from contextlib import asynccontextmanager, closing
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlencode

import httpx
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from cyberengine import api, financial_service
from cyberengine.engine import check
from cyberengine.relay import read_file
from cyberengine.store import now
from legacy.defense import unique_keys

from .service import dispatch, report_due, seats

UI = Path(__file__).parent / "ui"
COOKIE = "__Host-assurance"
CLIENT = "assurance"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


def otp(secret):
    return TOTP(bytes.fromhex(secret), 6, hashes.SHA256(), 30)


def factor(path, subject, secret, value, stamp):
    check(type(value) is str and re.fullmatch("[0-9]{6}", value), 401)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS factors(subject TEXT PRIMARY KEY,last INTEGER,window INTEGER,attempts INTEGER)"
        )
        row = db.execute(
            "SELECT last,window,attempts FROM factors WHERE subject=?", (subject,)
        ).fetchone()
        last, window, attempts = row or (-1, stamp, 0)
        if stamp >= window + 300:
            window, attempts = stamp, 0
        check(attempts < 5, 429)
        try:
            otp(secret).verify(value.encode(), stamp)
            ok = stamp // 30 > last
        except InvalidToken:
            ok = False
        db.execute(
            "INSERT OR REPLACE INTO factors VALUES(?,?,?,?)",
            (subject, stamp // 30 if ok else last, window, 0 if ok else attempts + 1),
        )
    check(ok, 401)


def identify(options, raw, nonce):
    key = options["key"]
    check(
        key["alg"] == "RS256"
        and key["use"] == "sig"
        and key["kty"] == "RSA"
        and jwt.get_unverified_header(raw).get("kid") == key["kid"],
        401,
    )
    trusted = jwt.PyJWK.from_dict(key).key
    check(trusted.key_size >= 2048, 401)
    claims = jwt.decode(
        raw,
        trusted,
        algorithms=["RS256"],
        audience=CLIENT,
        issuer=options["issuer"],
        options={"strict_aud": True, "require": ["sub", "nonce", "exp", "iat", "azp", "auth_time"]},
    )
    check(
        claims["azp"] == CLIENT
        and claims["nonce"] == nonce
        and claims["sub"] in options["accounts"]
        and all(type(claims[k]) is int for k in ("exp", "iat", "auth_time"))
        and 0 < claims["exp"] - claims["iat"] <= 600
        and 0 <= now() - claims["auth_time"] <= 120,
        401,
    )
    return claims


async def reports(cfg, stop):
    while not stop.is_set():
        for t in cfg["tenants"]:
            try:
                await run_in_threadpool(financial_service.report_due, cfg, t)
            except Exception:
                logging.error("Financial report unavailable for isolated tenant")
            try:
                await run_in_threadpool(report_due, cfg, t)
            except Exception:
                logging.error("Board report unavailable for isolated tenant")
        try:
            await asyncio.wait_for(stop.wait(), 5)
        except TimeoutError:
            pass


def create(path, options):
    origin = options["origin"]
    issuer = options["issuer"]
    endpoint = r"https://127\.0\.0\.1:[1-9][0-9]{3,4}"
    check(re.fullmatch(endpoint, origin) and re.fullmatch(endpoint + "/realms/assurance", issuer), 403)
    assigned = set()
    factors = set()
    for account in options["accounts"].values():
        secret = bytes.fromhex(account["otp"])
        check(len(secret) == 32 and secret not in factors, 403)
        factors.add(secret)
        roles = {cfg_role.split("-", 1)[-1] for cfg_role in account["assignments"].values()}
        check(
            len(roles) == 1
            and all(actor.startswith(t + "-") for t, actor in account["assignments"].items()),
            403,
        )
        for t, actor in account["assignments"].items():
            check((t, actor) not in assigned, 403)
            assigned.add((t, actor))
    engine = api.create(path)
    cfg = engine.state.cfg
    root = Path(path).parent
    check(cfg["mode"] == "isolated" and not root.stat().st_mode & 0o077, 403)
    callback = origin + "/callback"
    base = issuer + "/protocol/openid-connect/"
    tls = ssl.create_default_context(cafile=str(root / "tls.pem"))
    sessions = {}

    @asynccontextmanager
    async def lifespan(app):
        async with engine.router.lifespan_context(engine):
            stop = asyncio.Event()
            task = asyncio.create_task(reports(cfg, stop))
            try:
                yield
            finally:
                stop.set()
                await task
                sessions.clear()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.cfg = cfg

    @app.middleware("http")
    async def protect(request, forward):
        try:
            check(request.headers.getlist("host") == [origin[8:]], 403)
            response = await forward(request)
        except HTTPException as exc:
            response = JSONResponse({"detail": "Rejected"}, exc.status_code)
        except Exception:
            response = JSONResponse({"detail": "Unavailable"}, 503)
        response.headers.update(
            {
                "Content-Security-Policy": CSP,
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
            }
        )
        return response

    def rotate(request, response, record):
        sessions.pop(request.cookies.get(COOKIE), None)
        for key in list(sessions):
            if sessions[key]["exp"] <= now():
                del sessions[key]
        check(len(sessions) < 128, 429)
        key = secrets.token_urlsafe(32)
        sessions[key] = dict(record, csrf=secrets.token_urlsafe(32))
        response.set_cookie(
            COOKIE,
            key,
            max_age=max(1, record["exp"] - now()),
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    @app.get("/")
    @app.get("/desk.js")
    @app.get("/desk.css")
    async def static(request: Request):
        name = request.url.path[1:] or "index.html"
        return Response(
            (UI / name).read_bytes(),
            media_type={
                "index.html": "text/html",
                "desk.js": "application/javascript",
                "desk.css": "text/css",
            }[name],
        )

    @app.get("/login")
    async def login(request: Request):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        params = dict(
            state=state,
            nonce=nonce,
            code_challenge=challenge,
            code_challenge_method="S256",
            client_id=CLIENT,
            scope="openid",
            response_type="code",
            prompt="login",
            redirect_uri=callback,
        )
        return rotate(
            request,
            RedirectResponse(base + "auth?" + urlencode(params)),
            dict(stage="login", state=state, nonce=nonce, verifier=verifier, exp=now() + 120),
        )

    @app.get("/callback")
    async def finish(request: Request):
        rec = sessions.pop(request.cookies.get(COOKIE), None)
        q = request.query_params
        check(
            rec
            and rec["stage"] == "login"
            and rec["exp"] > now()
            and q.getlist("state") == [rec["state"]]
            and q.get("iss", issuer) == issuer
            and len(q.getlist("code")) == 1,
            401,
        )
        async with httpx.AsyncClient(verify=tls, trust_env=False, timeout=10) as client:
            r = await client.post(
                base + "token",
                data=dict(
                    client_id=CLIENT,
                    grant_type="authorization_code",
                    code=q["code"],
                    code_verifier=rec["verifier"],
                    redirect_uri=callback,
                ),
            )
        check(r.status_code == 200, 401)
        try:
            claims = identify(options, r.json()["id_token"], rec["nonce"])
        except (ValueError, KeyError, TypeError, jwt.PyJWTError):
            raise HTTPException(401, "Invalid identity") from None
        return rotate(
            request,
            RedirectResponse("/"),
            dict(
                stage="factor",
                sub=claims["sub"],
                exp=min(now() + 120, claims["exp"]),
                deadline=claims["exp"],
            ),
        )

    @app.get("/session")
    async def session(request: Request):
        rec = sessions.get(request.cookies.get(COOKIE))
        if not rec or rec["exp"] <= now() or rec["stage"] == "login":
            return dict(stage="signed-out")
        return dict(
            stage=rec["stage"],
            csrf=rec["csrf"],
            exp=rec["exp"],
            tenants={k: v["role"] for k, v in rec.get("seats", {}).items()},
        )

    @app.post("/desk")
    async def call(request: Request):
        sid = request.cookies.get(COOKIE)
        rec = sessions.get(sid)
        check(rec and rec["exp"] > now() and rec["stage"] in ("factor", "active"), 401)
        check(
            request.headers.getlist("origin") == [origin]
            and request.headers.getlist("x-csrf") == [rec["csrf"]]
            and request.headers.get("content-type") == "application/json",
            403,
        )
        raw = bytearray()
        async for part in request.stream():
            check(len(raw) + len(part) <= 16384, 413)
            raw.extend(part)
        try:
            body = json.loads(raw, object_pairs_hook=unique_keys)
            check(
                type(body) is dict
                and set(body) == {"op", "tenant", "data"}
                and type(body["op"]) is str
                and type(body["tenant"]) is str
                and type(body["data"]) is dict
            )
            op, data = body["op"], body["data"]
            if op == "logout":
                sessions.pop(sid, None)
                response = JSONResponse({})
                response.delete_cookie(COOKIE, secure=True, httponly=True)
                return response
            if rec["stage"] == "factor":
                check(op == "factor" and set(data) == {"code"}, 403)
                account = options["accounts"][rec["sub"]]
                factor(root / "factors.sqlite", rec["sub"], account["otp"], data["code"], now())
                grants = seats(cfg, account["assignments"])
                return rotate(
                    request,
                    JSONResponse({}),
                    dict(
                        stage="active",
                        seats=grants,
                        exp=min(now() + 300, rec["deadline"]),
                        jti=secrets.token_hex(24),
                    ),
                )
            minute = now() // 60
            rec["calls"] = rec.get("calls", 0) + 1 if rec.get("minute") == minute else 1
            rec["minute"] = minute
            check(rec["calls"] <= 120, 429)
            check(sessions.get(sid) is rec, 401)
            return await run_in_threadpool(dispatch, cfg, rec, body["tenant"], op, data)
        except (ValidationError, ValueError, TypeError, RecursionError):
            raise HTTPException(422, "Invalid request") from None

    # Browser roles never receive test issuer tokens. The existing producer API
    # remains a separate staging surface and rejects all browser Origin headers.
    app.mount("/", engine)
    return app


if __name__ == "__main__":
    import os
    import sys

    import uvicorn

    os.umask(0o077)
    directory = Path(sys.argv[1]).resolve()
    config = json.loads(read_file(directory / "desk.json", 65536), object_pairs_hook=unique_keys)
    uvicorn.run(
        create(directory / "config.json", config),
        host="127.0.0.1",
        port=int(config["origin"].split(":")[-1]),
        ssl_certfile=str(directory / "tls.pem"),
        ssl_keyfile=str(directory / "tls.key"),
        access_log=False,
        server_header=False,
        proxy_headers=False,
        limit_concurrency=32,
    )
