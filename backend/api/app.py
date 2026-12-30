"""Single-user loopback API and bundled dashboard."""
import asyncio
import json
import re
import secrets
import sqlite3
from contextlib import asynccontextmanager
from importlib.resources import files
from pathlib import Path

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from backend.agents.correlation import RULE_VERSION
from backend.agents.response import POLICY_VERSION
from backend.exports import render
from backend.ingestion import MAX_BYTES, IngestionError, ingest, load_demo
from backend.storage.service import Service
from backend.storage.sqlite import Conflict, Missing, Store, title
from backend.domain.reports import Decision

ROOT = "/api/v1"
_ASSETS = {"index.html": "text/html", "app.js": "text/javascript", "style.css": "text/css",
           "mark.svg": "image/svg+xml"}
_HEADERS = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'; connect-src 'self'",
}


def _error(code, status, **fields):
    return JSONResponse({"error": code, **fields}, status, headers=_HEADERS)


class LocalOnly:
    def __init__(self, app, token):
        self.app, self.token = app, token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        h = Headers(scope=scope)
        host = h.get("host", "").lower()
        if len(h.getlist("host")) != 1 or not re.fullmatch(r"(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?", host):
            return await _error("invalid_host", 400)(scope, receive, send)
        origin = f"{scope['scheme']}://{host}"
        if (h.get("origin", origin) != origin or len(h.getlist("origin")) > 1
                or h.get("sec-fetch-site", "none") not in ("same-origin", "none")):
            return await _error("origin_denied", 403)(scope, receive, send)
        if scope["method"] not in ("GET", "HEAD") and (
                len(h.getlist("x-veyltrace-session")) != 1 or not secrets.compare_digest(
                    h.get("x-veyltrace-session", "").encode(), self.token.encode())):
            return await _error("session_required", 403)(scope, receive, send)

        async def secured(message):
            if message["type"] == "http.response.start":
                existing = {k for k, _ in message["headers"]}
                message["headers"].extend((k.lower().encode(), v.encode()) for k, v in _HEADERS.items()
                                          if k.lower().encode() not in existing)
            await send(message)
        await self.app(scope, receive, secured)


async def _body(req, limit):
    if int(req.headers.get("content-length", "0")) > limit:
        raise IngestionError("file_too_large")
    data = bytearray()
    async for chunk in req.stream():
        if len(data) + len(chunk) > limit:
            raise IngestionError("file_too_large")
        data.extend(chunk)
    return bytes(data)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


async def _fields(req, allowed):
    if req.headers.get("content-type", "").split(";")[0] != "application/json":
        raise IngestionError("unsupported_format")
    data = json.loads((await _body(req, 32768)).decode("utf8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or set(data) - allowed:
        raise ValueError
    return data


def _load(raw, kind, demo):
    if demo is not None:
        if raw:
            raise ValueError
        return load_demo(demo)
    if kind not in ("text/csv", "application/json"):
        raise IngestionError("unsupported_format")
    return ingest(raw, format="csv" if kind == "text/csv" else "json")


async def _json(call, *args):
    return await asyncio.to_thread(lambda: JSONResponse(call(*args)))


def create_app(path="var/veyltrace.sqlite3", *, temporary=False):
    token = secrets.token_urlsafe(32)
    path = Path(path).resolve()
    assets = {k: files("backend.frontend").joinpath(k) for k in _ASSETS}
    demo = load_demo()
    demos = [{"id": c.external_case_key, "title": title("demo", c.external_case_key),
              "count": len(c.events)} for c in demo.cases]

    @asynccontextmanager
    async def lifespan(app):
        store = await asyncio.to_thread(Store, path)
        # A second process must never mark the first worker's live jobs as interrupted.
        lease = await asyncio.to_thread(store.acquire_worker)
        try:
            await asyncio.to_thread(store.interrupt)
            app.state.service = Service(store)
            try:
                yield
            finally:
                await app.state.service.close()
        finally:
            await asyncio.to_thread(lease.close)

    async def asset(req):
        name = req.url.path[1:] or "index.html"
        return Response(await asyncio.to_thread(assets[name].read_bytes), media_type=_ASSETS[name])

    async def settings(req):
        return JSONResponse({"session": token, "location": str(path), "rules": RULE_VERSION,
                             "policy": POLICY_VERSION, "limit": MAX_BYTES, "temporary": temporary})

    async def list_demos(req):
        return JSONResponse(demos)

    async def imports(req):
        demo_id = req.query_params.get("demo")
        body = await _body(req, MAX_BYTES)
        kind = req.headers.get("content-type", "").split(";")[0].strip().lower()
        batch = await asyncio.to_thread(_load, body, kind, demo_id)
        if req.query_params.get("preview") == "1":
            return JSONResponse({"count": batch.record.event_count, "cases": len(batch.cases)})
        return JSONResponse(await asyncio.to_thread(req.app.state.service.store.add, batch), 201)

    async def cases(req):
        q = req.query_params
        limit, offset = int(q.get("limit", 40)), int(q.get("offset", 0))
        if not 1 <= limit <= 100 or not 0 <= offset <= 10**9 or len(q.get("q", "")) > 128:
            raise ValueError
        return await _json(req.app.state.service.store.history, q.get("q", ""), q.get("status", ""),
                           limit, offset)

    async def case(req):
        return await _json(req.app.state.service.store.case, req.path_params["cid"])

    async def start(req):
        key = req.headers.get("idempotency-key", "")
        if (len(req.headers.getlist("idempotency-key")) != 1
                or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key) or await _body(req, 1024)):
            raise ValueError
        rid = await req.app.state.service.start(req.path_params["cid"], key)
        return JSONResponse({"run_id": rid}, 202)

    async def run(req):
        return await _json(req.app.state.service.store.run, req.path_params["rid"])

    async def events(req):
        store, rid = req.app.state.service.store, req.path_params["rid"]
        after = int(req.headers.get("last-event-id", req.query_params.get("after", 0)))
        rows = await asyncio.to_thread(store.progress, rid)
        if not 0 <= after <= len(rows):
            raise Conflict
        if after == len(rows) and _terminal(rows[-1]):
            return Response(status_code=204)

        async def stream(cursor):
            while True:
                try:
                    changes = await asyncio.to_thread(store.progress, rid, cursor)
                except Missing:
                    return
                for event in changes:
                    cursor = event["sequence"]
                    yield f"id: {cursor}\ndata: {json.dumps(event)}\n\n"
                    if _terminal(event):
                        return
                await asyncio.sleep(0.12)
        return StreamingResponse(stream(after), media_type="text/event-stream")

    async def cancel(req):
        if await _body(req, 1024):
            raise ValueError
        data = await req.app.state.service.wait(req.path_params["rid"], cancel=True)
        return JSONResponse({"state": data["state"]})

    async def decide(req):
        data = await _fields(req, {"decision", "note"})
        revision = await asyncio.to_thread(req.app.state.service.store.decide,
            req.path_params["rid"], req.path_params["rec"], Decision(data.get("decision")), data.get("note"))
        return JSONResponse({"revision": revision})

    async def export(req):
        fmt = req.query_params.get("format", "json")
        if fmt not in ("json", "markdown"):
            raise IngestionError("unsupported_format")
        rid, rev = req.path_params["rid"], req.path_params["revision"]
        if not 0 < rev < 10**9:
            raise ValueError
        report = await asyncio.to_thread(req.app.state.service.store.report, rid, rev)
        media, extension = ("text/markdown", "md") if fmt == "markdown" else ("application/json", "json")
        return Response(await asyncio.to_thread(render, report, fmt), media_type=media, headers={
            "Content-Disposition": f'attachment; filename="veyltrace-{report.run.ref.run_id}-v{rev}.{extension}"'})

    async def delete(req):
        iid = req.path_params["iid"]
        if (await _fields(req, {"confirm"})).get("confirm") != iid:
            raise Conflict
        await asyncio.to_thread(req.app.state.service.store.delete, iid)
        return Response(status_code=204)

    def route(url, fn, method="GET"):
        return Route(ROOT + url, fn, methods=[method])

    app = Starlette(lifespan=lifespan, routes=[
        Route("/", asset), *(Route("/" + name, asset) for name in _ASSETS if name != "index.html"),
        route("/settings", settings), route("/demos", list_demos), route("/imports", imports, "POST"),
        route("/cases", cases), route("/cases/{cid}", case),
        route("/cases/{cid}/runs", start, "POST"), route("/runs/{rid}", run),
        route("/runs/{rid}/events", events), route("/runs/{rid}/cancel", cancel, "POST"),
        route("/runs/{rid}/recommendations/{rec}/review", decide, "PUT"),
        route("/runs/{rid}/reports/{revision:int}", export),
        route("/imports/{iid}", delete, "DELETE"),
    ], exception_handlers={
        IngestionError: _ingest_error, Missing: _missing, Conflict: _conflict,
        asyncio.QueueFull: _busy, sqlite3.Error: _storage, ValueError: _invalid,
        ValidationError: _invalid, RecursionError: _invalid,
    })
    app.add_middleware(LocalOnly, token=token)
    return app


def _terminal(event):
    return event["stage"] is None and event["state"] not in ("queued", "running")


async def _ingest_error(req: Request, exc):
    code = {"file_too_large": 413, "unsupported_format": 415}.get(exc.code, 422)
    return _error(exc.code, code, row=exc.row, field=exc.field)


async def _missing(req, exc):
    return _error("not_found", 404)


async def _conflict(req, exc):
    return _error("conflict", 409)


async def _invalid(req, exc):
    return _error("invalid_input", 422)


async def _busy(req, exc):
    return _error("queue_full", 429)


async def _storage(req, exc):
    return _error("storage_error", 503)
