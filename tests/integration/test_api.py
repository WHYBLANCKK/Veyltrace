import asyncio
import json
import re
from functools import partial
from html import unescape
from unittest.mock import patch

import httpx
import pytest

from backend.agents import RiskAgent
from backend.api.app import create_app
from backend.domain.reports import ReportRevision
from backend.ingestion import MAX_BYTES

BASE = "http://127.0.0.1:8000"
ROOT = BASE + "/api/v1/"
ROW = {"timestamp": "2026-08-06T01:02:03Z", "event_type": "login_failure", "user_id": "u",
       "machine_id": "m", "source_ip": "192.0.2.2"}


def api(test=None, *, timeout=30):
    if test is None:
        return partial(api, timeout=timeout)

    def wrapper(tmp_path):
        async def go():
            app = create_app(tmp_path / "data.sqlite3")
            async with asyncio.timeout(timeout), app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                             base_url=ROOT) as client:
                    settings = (await client.get("settings")).json()
                    client.headers["X-Veyltrace-Session"] = settings["session"]
                    await test(client)
        asyncio.run(go())
    wrapper.__name__ = test.__name__
    return wrapper


async def demo(c, n=1):
    r = await c.post(f"imports?demo=scenario_{n}")
    assert r.status_code == 201
    return r.json()


async def start(c, case, key="test"):
    r = await c.post(f"cases/{case}/runs", headers={"Idempotency-Key": key})
    assert r.status_code == 202
    return "runs/" + r.json()["run_id"]


async def follow(c, path, after=0):
    result = await c.get(path+"/events", headers={"Last-Event-ID": str(after)})
    assert result.status_code == 200
    assert result.headers["content-type"].startswith("text/event-stream")
    return [json.loads(line[6:]) for line in result.text.splitlines() if line.startswith("data: ")]


@api
async def test_offline_assets_and_controls(c):
    assert (await c.get("settings")).json()["temporary"] is False
    for name in ("", "app.js", "style.css", "mark.svg"):
        res = await c.get(BASE+"/"+name)
        assert res.status_code == 200
        assert "default-src 'self'" in res.headers["content-security-policy"]
        assert res.headers["cache-control"] == "no-store"
        assert res.headers["x-content-type-options"] == "nosniff"
        assert "innerHTML" not in res.text
        assert c.headers["X-Veyltrace-Session"] not in res.text
    for path in ("var/veyltrace.sqlite3", "backend/api/app.py", "docs", "api/investigate/scenario_1"):
        assert (await c.get(BASE+"/"+path)).status_code == 404
    assert "Veyltrace" in (await c.get(BASE + "/")).text
    assert (await c.get(BASE + "/mark.svg")).headers["content-type"] == "image/svg+xml"
    assert [x["count"] for x in (await c.get("demos")).json()] == [6,2,2,2]
    for headers, expected in [({"Host":"untrusted.example"},400), ({"Origin":"null"},403),
                              ({"Origin":"http://localhost:9000"},403),
                              ({"Sec-Fetch-Site":"cross-site"},403),
                              ({"X-Veyltrace-Session":"wrong"},403)]:
        assert (await c.post("imports?demo=scenario_1",headers=headers)).status_code == expected
    assert (await c.get("settings",headers={"Origin":"https://other.example"})).status_code == 403
    del c.headers["X-Veyltrace-Session"]
    assert (await c.post("imports?demo=scenario_1")).status_code == 403
    assert not (await c.get("cases")).json()["cases"]


@api
async def test_import_boundaries(c):
    assert (await c.post("imports",content=b"bad")).status_code == 415
    assert (await c.post("imports?demo=unknown")).status_code == 422
    assert (await c.post("imports?demo=scenario_1",json=[ROW])).status_code == 422
    assert (await c.post("imports",json=[{**ROW, "secret-field":"private"}])).status_code == 422
    r = await c.post("imports",json=[ROW, {**ROW, "timestamp":"private"}])
    assert r.status_code == 422 and "private" not in r.text
    assert (r.json()["row"], r.json()["field"]) == (2, "timestamp")
    headers = {"Content-Type":"application/json"}
    raw = json.dumps([ROW]).encode().ljust(MAX_BYTES, b" ")
    assert (await c.post("imports?preview=1", content=raw, headers=headers)).status_code == 200

    async def chunks():
        yield raw
        yield b"x"

    assert (await c.post("imports",content=chunks(),headers=headers)).status_code == 413
    assert (await c.post("imports",content=raw+b" ",headers=headers)).status_code == 413
    assert not (await c.get("cases")).json()["cases"]
    assert (await c.get("cases?limit=0")).status_code == 422
    assert (await c.get("cases/nothing")).status_code == 404
    assert (await c.get("runs/nothing/events")).status_code == 404


@api
async def test_preview_import_case_selection_and_delete(c):
    data = b"timestamp,case_id,user_id,event_type\n2026-08-06T00:00:00Z,a,x,logout\n2026-08-06T00:01:00Z,b,y,logout"
    options = {"content": data, "headers": {"Content-Type":"text/csv"}}
    assert (await c.post("imports?preview=1",**options)).json() == {"count":2,"cases":2}
    assert not (await c.get("cases")).json()["cases"]
    batch = (await c.post("imports",**options)).json()
    a,b = [row["id"] for row in batch["cases"]]
    assert (await c.get("cases?limit=1")).json()["more"]
    one = (await c.get("cases/"+b)).json()
    assert one["snapshot"]["events"][0]["user_id"] == "y"
    assert (await c.post("cases/"+b+"/runs")).status_code == 422
    path = await start(c,b)
    assert (await follow(c,path))[-1]["state"] == "partial"
    assert await start(c,b) == path
    assert (await c.post(f"cases/{a}/runs",headers={"Idempotency-Key":"test"})).status_code == 409
    report = (await c.get(path)).json()["report"]
    assert report["source"] == "upload" and report["assessment"]["urgency"] == "insufficient_evidence"
    assert len(report["snapshot"]["events"]) == 1
    iid = batch["import_id"]
    assert (await c.request("DELETE","imports/"+iid,json={"confirm":"no"})).status_code == 409
    assert (await c.request("DELETE","imports/"+iid,json={"confirm":iid})).status_code == 204
    assert (await c.get(path+"/reports/1")).status_code == 404
    assert not (await c.get("cases")).json()["cases"]


@api
async def test_all_demos_and_export_parity(c):
    for n in range(1,5):
        item = await demo(c,n)
        cid = item["cases"][0]["id"]
        path = await start(c,cid,f"demo-{n}")
        events = await follow(c,path)
        assert len(events)==17 and events[-1]["state"] == "completed"
        assert await follow(c,path,9) == events[9:]
        assert (await c.get(path+"/events?after=17")).status_code == 204
        assert (await c.get(path+"/events?after=80")).status_code == 409
        run = (await c.get(path)).json()
        assert run["progress"] == events
        original = run["report"]
        assert original == (await c.get(path+"/reports/1")).json()
        report = ReportRevision.model_validate_json(json.dumps(original))
        rec = report.pending_ids[0]
        link = path+"/recommendations/"+rec+"/review"
        decision = "approved" if n%2 else "rejected"
        params = {"decision":decision, "note":"Evidence checked"}
        assert (await c.put(link,json=params)).json() == {"revision":2}
        assert (await c.put(link,json=params)).json() == {"revision":2}
        assert (await c.put(link,json={**params,"note":"changed"})).status_code == 409
        assert (await c.put(link,json={"decision":"execute"})).status_code == 422
        assert (await c.put(link,json={**params,"command":"none"})).status_code == 422
        revised = (await c.get(path)).json()["report"]
        assert revised["reviews"][0]["decision"] == decision
        assert revised["snapshot"] == original["snapshot"]
        assert revised["findings"] == original["findings"]
        for rev, expected in [(1,original),(2,revised)]:
            url = path+f"/reports/{rev}"
            assert (await c.get(url+"?format=json")).json() == expected
            md = await c.get(url+"?format=markdown")
            assert f'filename="veyltrace-{run["id"]}-v{rev}.md"' in md.headers["content-disposition"]
            assert "attachment;" in md.headers["content-disposition"]
            assert md.text.startswith(f"# Veyltrace investigation · revision {rev}")
            text = unescape(re.sub(r"\\(.)", r"\1", md.text))
            for event in expected["snapshot"]["events"]:
                assert event["ref"]["event_id"] in text and event["details"] in text
            assert expected["findings"][0]["limitation"] in text
            assert expected["recommendations"][0]["advice"] in text
            assert ("pending" if rev==1 else decision) in text
            assert ("Evidence checked" in text) == (rev==2)
        assert (await c.get(path+"/reports/3")).status_code == 404
        assert (await c.get(path+"/reports/1?format=html")).status_code == 415


@api
async def test_notes_and_imported_strings_are_data(c):
    text = "<b>Fictional</b> [example](example) **text**"
    rows = [{**ROW,"event_type":"port_scan","details":text,"event_id":"A*1"},
            {**ROW,"timestamp":"2026-08-06T01:02:12Z","event_id":"A*2"}]
    batch = (await c.post("imports",json=rows)).json()
    path = await start(c,batch["cases"][0]["id"])
    await follow(c,path)
    review = path+"/recommendations/R-scan_denial/review"
    assert (await c.put(review,json={"decision":"approved","note":text})).status_code == 200
    md = (await c.get(path+"/reports/2?format=markdown")).text
    assert "<b>" not in md and "[example](" not in md and "**text**" not in md
    assert md.count("&lt;b&gt;") == 2
    raw = (await c.get(path+"/reports/2")).json()
    assert raw["reviews"][0]["note"] == text and raw["snapshot"]["events"][0]["details"] == text


@api
async def test_cancel_active_run_and_block_active_delete(c):
    started = asyncio.Event()

    async def block(*args):
        started.set()
        await asyncio.Event().wait()

    with patch.object(RiskAgent, "investigate", block):
        info = await demo(c)
        cid = info["cases"][0]["id"]
        iid = info["import_id"]
        path = await start(c,cid)
        await started.wait()
        assert (await c.request("DELETE", "imports/"+iid, json={"confirm":iid})).status_code == 409
        assert (await c.post(path+"/cancel")).json() == {"state":"cancelled"}
        assert (await c.get(path)).json()["state"] == "cancelled"
        assert (await follow(c,path))[-1]["state"] == "cancelled"
        assert (await c.get(path+"/reports/1")).status_code == 404
    second = await start(c,cid,"new")
    assert (await follow(c,second))[-1]["state"] == "completed"
    assert len((await c.get("cases/"+cid)).json()["runs"])==2


def test_restart_keeps_revisions_and_blocks_second_owner(tmp_path):
    async def execute():
        path = tmp_path / "db.sqlite3"
        app = create_app(path)
        async with app.router.lifespan_context(app):
            duplicate = create_app(path)
            with pytest.raises(RuntimeError, match="worker lock"):
                async with duplicate.router.lifespan_context(duplicate):
                    pytest.fail("A second owner cannot recover live work")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ROOT) as c:
                token = (await c.get("settings")).json()["session"]
                c.headers["X-Veyltrace-Session"] = token
                cid = (await demo(c))["cases"][0]["id"]
                run = await start(c, cid)
                await follow(c, run)
                report = (await c.get(run+"/reports/1")).json()
                key = report["recommendations"][0]["recommendation_id"]
                review = run+f"/recommendations/{key}/review"
                duplicate_fields = b'{"decision":"approved","decision":"rejected"}'
                bad = await c.put(review, content=duplicate_fields, headers={"Content-Type":"application/json"})
                assert bad.status_code == 422
                assert (await c.put(review, json={"decision":"rejected"})).status_code == 200
        new = create_app(path)
        async with new.router.lifespan_context(new):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=new), base_url=ROOT) as c:
                c.headers["X-Veyltrace-Session"] = token
                assert (await c.post("imports?demo=scenario_2")).status_code == 403
                c.headers["X-Veyltrace-Session"] = (await c.get("settings")).json()["session"]
                assert await start(c, cid) == run
                assert (await c.get(run+"/reports/1")).json() == report
                assert (await c.get(run+"/reports/2")).json()["reviews"][0]["decision"] == "rejected"
    asyncio.run(execute())


# This full-size case also serializes 5,000 findings and closes SQLite on shared CI hosts.
@api(timeout=120)
async def test_many_findings_are_linked_and_revisions_are_atomic(c):
    raw = b"timestamp,event_type,machine_id,source_ip\n"
    raw += b"2026-08-06T01:00:00Z,port_scan,m,192.0.2.1\n" * 5000
    raw += b"2026-08-06T01:01:00Z,login_failure,m,192.0.2.1\n" * 5000
    data = (await c.post("imports", content=raw, headers={"Content-Type":"text/csv"})).json()
    path = await start(c, data["cases"][0]["id"])
    assert (await follow(c, path))[-1]["state"] == "partial"
    report = (await c.get(path+"/reports/1")).json()
    assert len(report["findings"]) == len(report["recommendations"][0]["finding_ids"]) == 5000
    assert len(report["snapshot"]["events"]) == 10000


def test_launcher_loopback_only():
    from backend.__main__ import main
    with patch("sys.argv", ["veyltrace"]), patch("uvicorn.run") as serve:
        main()
        assert serve.call_args.kwargs["host"] == "127.0.0.1"
        assert serve.call_args.kwargs["workers"] == 1
        assert not serve.call_args.kwargs["access_log"]
        assert not serve.call_args.kwargs["proxy_headers"]


def test_temporary_workspace_has_a_separate_lifetime(tmp_path, monkeypatch):
    from backend.__main__ import main
    monkeypatch.chdir(tmp_path)
    paths = []

    def check_path(path, *, temporary):
        assert temporary is True
        assert path.parent.exists()
        paths.append(path)
        path.write_text("fictional")
        return object()

    with patch("sys.argv", ["veyltrace", "--temporary", "--port", "8001"]), \
         patch("backend.__main__.create_app", side_effect=check_path), patch("uvicorn.run") as serve:
        main()
        assert serve.call_args.kwargs["port"] == 8001
        assert serve.call_args.kwargs["host"] == "127.0.0.1"
    assert len(paths) == 1 and not paths[0].parent.exists()
    assert not (tmp_path / "var").exists()


def test_refresh_serves_current_bundled_files_only(tmp_path):
    async def check():
        script = tmp_path / "app.js"
        script.write_text("first")
        (tmp_path / "other.js").write_text("private")
        with patch("backend.api.app.files", return_value=tmp_path):
            app = create_app(tmp_path / "data.db")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
            assert (await c.get("/app.js")).text == "first"
            script.write_text("updated")
            assert (await c.get("/app.js")).text == "updated"
            assert (await c.get("/other.js")).status_code == 404

    asyncio.run(check())


@api
async def test_reordered_upload_with_decoy_and_missing_evidence(c):
    # A scan in another case cannot substitute for a missing supporting row.
    attempt = {**ROW, "timestamp": "2026-08-06T01:02:04.123456Z", "event_id": "denied"}
    scan = {**ROW, "event_type": "port_scan", "event_id": "scan"}
    rows = [{**attempt, "case_id": "complete"}, {**scan, "case_id": "decoy", "event_id": "other-scan"},
            {**attempt, "case_id": "incomplete", "event_id": "other-denial"}, {**scan, "case_id": "complete"}]
    response = await c.post("imports", json=rows)
    assert response.status_code == 201
    batch = response.json()
    expected = {"complete": ["scan", "denied"], "decoy": ["other-scan"], "incomplete": ["other-denial"]}
    assert len(batch["cases"]) == 3
    for case in batch["cases"]:
        key = case["title"]
        path = await start(c, case["id"], key)
        assert (await follow(c, path))[-1]["state"] == "partial"
        report = (await c.get(path + "/reports/1")).json()
        events = report["snapshot"]["events"]
        assert [e["ref"]["event_id"] for e in events] == expected[key]
        assert all(e["ref"]["snapshot"]["case_id"] == case["id"] for e in events)
        if key == "complete":
            finding, = report["findings"]
            assert [r["event_id"] for r in finding["evidence"]] == expected[key]
            assert events[1]["timestamp"].endswith(".123456Z")
        else:
            assert not report["findings"] and not report["recommendations"]
            assert report["assessment"]["urgency"] == "insufficient_evidence"


def test_root_launcher_and_asgi_use_the_current_workspace(tmp_path, monkeypatch):
    import runpy
    from pathlib import Path

    launcher = Path(__file__).resolve().parents[2] / "app.py"
    monkeypatch.chdir(tmp_path)
    with patch("sys.argv", ["app.py", "--port", "8234"]), patch("uvicorn.run") as serve:
        runpy.run_path(str(launcher), run_name="__main__")
        assert serve.call_args.kwargs["host"] == "127.0.0.1"
        assert serve.call_args.kwargs["port"] == 8234
        launched = serve.call_args.args[0]

    imported = runpy.run_path(str(launcher))["app"]
    for app in (launched, imported):
        paths = {route.path for route in app.routes}
        assert {"/", "/mark.svg", "/api/v1/demos", "/api/v1/imports"} <= paths
        assert "/api/alerts" not in paths
