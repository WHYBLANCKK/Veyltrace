"""Print a fictional API transcript for offline dashboard unit tests."""
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from backend.api.app import create_app


async def examples(client):
    session = (await client.get("settings")).json()["session"]
    client.headers["X-Veyltrace-Session"] = session
    demos = (await client.get("demos")).json()
    records = []
    for demo in demos + [{"id": "example"}]:
        code = demo["id"]
        if code == "example":
            raw = Path("docs/examples/database.json").read_bytes()
            result = await client.post("imports", content=raw, headers={"Content-Type": "application/json"})
        else:
            result = await client.post("imports?demo=" + code)
        imported = result.json()
        cid = imported["cases"][0]["id"]
        runs = []
        for i in range(2):
            start = await client.post(f"cases/{cid}/runs", headers={"Idempotency-Key": f"{code}-{i}"})
            rid = start.json()["run_id"]
            await client.get(f"runs/{rid}/events")
            run = (await client.get(f"runs/{rid}")).json()
            rec = run["report"]["recommendations"][0]["recommendation_id"]
            await client.put(f"runs/{rid}/recommendations/{rec}/review",
                             json={"decision": "approved", "note": "Checked in demo"})
            reviewed = (await client.get(f"runs/{rid}")).json()
            runs.append({"initial": run, "approved": reviewed})
        records.append({"imported": imported, "case": (await client.get(f"cases/{cid}")).json(),
                        "runs": runs, "demo": code})
    raw = b"timestamp,case_id,event_type,user_id,details\n" + b"".join(
        f"2026-08-06T14:22:11.123456Z,case-{n},logout,user-{n},<b>Text only</b>\n".encode()
        for n in range(26)
    )
    batch = (await client.post("imports", content=raw, headers={"Content-Type": "text/csv"})).json()
    for item in batch["cases"]:
        case = (await client.get("cases/" + item["id"])).json()
        records.append({"case": case, "runs": [], "demo": "multi", "imported": batch})
    return {"demos": demos, "records": records, "history": (await client.get("cases")).json()}


async def main():
    with TemporaryDirectory() as folder:
        app = create_app(Path(folder) / "test.db")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://127.0.0.1/api/v1/") as c:
                data = await examples(c)
                data["html"] = (await c.get("http://127.0.0.1/")).text
                data["script"] = (await c.get("http://127.0.0.1/app.js")).text
    print(json.dumps(data))


if __name__ == "__main__":
    asyncio.run(main())
