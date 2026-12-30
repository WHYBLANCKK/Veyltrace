"""Drop a real HTTP/1.1 event-stream socket during analysis, without a listening port."""
import asyncio
import json
import socket
from contextlib import asynccontextmanager
from unittest.mock import patch

import httpx
import pytest
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.server import ServerState

from backend.agents import LogAgent
from backend.api.app import create_app


@asynccontextmanager
async def stream(config, path, cursor):
    """Use Uvicorn's HTTP protocol over a fresh pair of connected OS sockets."""
    loop = asyncio.get_running_loop()
    server, client = socket.socketpair()
    server.setblocking(False)
    client.setblocking(False)
    state = ServerState()
    transport, _ = await loop.connect_accepted_socket(
        lambda: H11Protocol(config, state, {}), server)
    reader, writer = await asyncio.open_connection(sock=client)
    try:
        writer.write((f"GET /api/v1/{path}/events?after=0 HTTP/1.1\r\n"
                      f"Host: 127.0.0.1\r\nLast-Event-ID: {cursor}\r\n\r\n").encode())
        await writer.drain()
        headers = await reader.readuntil(b"\r\n\r\n")
        assert headers.startswith(b"HTTP/1.1 200")
        assert b"text/event-stream" in headers
        assert b"transfer-encoding: chunked" in headers.lower()
        yield events(reader)
    finally:
        writer.close()
        await writer.wait_closed()
        try:
            async with asyncio.timeout(3):
                while state.connections or state.tasks:
                    await asyncio.sleep(0.01)
        finally:
            transport.close()


async def events(reader):
    # Decode HTTP chunks before parsing SSE. Either boundary can split the other.
    buffer = b""
    while True:
        length = int(await reader.readline(), 16)
        if not length:
            return
        buffer += await reader.readexactly(length)
        assert await reader.readexactly(2) == b"\r\n"
        while b"\n\n" in buffer:
            frame, buffer = buffer.split(b"\n\n", 1)
            fields = dict(line.split(b": ", 1) for line in frame.splitlines())
            data = json.loads(fields[b"data"])
            assert int(fields[b"id"]) == data["sequence"]
            yield data


@pytest.mark.parametrize("finish_offline", [False, True])
def test_disconnect_and_resume(tmp_path, finish_offline):
    async def exercise():
        app = create_app(tmp_path / "reconnect.sqlite3")
        config = uvicorn.Config(app, ws="none", access_log=False, log_config=None)
        config.load()
        entered, release = asyncio.Event(), asyncio.Event()
        original = LogAgent.investigate

        async def gated(self, context):
            # Hold one real specialist at a deterministic point, never mock a result.
            entered.set()
            await release.wait()
            return await original(self, context)

        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1/api/v1/"
        ) as api:
            api.headers["X-Veyltrace-Session"] = (await api.get("settings")).json()["session"]
            case = (await api.post("imports?demo=scenario_1")).json()["cases"][0]["id"]
            with patch.object(LogAgent, "investigate", gated):
                start = f"cases/{case}/runs"
                key = {"Idempotency-Key": "only-one"}
                rid = (await api.post(start, headers=key)).json()["run_id"]
                path = "runs/" + rid
                await entered.wait()
                seen = []
                async with stream(config, path, 0) as first:
                    while True:
                        item = await anext(first)
                        seen.append(item)
                        if item["stage"] == "log" and item["state"] == "running":
                            break
                # The first connection and its ASGI task have actually terminated.
                assert (await api.get(path)).json()["state"] == "running"
                assert (await api.post(start, headers=key)).json() == {"run_id": rid}
                if finish_offline:
                    release.set()
                    await app.state.service.wait(rid)
                async with stream(config, path, seen[-1]["sequence"]) as second:
                    release.set()
                    while True:
                        item = await anext(second)
                        seen.append(item)
                        if item["stage"] is None and item["state"] == "completed":
                            break
                    assert await anext(second, None) is None
                run = (await api.get(path)).json()
                assert seen == run["progress"]
                assert [e["sequence"] for e in seen] == list(range(1, 18))
                assert {e["run_id"] for e in seen} == {rid}
                assert len((await api.get(f"cases/{case}")).json()["runs"]) == 1
                assert run["revision"] == 1
                assert len(run["report"]["findings"][0]["evidence"]) == 6
                assert (await api.get(path + "/reports/1")).json() == run["report"]
                assert (await api.get(path + "/events?after=17")).status_code == 204

    async def bounded():
        async with asyncio.timeout(15):
            await exercise()

    asyncio.run(bounded())
