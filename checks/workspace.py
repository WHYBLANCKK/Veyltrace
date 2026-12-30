"""Exercise the packaged dashboard and real ASGI application without a listener."""
import asyncio
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from backend.api.app import create_app


async def bridge(client, node):
    # HTTPX buffers the event stream. The dashboard still receives the service's
    # own event IDs and payloads, but this does not measure browser delivery times.
    while line := await node.stdout.readline():
        req = json.loads(line)
        response = await client.request(req["method"], req["path"], headers=req["headers"],
                                        content=base64.b64decode(req["body"], validate=True))
        packet = {"id": req["id"], "status": response.status_code,
                  "headers": dict(response.headers), "text": response.text}
        node.stdin.write((json.dumps(packet) + "\n").encode())
        await node.stdin.drain()
    if await node.wait():
        raise SystemExit("Dashboard integration failed")


async def main():
    with TemporaryDirectory() as temp:
        app = create_app(Path(temp) / "veyltrace.sqlite3", temporary=True)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://127.0.0.1") as client:
                node = await asyncio.create_subprocess_exec(
                    "node", str(Path(__file__).with_suffix(".cjs")),
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
                try:
                    async with asyncio.timeout(60):
                        await bridge(client, node)
                finally:
                    if node.returncode is None:
                        node.kill()
                        await node.wait()


if __name__ == "__main__":
    asyncio.run(main())
