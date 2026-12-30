"""Coordinate one local worker and its independent progress journal."""
import asyncio

from backend.core import Orchestrator
from backend.domain.runs import RunState

from .sqlite import Store


class Service:
    def __init__(self, store: Store, coordinator=None):
        self.store = store
        self.coordinator = coordinator or Orchestrator()
        self._gate = asyncio.Lock()
        self._active = {}
        self._starting = set()

    async def start(self, case_id, key):
        # A disconnected POST must not leave a reserved run without its journal.
        task = asyncio.create_task(self._start(case_id, key))
        self._starting.add(task)
        task.add_done_callback(self._starting.discard)
        return await asyncio.shield(task)

    async def _start(self, case_id, key):
        async with self._gate:
            existing = await asyncio.to_thread(self.store.lookup, case_id, key)
            if existing:
                return existing
            batch = await asyncio.to_thread(self.store.batch, case_id)
            handle = self.coordinator.submit(batch, batch.cases[0].ref)
            run = handle.run
            rid = run.ref.run_id
            try:
                await asyncio.to_thread(self.store.reserve, run, key)
            except Exception:
                await handle.cancel()
                raise
            task = asyncio.create_task(self._journal(handle))
            self._active[rid] = (handle, task)
            return rid

    async def _journal(self, handle):
        rid = handle.run.ref.run_id
        try:
            async for event in handle.events(after=1):
                terminal = event.stage is None and event.state != RunState.RUNNING
                result = await handle.wait() if terminal else None
                stage = None
                if event.stage and event.state not in ("running", "cancelled"):
                    stage = handle.stage_result(event.stage)
                await asyncio.to_thread(self.store.record, event, stage, result)
        except Exception:
            await handle.cancel()
            await asyncio.to_thread(self.store.interrupt, rid)
        finally:
            self._active.pop(rid, None)

    async def wait(self, rid, cancel=False):
        async with self._gate:
            job = self._active.get(rid)
        if job:
            if cancel:
                await job[0].cancel()
            await asyncio.shield(job[1])
        return await asyncio.to_thread(self.store.run, rid)

    async def close(self):
        await asyncio.gather(*self._starting, return_exceptions=True)
        await self.coordinator.close()
        await asyncio.gather(*(task for _, task in list(self._active.values())))
