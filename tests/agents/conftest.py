"""Build validated imports for specialist tests."""
import asyncio
import json

import pytest

from backend.agents import CaseContext
from backend.domain.analysis import AgentResult
from backend.domain.runs import RunRef
from backend.ingestion import ingest, load_demo


@pytest.fixture
def make_context():
    def build(rows=None, *, demo=None, index=0):
        if demo:
            batch = load_demo(demo)
        else:
            records = [
                {"timestamp": f"2026-08-06T14:00:{i:02}Z", "event_type": "custom",
                 "event_id": f"e{i}", **row}
                for i, row in enumerate(rows, start=1)
            ]
            batch = ingest(json.dumps(records).encode(), format="json")
        return CaseContext(batch, RunRef(run_id="run-a", snapshot=batch.cases[index].ref))
    return build


@pytest.fixture
def investigate():
    def call(agent, context):
        result = asyncio.run(agent.investigate(context))
        assert result.agent == agent.agent
        assert result.run == context.run
        assert AgentResult.model_validate_json(result.model_dump_json()) == result
        for obs in result.observations:
            assert obs.signal is not None
            assert tuple(e.ref for e in context.resolve(obs)) == obs.evidence
        return result
    return call
