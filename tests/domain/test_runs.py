from datetime import timedelta

import pytest
from pydantic import ValidationError

from backend.domain.runs import RunState


TERMINAL = (RunState.COMPLETED, RunState.PARTIAL, RunState.FAILED, RunState.CANCELLED)


@pytest.mark.parametrize("target", TERMINAL)
def test_terminal_runs_cannot_restart_or_change_outcome(running, now, target):
    end = now + timedelta(seconds=10)
    final = running.transition(target, end)
    assert final.finished_at == end and running.finished_at is None
    assert final.ref == running.ref
    for state in RunState:
        with pytest.raises(ValueError, match="Cannot transition"):
            final.transition(state, end)


def test_cancel_queued_before_start(queued, now):
    cancelled = queued.transition(RunState.CANCELLED, now)
    assert cancelled.started_at is None and cancelled.finished_at == now
    with pytest.raises(ValueError):
        cancelled.transition(RunState.RUNNING, now)


def test_no_skips_or_double_start(queued, running, now):
    for state in (RunState.QUEUED, RunState.COMPLETED, RunState.PARTIAL, RunState.FAILED):
        with pytest.raises(ValueError):
            queued.transition(state, now)
    for state in (RunState.QUEUED, RunState.RUNNING):
        with pytest.raises(ValueError):
            running.transition(state, now)
    with pytest.raises(TypeError):
        queued.transition("running", now)


def test_rejects_impossible_run_clocks(queued, running, now, change):
    past = now - timedelta(seconds=1)
    with pytest.raises(ValidationError):
        queued.transition(RunState.RUNNING, past)
    with pytest.raises(ValidationError):
        running.transition(RunState.COMPLETED, past)
    with pytest.raises(ValidationError):
        queued.transition(RunState.CANCELLED, past)
    with pytest.raises(ValidationError):
        running.transition(RunState.PARTIAL, now.replace(tzinfo=None))
    with pytest.raises(ValidationError):
        change(queued, state=RunState.RUNNING)
    with pytest.raises(ValidationError):
        change(running, finished_at=now)
    with pytest.raises(ValidationError):
        change(queued, state=RunState.COMPLETED, finished_at=now)
