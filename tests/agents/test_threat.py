from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from backend.agents import Indicator, IndicatorSet, ThreatAgent
from backend.domain.analysis import ErrorCode, Outcome
from backend.domain.evidence import Source


@pytest.fixture
def indicators():
    return IndicatorSet(
        name="local-list", version="v7", source=Source.UPLOAD,
        entries=(Indicator(address="2001:0db8::1", label="review"),),
    )


def test_match_each_direction_once_per_address_and_role(make_context, investigate, indicators):
    ctx = make_context([
        {"source_ip": "2001:db8::1", "destination_ip": "192.0.2.8"},
        {"source_ip": "2001:db8::1", "destination_ip": "2001:db8::1"},
        {"machine_id": "M", "details": "no structured address"},
    ])
    provider = Mock(return_value=indicators)
    result = investigate(ThreatAgent(provider), ctx)
    provider.assert_called_once_with()
    assert result.outcome == Outcome.COMPLETED
    src, miss, dst, gap = result.observations
    assert (src.signal.dataset, src.signal.version) == ("local-list", "v7")
    assert src.signal.role == "source" and dst.signal.role == "destination"
    assert src.signal.address == dst.signal.address == "2001:db8::1"
    assert src.signal.indicator == dst.signal.indicator == "review"
    assert len(src.evidence) == 2 and len(dst.evidence) == 1
    assert miss.signal.indicator is None and "unknown" in miss.description
    assert gap.signal.field == "address" and gap.evidence[0].event_id == "e3"


@pytest.mark.parametrize("demo, identifier, address", [
    ("scenario_1", "E06", "203.0.113.28"), ("scenario_3", "E10", "203.0.113.60")
])
def test_demo_uses_only_fictional_list(make_context, investigate, demo, identifier, address):
    provider = Mock(side_effect=AssertionError())
    ctx = make_context(demo=demo)
    result = investigate(ThreatAgent(provider), ctx)
    provider.assert_not_called()
    dest, = [o for o in result.observations if o.signal.role == "destination"]
    assert dest.signal.address == address and dest.signal.indicator is not None
    assert dest.signal.source == Source.DEMO
    assert [r.event_id for r in dest.evidence] == [identifier]


def test_upload_matching_demo_address_is_never_enriched_from_demo(make_context, investigate, indicators):
    ctx = make_context([{"case_id": "scenario_3", "event_id": "E10", "destination_ip": "203.0.113.60"}])
    result = investigate(ThreatAgent(), ctx)
    assert result.outcome == Outcome.UNAVAILABLE
    assert result.error_code == ErrorCode.PROVIDER_UNAVAILABLE
    assert not result.observations
    obs, = investigate(ThreatAgent(lambda: indicators), ctx).observations
    assert obs.signal.indicator is None and obs.signal.source == Source.UPLOAD
    demo = IndicatorSet(name="demo", version="1", source=Source.DEMO, entries=indicators.entries)
    assert investigate(ThreatAgent(lambda: demo), ctx).error_code == ErrorCode.INVALID_RESULT


def test_no_structured_address_never_calls_provider(make_context, investigate):
    provider = Mock()
    ctx = make_context([{"user_id": "u", "details": "IP 203.0.113.60"}])
    result = investigate(ThreatAgent(provider), ctx)
    assert result.error_code == ErrorCode.MISSING_INPUT
    assert result.missing_inputs == ("source_ip", "destination_ip")
    provider.assert_not_called()


@pytest.mark.parametrize("error, status, code", [
    (TimeoutError, Outcome.TIMED_OUT, ErrorCode.TIMEOUT),
    (OSError, Outcome.UNAVAILABLE, ErrorCode.PROVIDER_UNAVAILABLE),
    (RuntimeError, Outcome.FAILED, ErrorCode.INTERNAL),
])
def test_provider_error_is_safe(make_context, investigate, error, status, code):
    ctx = make_context([{"source_ip": "192.0.2.1"}])
    result = investigate(ThreatAgent(Mock(side_effect=error("sensitive text"))), ctx)
    assert (result.outcome, result.error_code) == (status, code)
    assert "sensitive text" not in result.model_dump_json()
    assert result.observations == ()


def test_malformed_provider(make_context, investigate):
    ctx = make_context([{"source_ip": "192.0.2.1"}])
    assert investigate(ThreatAgent(lambda: {}), ctx).error_code == ErrorCode.INVALID_RESULT


def test_rejects_empty_or_duplicate_canonical_addresses(indicators):
    for entries in [(), (*indicators.entries, Indicator(address="2001:db8::1", label="other"))]:
        with pytest.raises(ValidationError):
            IndicatorSet(name="local", version="1", source=Source.UPLOAD, entries=entries)
