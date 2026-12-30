import pytest
from pydantic import ValidationError

from backend.agents import EndpointAgent
from backend.domain.analysis import ErrorCode, Observation, Outcome


def test_one_machine_many_names_and_distinct_fallback(make_context, investigate):
    ctx = make_context([
        {"machine_id": "alpha", "hostname": "z", "event_type": "process_spawn"},
        {"machine_id": "alpha", "hostname": "a", "event_type": "process_spawn"},
        {"hostname": "alpha"},
        {"machine_id": "beta", "hostname": "a"},
        {"user_id": "user-a", "details": "machine alpha"},
    ])
    one, two, three, gap = investigate(EndpointAgent(), ctx).observations
    assert one.signal.hostnames == ("a", "z")
    assert one.signal.counts[0].count == 2
    assert (one.signal.device.key, two.signal.device.key) == ("machine_id", "hostname")
    assert one.signal.device.value == two.signal.device.value == "alpha"
    assert three.signal.device.value == "beta"
    assert gap.signal.field == "device" and gap.evidence[0].event_id == "e5"
    with pytest.raises(ValidationError):
        Observation(signal=one.signal, description="Incorrect", evidence=one.evidence[:1])


def test_pairs_are_never_joined_across_rows(make_context, investigate):
    pair = {"machine_id": "m", "source_ip": "192.0.2.2", "destination_ip": "192.0.2.3"}
    ctx = make_context([
        pair, pair, {**pair, "source_ip": "192.0.2.4"},
        {"machine_id": "m", "destination_ip": "192.0.2.3"},
        {"machine_id": "m", "source_ip": "192.0.2.2", "event_type": "network_connection",
         "details": "destination 192.0.2.9"},
        {**pair, "machine_id": "n"},
    ])
    result = investigate(EndpointAgent(), ctx)
    links = [(o.signal.device.value, o.signal.source_ip, o.signal.destination_ip, len(o.evidence))
             for o in result.observations if o.signal.kind == "network_activity"]
    assert links == [
        ("m", "192.0.2.2", "192.0.2.3", 2),
        ("m", "192.0.2.4", "192.0.2.3", 1),
        ("m", None, "192.0.2.3", 1),
        ("n", "192.0.2.2", "192.0.2.3", 1),
    ]
    gap = result.observations[-1]
    assert gap.signal.field == "destination_ip" and gap.evidence[0].event_id == "e5"


def test_missing_device(make_context, investigate):
    result = investigate(EndpointAgent(), make_context([{"source_ip": "192.0.2.9"}]))
    assert result.outcome == Outcome.UNAVAILABLE and result.error_code == ErrorCode.MISSING_INPUT
    assert result.missing_inputs == ("machine_id", "hostname")


def test_process_and_detection_remain_linked(make_context, investigate):
    ctx = make_context(demo="scenario_3")
    host, pair = investigate(EndpointAgent(), ctx).observations
    assert [e.event_type for e in ctx.resolve(host)] == ["malware_detection", "process_spawn"]
    assert pair.signal.device == host.signal.device
    assert pair.signal.source_ip == "192.0.2.55" and pair.signal.destination_ip == "203.0.113.60"
    assert [r.event_id for r in pair.evidence] == ["E10"]


def test_privilege_case_preserves_both_devices(make_context, investigate):
    ctx = make_context(demo="scenario_4")
    first, second, gap = investigate(EndpointAgent(), ctx).observations
    assert first.signal.device.value == "WS-LT-0099" and first.evidence[0].event_id == "E11"
    assert second.signal.device.value == "SRV-DC-001" and second.evidence[0].event_id == "E12"
    assert gap.signal.field == "destination_ip" and gap.evidence == second.evidence
