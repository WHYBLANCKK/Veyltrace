"""Group telemetry only by explicit device identities and observed address pairs."""
from collections import defaultdict
from collections.abc import Iterator

from backend.domain.analysis import Agent, Observation
from backend.domain.evidence import SecurityEvent
from backend.domain.signals import Device, DeviceActivity, NetworkActivity

from .base import CaseContext, MissingInput, Specialist, cited, counts, device_of, gap


_REMOTE_TYPES = frozenset({
    "network_connection", "data_exfiltration", "lateral_movement", "remote_login",
})


class EndpointAgent(Specialist):
    agent = Agent.ENDPOINT
    required_inputs = ("machine_id", "hostname")

    def _observe(self, context: CaseContext) -> Iterator[Observation]:
        devices: dict[Device, list[SecurityEvent]] = defaultdict(list)
        links: dict[tuple[Device, str | None, str], list[SecurityEvent]] = defaultdict(list)
        unassigned = []
        missing_destination = []
        for event in context.case.timeline:
            device = device_of(event)
            if device is None:
                unassigned.append(event)
                continue
            devices[device].append(event)
            if event.destination_ip:
                links[device, event.source_ip, event.destination_ip].append(event)
            elif event.event_type in _REMOTE_TYPES:
                missing_destination.append(event)

        if not devices:
            raise MissingInput

        for device, events in devices.items():
            names = tuple(sorted({e.hostname for e in events if e.hostname}))
            activity = DeviceActivity(device=device, hostnames=names, counts=counts(events))
            yield cited(activity, f"Device {device.value} (event count {len(events)}).", events)

        for (device, origin, destination), events in links.items():
            network = NetworkActivity(
                device=device, source_ip=origin, destination_ip=destination,
            )
            source = f"from {origin}" if origin else "with no recorded source address"
            yield cited(network, f"{device.value} records destination {destination} {source}.", events)

        if unassigned:
            yield gap("device", "No device identifier or hostname on these records.", unassigned)
        if missing_destination:
            yield gap("destination_ip", "No destination address on these remote activity records.",
                      missing_destination)
