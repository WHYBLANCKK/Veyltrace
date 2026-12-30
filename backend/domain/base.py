"""Shared validation for normalized domain objects."""

import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator, AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field,
)


class DomainModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        strict=True,
        extra="forbid",
        revalidate_instances="always",
        hide_input_in_errors=True,
    )

    def model_copy(
        self, *, update: Mapping[str, Any] | None = None, deep: bool = False
    ) -> Self:
        # Pydantic's default copy(update=...) skips validation. Use domain methods.
        if update:
            raise TypeError("Construct a validated instance or use a domain transition")
        return super().model_copy(deep=deep)


def _text(value: str) -> str:
    if value != value.strip() or not value.isprintable():
        raise ValueError("Expected printable text without surrounding whitespace")
    return value


# Prevent numeric timestamp strings being silently interpreted as Unix time.
_ISO_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-5][0-9])"
)


def _explicit_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and _ISO_TIME.fullmatch(value):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    raise ValueError("Expected a timestamp with an explicit UTC offset")


def _utc(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError("Timestamp outside the UTC range") from exc


def unique[T](values: Iterable[T], label: str) -> set[T]:
    seen = set()
    for value in values:
        if value in seen:
            raise ValueError(f"Duplicate {label}")
        seen.add(value)
    return seen


Identifier = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_text)]
Text = Annotated[str, Field(min_length=1, max_length=4096), AfterValidator(_text)]
Instant = Annotated[AwareDatetime, BeforeValidator(_explicit_time), AfterValidator(_utc)]
Positive = Annotated[int, Field(gt=0)]
