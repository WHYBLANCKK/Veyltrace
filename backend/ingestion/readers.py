"""Bounded input and parsers for flat UTF-8 event records."""
import csv
import io
import json
import re
from collections.abc import Iterator
from typing import BinaryIO

from backend.domain.evidence import MAX_RECORDS

from .errors import IngestionError

MAX_BYTES = 5 * 1024 * 1024
_CHUNK = 64 * 1024
_JSON_SPACE = re.compile(r"[ \t\r\n]*")
REQUIRED = frozenset({"timestamp", "event_type"})
COLUMNS = REQUIRED | {
    "event_id", "case_id", "user_id", "machine_id", "hostname",
    "source_ip", "destination_ip", "severity", "details",
}
type Row = dict[str, str | None]


def read_text(source: bytes | BinaryIO) -> str:
    """Read at most MAX_BYTES + 1 bytes, even when the stream returns short reads."""
    if isinstance(source, bytes):
        if len(source) > MAX_BYTES:
            raise IngestionError("file_too_large")
        raw = source
    else:
        if not callable(getattr(source, "read", None)):
            raise IngestionError("binary_input_required")
        raw = bytearray()
        while True:
            size = min(_CHUNK, MAX_BYTES + 1 - len(raw))
            try:
                chunk = source.read(size)
            except (OSError, ValueError):
                raise IngestionError("read_failure") from None
            if not isinstance(chunk, bytes):
                raise IngestionError("binary_input_required")
            if not chunk:
                break
            if len(raw) + len(chunk) > MAX_BYTES:
                raise IngestionError("file_too_large")
            raw.extend(chunk)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise IngestionError("invalid_utf8") from None
    if not text.strip():
        raise IngestionError("empty_input")
    return text


def _check_names(names: list[str], row: int | None = None) -> None:
    seen = set()
    for name in names:
        if name not in COLUMNS:
            raise IngestionError("unknown_column", row=row)
        if name in seen:
            raise IngestionError("duplicate_column", row=row, field=name)
        seen.add(name)
    for missing in sorted(REQUIRED - seen):
        raise IngestionError("missing_column", row=row, field=missing)


def csv_rows(text: str) -> Iterator[Row]:
    # Even a fully quoted, escaped row fits comfortably within this limit.
    # Bound the number of cells csv.reader could allocate before checking width.
    def bounded_lines():
        for line in io.StringIO(text, newline=""):
            if len(line) > 16_384:
                raise IngestionError("invalid_csv", row=number + 1 if number else 1)
            yield line

    reader = csv.reader(bounded_lines(), strict=True)
    number = None
    try:
        header = next(reader, [])
        _check_names(header)
        for number, cells in enumerate(reader, start=1):
            if number > MAX_RECORDS:
                raise IngestionError("too_many_records", row=number)
            if len(cells) != len(header):
                raise IngestionError("column_count", row=number)
            yield {k: v or None for k, v in zip(header, cells, strict=True)}
    except csv.Error:
        raise IngestionError("invalid_csv", row=number + 1 if number else 1) from None


def json_rows(text: str) -> Iterator[Row]:
    """Decode one array member at a time to bound row count and locate duplicate keys."""
    number = 1

    def reject_constant(_):
        raise IngestionError("invalid_json", row=number)

    decoder = json.JSONDecoder(parse_constant=reject_constant)

    def flat_object(pos: int) -> tuple[Row, int]:
        # Decode only scalar tokens. Never materialize nested containers or
        # unbounded key lists before checking the allowed columns.
        row = {}
        pos = _JSON_SPACE.match(text, pos + 1).end()
        if text.startswith("}", pos):
            return row, pos + 1
        while True:
            if not text.startswith('"', pos):
                raise IngestionError("invalid_json", row=number)
            key, end = decoder.raw_decode(text, pos)
            if key not in COLUMNS:
                raise IngestionError("unknown_column", row=number)
            if key in row:
                raise IngestionError("duplicate_column", row=number, field=key)
            pos = _JSON_SPACE.match(text, end).end()
            if not text.startswith(":", pos):
                raise IngestionError("invalid_json", row=number)
            pos = _JSON_SPACE.match(text, pos + 1).end()
            if text.startswith(("[", "{"), pos):
                raise IngestionError("text_required", row=number, field=key)
            value, end = decoder.raw_decode(text, pos)
            if value is not None and not isinstance(value, str):
                raise IngestionError("text_required", row=number, field=key)
            row[key] = value
            pos = _JSON_SPACE.match(text, end).end()
            if text.startswith("}", pos):
                return row, pos + 1
            if not text.startswith(",", pos):
                raise IngestionError("invalid_json", row=number)
            pos = _JSON_SPACE.match(text, pos + 1).end()

    pos = _JSON_SPACE.match(text).end()
    if not text.startswith("[", pos):
        raise IngestionError("json_array_required")
    pos = _JSON_SPACE.match(text, pos + 1).end()
    if not text.startswith("]", pos):
        while True:
            if number > MAX_RECORDS:
                raise IngestionError("too_many_records", row=number)
            try:
                if not text.startswith("{", pos):
                    if not text.startswith("[", pos):
                        decoder.raw_decode(text, pos)  # Reject malformed scalar tokens.
                    raise IngestionError("object_required", row=number)
                row, end = flat_object(pos)
            except IngestionError:
                raise
            except ValueError:
                raise IngestionError("invalid_json", row=number) from None
            _check_names(list(row), number)
            yield row
            pos = _JSON_SPACE.match(text, end).end()
            if text.startswith("]", pos):
                break
            if not text.startswith(",", pos):
                raise IngestionError("invalid_json", row=number)
            pos = _JSON_SPACE.match(text, pos + 1).end()
            number += 1
    if _JSON_SPACE.match(text, pos + 1).end() != len(text):
        raise IngestionError("invalid_json")
