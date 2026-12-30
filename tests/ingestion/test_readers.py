import io
import json

import pytest

from backend.domain.evidence import MAX_RECORDS
from backend.ingestion import MAX_BYTES, IngestionError, ingest

ROW = b'{"timestamp":"2026-08-01T00:00:00Z","user_id":"someone","event_type":"x"}'
JSON = b"[" + ROW + b"]"
HEADER = b"timestamp,user_id,event_type"
CSV = HEADER + b"\r\n2026-08-01T00:00:00Z,someone,x"


@pytest.mark.parametrize("source,fmt,code", [
    (b"", "json", "empty_input"),
    (b" \t\r\n", "csv", "empty_input"),
    (b"\xef\xbb\xbf", "csv", "empty_input"),
    (b"\xff", "json", "invalid_utf8"),
    (b"\xf0\x9f", "csv", "invalid_utf8"),
    (HEADER, "csv", "no_records"),
    (b"[]", "json", "no_records"),
    (b"[ ] trailing", "json", "invalid_json"),
    (b"{}", "json", "json_array_required"),
    (b"null", "json", "json_array_required"),
    (b"[null]", "json", "object_required"),
    (b"[1]", "json", "object_required"),
    (b"[NaN]", "json", "invalid_json"),
    (b"[{}]", "json", "missing_column"),
    (b"[", "json", "invalid_json"),
    (b"[" + ROW + b",]", "json", "invalid_json"),
    (b"[" + ROW + b"x]", "json", "invalid_json"),
    (JSON + JSON, "json", "invalid_json"),
    (b"[" + b"["*3000 + b"]"*3001, "json", "object_required"),
    (b'[{"event_type":"x","timestamp":null}]', "json", "missing_entity"),
    (b'[{"timestamp":"x","event_type":"a","event_type":"b"}]', "json", "duplicate_column"),
    (b"timestamp,user_id", "csv", "missing_column"),
    (HEADER + b",user_id", "csv", "duplicate_column"),
    (HEADER + b",", "csv", "unknown_column"),
    (CSV + b",extra", "csv", "column_count"),
    (CSV + b"\n", "json", "json_array_required"),
    (CSV + b"\nshort,row", "csv", "column_count"),
    (CSV + b"\n\n", "csv", "column_count"),
    (CSV + b'\n"unfinished', "csv", "invalid_csv"),
    (CSV + b'\n"quoted"bad,someone,x', "csv", "invalid_csv"),
    (b"unused", "txt", "unsupported_format"),
    ("not-a-file", "json", "binary_input_required"),
    (io.StringIO("not bytes"), "csv", "binary_input_required"),
])
def test_file_errors(source, fmt, code):
    with pytest.raises(IngestionError) as exc:
        ingest(source, format=fmt)
    assert exc.value.code == code


@pytest.mark.parametrize("raw", [42, True, [], {"field":"example"}])
def test_json_values_must_be_flat_strings_or_null(raw):
    row = {**json.loads(ROW), "user_id": raw}
    with pytest.raises(IngestionError) as exc:
        ingest(json.dumps([row]).encode(), format="json")
    assert (exc.value.code, exc.value.row, exc.value.field) == ("text_required", 1, "user_id")


def test_duplicate_escaped_json_key_names_second_record():
    raw = b'[' + ROW + br',{"event_id":"sensitive","event\u005fid":"other"}]'
    with pytest.raises(IngestionError) as exc:
        ingest(raw, format="json")
    assert (exc.value.code, exc.value.row, exc.value.field) == ("duplicate_column", 2, "event_id")
    assert "sensitive" not in str(exc.value)


def test_read_failure_is_sanitized():
    class BrokenStream:
        def read(self, size):
            raise OSError("sensitive path")

    with pytest.raises(IngestionError) as exc:
        ingest(BrokenStream(), format="csv")
    assert str(exc.value) == "read_failure"


def test_handles_short_reads_until_eof():
    class SplitInput(io.BytesIO):
        def read(self, size):
            assert 0 < size <= 65536
            return super().read(min(size, 2))

    assert ingest(SplitInput(JSON), format="json").record.event_count == 1


def test_exact_byte_limit_and_only_one_excess_byte_consumed():
    raw = JSON.ljust(MAX_BYTES, b" ")
    assert MAX_BYTES == 5 * 1024 * 1024
    assert ingest(io.BytesIO(raw), format="json").record.event_count == 1
    stream = io.BytesIO(raw + b" " * 512)
    with pytest.raises(IngestionError, match="file_too_large"):
        ingest(stream, format="json")
    assert stream.tell() == MAX_BYTES + 1
    with pytest.raises(IngestionError, match="file_too_large"):
        ingest(raw + b" ", format="csv")


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_record_limits(fmt):
    def many(n):
        if fmt == "csv":
            return HEADER + CSV[len(HEADER):] * n
        return b"[" + b",".join([ROW] * n) + b"]"

    assert MAX_RECORDS == 10_000
    batch = ingest(many(MAX_RECORDS), format=fmt)
    assert batch.record.event_count == MAX_RECORDS
    assert batch.cases[0].events[-1].ref.event_id == "row-10000"
    with pytest.raises(IngestionError) as exc:
        ingest(many(MAX_RECORDS + 1), format=fmt)
    assert (exc.value.code, exc.value.row) == ("too_many_records", 10_001)


def test_nested_field_rejected_before_recursive_decoding():
    payload = b'[{"details":' + b"[" * 3000 + b"]" * 3000 + b"}]"
    with pytest.raises(IngestionError) as exc:
        ingest(payload, format="json")
    assert (exc.value.code, exc.value.field) == ("text_required", "details")


def test_csv_line_limit_allows_maximum_quoted_text():
    valid = HEADER + b",details\n2026-08-01T00:00:00Z,someone,x," + b'"' * 8194
    assert len(ingest(valid, format="csv").cases[0].events[0].details) == 4096
    with pytest.raises(IngestionError, match="invalid_csv"):
        ingest(CSV + b"\n" + b"," * 17000, format="csv")


@pytest.mark.parametrize("row", [b'{"details"}', b'{"details":"a" "user_id":"u"}',
                                 b'{"user_id":"u",}', b'{"user_id":"u}'])
def test_malformed_flat_object(row):
    with pytest.raises(IngestionError, match="invalid_json"):
        ingest(b"[" + row + b"]", format="json")
