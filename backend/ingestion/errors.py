"""Public errors never include an unrecognized key, field value or source path."""


class IngestionError(ValueError):
    """A file-level error or a one-based logical data row and known field."""

    def __init__(self, code: str, *, row: int | None = None, field: str | None = None):
        self.code = code
        self.row = row
        self.field = field
        parts = [code]
        if row is not None:
            parts.append(f"row {row}")
        if field is not None:
            parts.append(f"field {field}")
        super().__init__(" / ".join(parts))
