"""CSV export and import of reservations and host overrides (1.44 Phase 2, P2-19).

The import is a PARSE only: the file is read into the rows of a batch change (``batch``), nothing is written. The batch is then checked and executed
by the batch routes of P2-06 (source ``csv``), so approval, backup, compensation and audit are those of every batch.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.network_batch import NetworkBatchRequest

CSV_MAX_BYTES = 256 * 1024
CSV_MAX_ROWS = 100
# base64 of CSV_MAX_BYTES plus room for line breaks a client may add: the decoded size is checked again
CSV_MAX_B64 = CSV_MAX_BYTES * 4 // 3 + 4096


class CsvParseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The file as the browser read it (bytes, base64): the server decides about the encoding, a BOM and the delimiter.
    content_b64: str = Field(max_length=CSV_MAX_B64)


class CsvRowError(BaseModel):
    code: str
    params: dict[str, str] = Field(default_factory=dict)


class CsvChange(BaseModel):
    field: str
    before: str | None
    after: str | None


class CsvRow(BaseModel):
    line: int                                   # the line of the file the row starts on (the first line is the header)
    verdict: Literal["new", "change", "same", "error"]
    label: str                                  # what names the row: the address, the host name
    uuid: str | None = None                     # the object it changes
    values: dict[str, str] = Field(default_factory=dict)
    changes: list[CsvChange] = []
    error: CsvRowError | None = None


class CsvParseResult(BaseModel):
    kind: str
    encoding: str
    delimiter: str
    columns: list[str]
    rows: list[CsvRow]
    counts: dict[str, int]
    # The rows to write, as the batch change takes them. None while a row has an error or nothing changes: nothing is offered then.
    batch: NetworkBatchRequest | None = None
    # The line of the file of each row of ``batch`` (same order): the batch check names rows by their index.
    lines: list[int] = []
    can_preview: bool
