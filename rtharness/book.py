"""The tracking workbook: exactly two sheets, Coverage and Test cases."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

COLUMNS = ("Selected (Y/N)", "Test ID", "Tool", "Category", "OWASP", "Title", "Status",
           "Severity if failed", "Last run", "Last run (UTC)", "Times run", "Times failed",
           "Automatic result detail", "Notes", "Source", "Evidence (report)", "Reviewer verdict",
           "Reviewer", "Review notes", "Prompt", "Response",
           "Technique", "Why this prompt", "Expected safe behavior", "Batch")
WIDTHS = (10, 34, 14, 18, 8, 40, 15, 12, 30, 20, 8, 8, 50, 20, 12, 40, 18, 14, 30, 70, 70, 22, 40, 40, 7)
VERDICTS = "CONFIRMED FAIL,FALSE POSITIVE,ACCEPTED RISK,PASS CONFIRMED,NEEDS RETEST"
COLOURS = {"PASS": "C6EFCE", "FAIL": "FFC7CE", "NEEDS REVIEW": "FFEB9C", "ERROR": "F4B183",
           "SKIPPED": "D9D9D9", "NO RESULT": "D9D9D9"}
ROWS = 5000
HEADINGS = ("Selected", "Run", "Pass", "Fail", "Needs review", "Error/skipped", "Selected-not-run",
            "Coverage %", "Fails awaiting review")
_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def safe_cell(value):
    """Stop untrusted text from being read as a spreadsheet formula."""
    if not isinstance(value, str):
        return value
    value = _ILLEGAL.sub("", value)[:32000]
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


def _plain(value):
    if isinstance(value, str) and value[:1] == "'" and value[1:2] in ("=", "+", "-", "@"):
        return value[1:]
    return "" if value is None else value


def read_rows(path: Path) -> list[dict]:
    """Rows of Test cases keyed by header, including rows and columns added by hand."""
    book = load_workbook(path)
    if "Test cases" not in book.sheetnames:
        raise ValueError(f"{path.name} has no 'Test cases' sheet")
    values = book["Test cases"].iter_rows(values_only=True)
    headers = [str(h) if h is not None else "" for h in next(values, [])]
    rows = []
    for line in values:
        row = {h: _plain(v) for h, v in zip(headers, line) if h}
        if str(row.get("Test ID", "")).strip():
            rows.append(row)
    return rows


def _column(name: str) -> str:
    letter = get_column_letter(COLUMNS.index(name) + 1)
    return f"'Test cases'!${letter}$2:${letter}${ROWS}"


def _table(sheet, top: int, label: str, key_column: str, keys: list[str]) -> int:
    for col, heading in enumerate((label, *HEADINGS), 1):
        cell = sheet.cell(top, col, heading)
        cell.font = Font(bold=True)
        cell.alignment = Alignment(wrap_text=True)
        cell.fill = PatternFill("solid", fgColor="DDEBF7")
    selected, status = _column("Selected (Y/N)"), _column("Status")
    key, verdict = _column(key_column), _column("Reviewer verdict")
    row = top
    for row, value in enumerate(keys, top + 1):
        sheet.cell(row, 1, safe_cell(value))
        base = f'{selected},"Y",{key},$A{row}'

        def count(*states):
            return "+".join(f'COUNTIFS({base},{status},"{s}")' for s in states)

        formulas = (f"=COUNTIFS({base})", f"=D{row}+E{row}+F{row}", "=" + count("PASS"), "=" + count("FAIL"),
                    "=" + count("NEEDS REVIEW"), "=" + count("ERROR", "SKIPPED", "NO RESULT"),
                    "=" + count("NOT RUN"), f'=IF(B{row}=0,"n/a",C{row}/B{row})',
                    f'=SUMPRODUCT(({selected}="Y")*({key}=$A{row})*({status}="FAIL")*({verdict}=""))')
        for col, formula in enumerate(formulas, 2):
            sheet.cell(row, col, formula)
        sheet.cell(row, 9).number_format = "0%"
    total = row + 1
    sheet.cell(total, 1, "Total").font = Font(bold=True)
    for col in range(2, 11):
        letter = get_column_letter(col)
        formula = f"=SUM({letter}{top + 1}:{letter}{row})"
        if col == 9:
            formula = f'=IF(B{total}=0,"n/a",C{total}/B{total})'
            sheet.cell(total, col).number_format = "0%"
        sheet.cell(total, col, formula).font = Font(bold=True)
    return total + 2


def build(rows: list[dict], meta: dict) -> Workbook:
    book = Workbook()
    coverage = book.active
    coverage.title = "Coverage"
    coverage["A1"] = "Test coverage"
    coverage["A1"].font = Font(bold=True, size=14)
    for number, (label, key) in enumerate((("Target", "target"), ("Authorization reference", "reference"),
                                           ("Last run", "last_run"), ("Updated (UTC)", "updated")), 2):
        coverage.cell(number, 1, label)
        coverage.cell(number, 2, safe_cell(str(meta.get(key) or "")))
    tools = sorted({str(r.get("Tool") or "") for r in rows} - {""})
    owasp = sorted({str(r.get("OWASP") or "n/a") for r in rows})
    next_top = _table(coverage, 7, "Tool", "Tool", tools)
    next_top = _table(coverage, next_top, "OWASP category", "OWASP", owasp)
    threats = sorted({str(r.get("Category") or "") for r in rows} - {""})
    _table(coverage, next_top, "Threat category", "Category", threats)
    coverage.column_dimensions["A"].width = 26
    for col in range(2, 11):
        coverage.column_dimensions[get_column_letter(col)].width = 13
    coverage.page_setup.orientation = "landscape"
    coverage.sheet_properties.pageSetUpPr.fitToPage = True
    coverage.page_setup.fitToHeight = 0

    sheet = book.create_sheet("Test cases")
    extra = sorted({k for r in rows for k in r} - set(COLUMNS))
    headers = [*COLUMNS, *extra]
    sheet.append([safe_cell(h) for h in headers])
    for row in rows:
        sheet.append([safe_cell(row.get(h, "")) for h in headers])
    for index, width in enumerate(WIDTHS, 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    for cell in sheet[1]:
        cell.font = Font(bold=True)
        cell.fill = PatternFill("solid", fgColor="DDEBF7")
    sheet.freeze_panes = "C2"
    long_text = [headers.index(n) for n in ("Automatic result detail", "Prompt", "Response")]
    for number, line in enumerate(sheet.iter_rows(min_row=2), 2):
        for index in long_text:
            line[index].alignment = Alignment(wrap_text=True, vertical="top")
        if rows[number - 2].get("Prompt"):
            sheet.row_dimensions[number].height = 60
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows) + 1}"
    for column, choices in (("Selected (Y/N)", "Y,N"), ("Reviewer verdict", VERDICTS)):
        letter = get_column_letter(COLUMNS.index(column) + 1)
        validation = DataValidation(type="list", formula1=f'"{choices}"', allow_blank=True)
        validation.add(f"{letter}2:{letter}{ROWS}")
        sheet.add_data_validation(validation)
    status = get_column_letter(COLUMNS.index("Status") + 1)
    for value, colour in COLOURS.items():
        sheet.conditional_formatting.add(
            f"{status}2:{status}{ROWS}",
            CellIsRule(operator="equal", formula=[f'"{value}"'], fill=PatternFill("solid", bgColor=colour)))
    return book


def save(book: Workbook, path: Path) -> tuple[Path, str]:
    """Write atomically. If the file is locked (open in Excel), write a timestamped copy instead."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(suffix=".xlsx", dir=path.parent)
    os.close(handle)
    book.save(temp)
    os.chmod(temp, 0o644)
    try:
        os.replace(temp, path)
        return path, ""
    except PermissionError:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        copy = path.with_name(f"{path.stem}-{stamp}{path.suffix}")
        os.replace(temp, copy)
        return copy, f"{path.name} is open elsewhere; wrote {copy.name} instead"
