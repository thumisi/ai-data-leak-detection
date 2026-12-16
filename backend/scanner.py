
"""Extract supported file contents and return counts without matched values."""

import csv
from collections import Counter
from io import BytesIO, StringIO
from itertools import islice
import re
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from pypdf import PdfReader
from pypdf.errors import PyPdfError

from .detection import Evidence, detect, table_text


MAX_BYTES = 1024 * 1024
MAX_OFFICE_BYTES = 8 * MAX_BYTES
MAX_TEXT_CHARS = 2 * MAX_BYTES
MAX_PDF_PAGES = 100
MAX_SHEET_CELLS = 250_000

MEDIA_TYPES = {
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "text/plain", "application/csv", "application/vnd.ms-excel"},
    ".pdf": {"application/pdf"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    ".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
}

SUPPORTED_FORMATS = "TXT, CSV, PDF, DOCX, and XLSX"

WORD_TAG = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
WORD_PART = re.compile(
    r"word/(?:document|header\d+|footer\d+|footnotes|endnotes)\.xml"
)


class UnreadableFile(ValueError):
    """The submitted file cannot be scanned within the supported limits."""


def joined_text(parts):
    chunks = []
    size = 0

    for part in parts:
        size += len(part) + 1

        if size > MAX_TEXT_CHARS:
            raise UnreadableFile("The file contains too much text to scan.")

        chunks.append(part)

    return "\n".join(chunks)


def extract_pdf(data):
    if not data.startswith(b"%PDF-"):
        raise UnreadableFile("This file is not a valid PDF.")

    with PdfReader(BytesIO(data), strict=True) as reader:
        if reader.is_encrypted:
            raise UnreadableFile("Remove the PDF password before scanning.")

        if len(reader.pages) > MAX_PDF_PAGES:
            raise UnreadableFile(
                f"PDF files can contain up to {MAX_PDF_PAGES} pages."
            )

        for page in reader.pages:
            contents = page.get_contents()

            if (
                contents is not None
                and len(contents.get_data()) > MAX_OFFICE_BYTES
            ):
                raise UnreadableFile("A PDF page is too complex to scan.")

            yield page.extract_text() or ""


def validate_office_archive(archive):
    entries = archive.infolist()

    if (
        len(entries) > 1024
        or sum(entry.file_size for entry in entries) > MAX_OFFICE_BYTES
    ):
        raise UnreadableFile(
            "The Office file is too large after decompression."
        )

    if any(entry.flag_bits & 1 for entry in entries):
        raise UnreadableFile(
            "Remove the Office file password before scanning."
        )

    if len({entry.filename for entry in entries}) != len(entries):
        raise UnreadableFile(
            "The Office file contains duplicate entries."
        )


def extract_word(archive):
    if "word/document.xml" not in archive.namelist():
        raise UnreadableFile(
            "Save this file as a Word .docx document."
        )

    for name in archive.namelist():
        if not WORD_PART.fullmatch(name):
            continue

        document = fromstring(
            archive.read(name),
            forbid_dtd=True
        )

        # Identify paragraphs inside tables to avoid duplicate extraction.
        table_paragraphs = {
            id(paragraph)
            for row in document.iter(WORD_TAG + "tr")
            for paragraph in row.iter(WORD_TAG + "p")
        }

        for element in document.iter():

            # Extract ordinary paragraphs only.
            if element.tag == WORD_TAG + "p":
                if id(element) in table_paragraphs:
                    continue

                paragraph_text = "".join(
                    node.text or "" if node.tag == WORD_TAG + "t" else " "
                    for node in element.iter()
                    if node.tag in {
                        WORD_TAG + "t",
                        WORD_TAG + "tab",
                        WORD_TAG + "br"
                    }
                )

                if paragraph_text.strip():
                    yield paragraph_text

            # Extract table rows separately.
            elif element.tag == WORD_TAG + "tr":
                row_cells = []

                for cell in element.findall(WORD_TAG + "tc"):
                    cell_text = []

                    for paragraph in cell.iter(WORD_TAG + "p"):
                        paragraph_content = "".join(
                            node.text or "" if node.tag == WORD_TAG + "t" else " "
                            for node in paragraph.iter()
                            if node.tag in {
                                WORD_TAG + "t",
                                WORD_TAG + "tab",
                                WORD_TAG + "br"
                            }
                        )

                        if paragraph_content.strip():
                            cell_text.append(paragraph_content)

                    row_cells.append(" ".join(cell_text))

                if any(cell.strip() for cell in row_cells):
                    yield " | ".join(row_cells)


def extract_excel(data, evidence):
    workbook = load_workbook(
        BytesIO(data),
        read_only=True,
        keep_links=False
    )

    cells = 0

    def bounded_rows(rows):
        nonlocal cells

        for row in rows:
            cells += max(1, len(row))

            if cells > MAX_SHEET_CELLS:
                raise UnreadableFile(
                    "The workbook contains too many cells to scan."
                )

            yield row

    try:
        for sheet in workbook.worksheets:
            sheet.reset_dimensions()

            # Read stored values without executing formulas.
            yield from table_text(
                bounded_rows(sheet.iter_rows(values_only=True)),
                evidence
            )

    finally:
        workbook.close()


def csv_delimiter(text: str) -> str:
    sample = text[:8192]

    try:
        return csv.Sniffer().sniff(
            sample,
            delimiters=',;\t'
        ).delimiter

    except csv.Error:
        # Title lines can make the sample irregular.
        # Pick the separator with the most rows of the same multi-column width.
        # Comma wins ties.
        scores = {}

        for delimiter in (',', ';', '\t'):
            rows = csv.reader(
                StringIO(sample, newline=''),
                delimiter=delimiter
            )

            widths = Counter(
                len(row)
                for row in islice(rows, 24)
                if len(row) > 1
            )

            scores[delimiter] = max(
                widths.values(),
                default=0
            )

        return max(scores, key=scores.get)


def extract_text(data: bytes, extension: str, evidence=None) -> str:
    if evidence is None:
        evidence = Evidence()

    try:
        if extension in {".txt", ".csv"}:
            decoded = data.decode("utf-8-sig")

            if "\x00" in decoded:
                raise UnreadableFile(
                    "Save the TXT or CSV file as UTF-8."
                )

            text = decoded

            if extension == ".csv":
                rows = csv.reader(
                    StringIO(decoded, newline=''),
                    delimiter=csv_delimiter(decoded),
                    strict=True
                )

                text = joined_text(
                    table_text(rows, evidence)
                )

        elif extension == ".pdf":
            text = joined_text(extract_pdf(data))

        elif extension in {".docx", ".xlsx"}:
            with ZipFile(BytesIO(data)) as archive:
                validate_office_archive(archive)

                parts = (
                    extract_word(archive)
                    if extension == ".docx"
                    else extract_excel(data, evidence)
                )

                text = joined_text(parts)

        else:
            raise UnreadableFile(
                f"Choose one of these formats: {SUPPORTED_FORMATS}."
            )

    except UnreadableFile:
        raise

    except UnicodeDecodeError:
        raise UnreadableFile(
            "Save the TXT or CSV file as UTF-8."
        ) from None

    except (
        csv.Error,
        BadZipFile,
        PyPdfError,
        InvalidFileException,
        ParseError,
        DefusedXmlException,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        OSError,
        RecursionError,
        RuntimeError,
        OverflowError
    ):
        raise UnreadableFile(
            "The file could not be read. Check its format and try another copy."
        ) from None

    if not text.strip():
        if extension == ".pdf":
            raise UnreadableFile(
                "This PDF has no extractable text. Scanned pages require OCR."
            )

        raise UnreadableFile(
            "This file has no readable text to scan."
        )

    return text


def scan_contents(data: bytes, extension: str) -> list[dict]:
    evidence = Evidence()

    return detect(
        extract_text(data, extension, evidence),
        evidence
    )
