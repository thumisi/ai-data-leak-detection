"""Labelled fictional regression cases, not a production accuracy benchmark."""
from io import BytesIO
from pathlib import Path
import sys
from xml.sax.saxutils import escape
from zipfile import ZipFile

import pytest
from openpyxl import Workbook
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend import risk, scanner


@pytest.mark.parametrize('text', [
    'password = fictional-example',
    '{"password": "fictional-example"}',
    "{'password': 'fictional-example'}",
    '{"api_key":"fictional-example"}',
    'API_KEY=fictional-example',
    'DB_PASSWORD=fictional-example',
    'client_secret: fictional-example',
    'access_token = fictional-example',
    'password: "a long fictional passphrase"',
    '"password":\n"fictional-example"',
    r'password = "fictional\"example"',
    'password = "example-is-part-of-this-password"',
    'password = null-but-this-is-a-value',
])
def test_credential_assignments_block(text):
    assessment = risk.assess(scanner.detect(text))
    assert assessment['score'] == 60
    assert risk.TRANSFER_ACTIONS[assessment['level']] == 'block'


@pytest.mark.parametrize('text', [
    'Team meeting on Monday',
    'Reset your password through the settings page.',
    'password = <your-password>',
    'password = "<your password>"',
    '{"api_key":"YOUR_API_KEY"}',
    'password = ${DB_PASSWORD}',
    'secret = {{ SECRET_VALUE }}',
    'password = REDACTED',
    'password = ********',
    'api_key = xxxxxxxx',
    'password = ""',
    'password = null',
    'password = None',
    'password = false',
])
def test_harmless_text_and_explicit_placeholders_are_clear(text):
    assert scanner.detect(text) == []


def test_placeholder_does_not_hide_another_credential():
    findings = scanner.detect('password = <your-password>\napi_key = fictional-active-value')
    assert findings == [{'category': 'possible_secret', 'count': 1}]


def test_duplicate_credentials_and_emails_do_not_inflate_risk():
    findings = scanner.detect(('password = fictional-value\nPerson@EXAMPLE.com person@example.com\n') * 20)
    assert findings == [
        {'category': 'distinct_email_address', 'count': 1},
        {'category': 'possible_secret', 'count': 1},
    ]
    assert risk.assess(findings)['score'] == 65


@pytest.mark.parametrize('count,score,action', [
    (1, 5, 'allow'), (4, 20, 'allow'), (5, 40, 'warn'),
    (99, 40, 'warn'), (100, 60, 'block'), (1000, 60, 'block'),
])
def test_distinct_address_thresholds(count, score, action):
    text = '\n'.join(f'person{i}@example.com' for i in range(count))
    result = risk.assess(scanner.detect(text))
    assert result['score'] == score
    assert risk.TRANSFER_ACTIONS[result['level']] == action


def document_bytes(text, extension):
    """Build small real documents to exercise each content extractor."""
    if extension in ('.txt', '.csv'):
        return text.encode()
    output = BytesIO()
    if extension == '.docx':
        with ZipFile(output, 'w') as archive:
            archive.writestr('word/document.xml',
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:r><w:t>' + escape(text) +
                '</w:t></w:r></w:p></w:body></w:document>')
    elif extension == '.xlsx':
        workbook = Workbook()
        for line in text.splitlines():
            workbook.active.append([line])
        workbook.save(output)
        workbook.close()
    else:
        writer = PdfWriter()
        page = writer.add_blank_page(width=612, height=792)
        font = DictionaryObject({
            NameObject('/Type'): NameObject('/Font'),
            NameObject('/Subtype'): NameObject('/Type1'),
            NameObject('/BaseFont'): NameObject('/Helvetica'),
        })
        page[NameObject('/Resources')] = DictionaryObject({
            NameObject('/Font'): DictionaryObject({NameObject('/F1'): writer._add_object(font)}),
        })
        literal = text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)').replace('\n', ' ')
        stream = DecodedStreamObject()
        stream.set_data(f'BT /F1 10 Tf 20 700 Td ({literal}) Tj ET'.encode())
        page[NameObject('/Contents')] = writer._add_object(stream)
        writer.write(output)
    return output.getvalue()


@pytest.mark.parametrize('extension', ['.txt', '.csv', '.docx', '.xlsx', '.pdf'])
@pytest.mark.parametrize('text,score', [
    ('password = fictional-example', 60),
    ('password = <your-password>', 0),
    ('Customer,Address\n' + '\n'.join(f'Person {i},person{i}@example.com' for i in range(5)), 40),
])
def test_same_content_has_same_policy_across_formats(extension, text, score):
    result = risk.assess(scanner.scan_contents(document_bytes(text, extension), extension))
    assert result['score'] == score


def test_findings_contain_only_counts_and_categories():
    findings = scanner.detect('api_key = fictional-private-value\nperson@example.com')
    assert all(set(item) == {'category', 'count'} for item in findings)
    assert 'fictional-private-value' not in str(findings)
    assert 'person@example.com' not in str(findings)
