"""Frozen evaluation cases plus variations that guard against narrow fixes."""
from base64 import b64encode
import csv
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys

from openpyxl import Workbook
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend import risk, scanner

FIXTURES = Path(__file__).parent / 'fixtures' / 'detection-evaluation'
CASES = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))['cases']


@pytest.mark.parametrize('case', CASES, ids=[case['filename'] for case in CASES])
def test_frozen_evaluation(case):
    path = FIXTURES / case['filename']
    contents = path.read_bytes()
    assert hashlib.sha256(contents).hexdigest() == case['sha256']
    assessment = risk.assess(scanner.scan_contents(contents, path.suffix))
    assert risk.TRANSFER_ACTIONS[assessment['level']] == case['expected']


@pytest.mark.parametrize('text', [
    '{"outer":{"inner":{"password":"Cedar-74!"}}}',
    '{"accounts":[{"password":"Cedar-74!"}]}',
    '{"credentials": {"api_key": "Cedar-74!"}, "enabled": true}',
    r'{"api\u005fkey":"Cedar-74!"}',
    'password = "CHANGE_ME!"',
    'password = "<Cedar74!>"',
    'password = "never include this phrase"',
    'password = q',
    'public_password = Cedar-74!',
    'Authorization: bearer Cedar-74!',
    'postgresql://employee:Cedar%2D74%21@db.example.invalid/inventory',
    '<settings xmlns="urn:settings"><password>Cedar-74!</password></settings>',
])
def test_credential_variations_are_not_suppressed(text):
    assert risk.assess(scanner.detect(text))['score'] >= 60


@pytest.mark.parametrize('text', [
    'password =\nregion = south',
    'password =   \r\nregion = south',
    'password:\nservice: dispatch',
    '{"password": null, "other": {"region": "south"}}',
    'api_key = <your-api-key>',
    'secret = {{ SECRET_VALUE }}',
    '{"token":"identifier"}',
    'password: please enter your password here',
    '<!DOCTYPE test [<!ENTITY x SYSTEM "file:///etc/passwd">]><test>&x;</test>',
])
def test_safe_and_untrusted_text_variations(text):
    assert scanner.detect(text) == []


def test_empty_field_does_not_consume_next_credential():
    assert scanner.detect('password =\napi_key = Cedar-74!') == [
        {'category': 'possible_secret', 'count': 1},
    ]


def test_same_credential_in_several_syntaxes_counts_once():
    text = ('password = Cedar-74!\nAuthorization: Bearer Cedar-74!\n'
            'postgresql://staff:Cedar%2D74%21@db.example.invalid/store')
    assert scanner.detect(text) == [{'category': 'possible_secret', 'count': 1}]


@pytest.mark.parametrize('text', [
    '{"service":{"primaryDBPassword":"Birch-79!"}}',
    '{"headers":{"authorization":"bearer Birch-79!"}}',
    'Driver={Example SQL};UID=reader;PWD={Birch;79!};Database=Warehouse',
    'Authorization: Basic ' + b64encode(b'operator:Birch-79!').decode('ascii'),
    'Support ticket\n<credentials><password>Birch-79!</password></credentials>\nEnd of details',
])
def test_structured_credentials_return_block(text):
    assessment = risk.assess(scanner.detect(text))
    assert risk.TRANSFER_ACTIONS[assessment['level']] == 'block'


@pytest.mark.parametrize('text', [
    'DB_PASSWORD=$INVENTORY_PASSWORD',
    'Password is required to access the workspace.',
    'password = # supplied by the vault',
    'password: string',
    '<help><password>Enter the password supplied by your administrator</password></help>',
    'Authorization: Basic @@invalid@@',
    'PWD=/home/warehouse',
    'token = punctuation',
])
def test_documentation_and_empty_credentials_do_not_raise_alerts(text):
    assert scanner.detect(text) == []


def test_ambiguous_token_warns_without_counting_it_twice_as_a_password():
    token = 'silverdrawerapptoken'
    assert risk.assess(scanner.detect(f'token = {token}'))['score'] == 40
    assert scanner.detect(f'token = {token}\npassword = {token}') == [
        {'category': 'possible_secret', 'count': 1},
    ]


def test_title_row_and_semicolon_delimiter_keep_delivery_fields_together():
    data = (b'Pending customer deliveries\r\nFirst name;Last name;Phone;Shipping address\r\n'
            b'Sample;Buyer;0000000050;"12 Sample Lane, Floor 3"\r\n')
    assert scanner.scan_contents(data, '.csv') == [{'category': 'personal_delivery_records', 'count': 1}]


@pytest.mark.parametrize('extension', ['.csv', '.xlsx'])
@pytest.mark.parametrize('rows,expected', [
    ([['Login', 'Password'], ['staff', 'Desk-82!']], 'block'),
    ([['Operations export'], [], ['Login', 'Password'], ['staff', 'Desk-82!']], 'block'),
    ([['Key', 'Value'], ['client_secret', 'Desk-82!']], 'block'),
    ([['Login', 'Password'], ['staff', '']], 'allow'),
    ([['Login', 'Password'], ['staff', '<your-password>']], 'allow'),
    ([['Customer name', 'Mobile number', 'Shipping address'], ['Sample Customer', '0000000000', '12 Sample Road']], 'warn'),
    ([['Customer name', 'Mobile number', 'Shipping address']], 'allow'),
    ([['Customer name', 'Mobile number', 'Shipping address'], ['Sample Customer', '', '']], 'allow'),
    ([['Employee name', 'Net pay', 'Account number'], ['Sample Employee', '35,000', '000000001234']], 'block'),
    ([['Monthly register'], ['Employee name', 'Net pay', 'Account number'], ['Sample Employee', 'INR 35,000', '000000001234']], 'block'),
    ([['Employee name', 'Net pay', 'Account number'], ['Sample Employee', '', '']], 'allow'),
    ([['Product', 'Price', 'Quantity'], ['Desk', '35000', '2']], 'allow'),
])
def test_table_context_and_empty_rows(extension, rows, expected):
    if extension == '.xlsx':
        workbook = Workbook()
        for row in rows:
            workbook.active.append(row)
        output = BytesIO()
        workbook.save(output)
        workbook.close()
        data = output.getvalue()
    else:
        output = StringIO(newline='')
        csv.writer(output).writerows(rows)
        data = output.getvalue().encode()
    findings = scanner.scan_contents(data, extension)
    assert risk.TRANSFER_ACTIONS[risk.assess(findings)['level']] == expected
    assert all(set(item) == {'category', 'count'} for item in findings)
