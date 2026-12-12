"""Content rules and ephemeral evidence. Only counts leave the scanner."""
from dataclasses import dataclass, field
import json
import re
from urllib.parse import unquote

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException
from xml.etree.ElementTree import ParseError


EMAIL_ADDRESS = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
ASSIGNMENT = re.compile(
    r'''(?<![\w"'\\-])(?P<key>"(?:\\.|[^"\\\r\n])*"|'[^'\r\n]*'|'''
    r"[A-Za-z][A-Za-z0-9_-]*(?:[ \t]+(?:key|secret|token))?)"
    r"[ \t]*[:=][ \t]*"
    # A value may continue on another line only when explicitly quoted.
    r'''(?P<value>\r?\n[ \t]*"(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"|'''
    r'''\{\{[^{}\r\n]+\}\}|\$\{[^{}\r\n]+\}|'[^'\r\n]*'|[^\r\n,;{}\[\]"']+)''', re.I,
)
PROSE_PASSWORD = re.compile(
    r"\b(?P<key>password|passwd|api key|access token|client secret)[ \t]+is[ \t]+"
    r"(?P<value>[^\r\n]+)", re.I,
)
BEARER = re.compile(r"\bAuthorization[ \t]*:[ \t]*Bearer[ \t]+([^\s\"',;]+)", re.I)
CONNECTION_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@[^\s/]+", re.I,
)
REFERENCE = re.compile(r"(?:\$\{[^{}\r\n]+\}|\{\{[^{}\r\n]+\}\})")
MASK = re.compile(r"(?:\*{3,}|x{4,})", re.I)
INSTRUCTION = re.compile(
    r"^(?:never|omit|choose|enter|insert|replace|reset|do not|don't|please)\s+", re.I,
)
PLACEHOLDERS = {
    'replace me', 'change me', 'redacted',
    'your password', 'your passwd', 'your api key', 'your secret', 'your token',
    'your password here', 'your api key here', 'your secret here', 'your token here',
    'insert password here', 'insert api key here', 'insert secret here', 'insert token here',
}
NAME_COLUMNS = {'name', 'full name', 'customer', 'customer name', 'employee', 'employee name'}
PHONE_COLUMNS = {'phone', 'phone number', 'mobile', 'mobile number', 'telephone'}
ADDRESS_COLUMNS = {'address', 'delivery address', 'street address', 'shipping address'}
SALARY_COLUMNS = {'salary', 'monthly salary', 'net salary', 'net pay', 'wages'}
BANK_COLUMNS = {'bank account', 'account number', 'bank account number'}


@dataclass
class Evidence:
    secrets: set[str] = field(default_factory=set)
    delivery_records: set[tuple] = field(default_factory=set)
    payroll_records: set[tuple] = field(default_factory=set)


def normalized_key(value):
    return ' '.join(re.findall(r'[a-z0-9]+', str(value).casefold()))


def credential_kind(key):
    key = normalized_key(key)
    # Explicit public/publishable API fields are treated as public identifiers.
    if re.fullmatch(r'(?:public|publishable) (?:api )?(?:key|token)', key):
        return None
    if re.search(r'(?:^| )(?:password|passwd|api key|apikey|client secret|clientsecret|'
                 r'access token|accesstoken|auth token|authtoken|secret key)$', key):
        return 'credential'
    if key in {'secret', 'token'}:
        return 'ambiguous'
    if key.endswith((' secret', ' token')):
        return 'credential'
    return None


def decode_quoted(value):
    if value.startswith('"') and value.endswith('"'):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    return value


def add_secret(evidence, key, value, *, literal=False):
    kind = credential_kind(key)
    if kind is None or value is None:
        return
    raw = str(value).strip()
    quoted = len(raw) >= 2 and raw[0] in {'"', "'"} and raw[-1] == raw[0]
    if not (literal or quoted) and raw.casefold() in {'null', 'none', 'true', 'false'}:
        return
    value = decode_quoted(raw).strip()
    if not value or REFERENCE.fullmatch(value) or MASK.fullmatch(value):
        return
    angle_wrapped = value.startswith('<') and value.endswith('>')
    placeholder_text = value[1:-1] if angle_wrapped else value
    placeholder = re.sub(r'[_ \t-]+', ' ', placeholder_text.strip()).casefold()
    if placeholder in PLACEHOLDERS:
        return
    if angle_wrapped and placeholder in {
        'password', 'passwd', 'api key', 'secret', 'token', 'insert here',
    }:
        return
    if not (literal or quoted) and INSTRUCTION.match(value):
        return
    # Bare "token" and "secret" have ordinary meanings. Require a value
    # with credential-like punctuation/digits for these ambiguous labels.
    if kind == 'ambiguous' and value.isalpha():
        return
    evidence.secrets.add(value)


def inspect_text(text, evidence):
    for match in ASSIGNMENT.finditer(text):
        add_secret(evidence, decode_quoted(match['key']), match['value'])
    for match in PROSE_PASSWORD.finditer(text):
        add_secret(evidence, match['key'], match['value'].rstrip('.'))
    for match in BEARER.finditer(text):
        add_secret(evidence, 'access token', match[1])
    for match in CONNECTION_PASSWORD.finditer(text):
        add_secret(evidence, 'password', unquote(match[1]), literal=True)
    if text.lstrip().startswith('<'):
        try:
            document = fromstring(text, forbid_dtd=True)
        except (ParseError, DefusedXmlException, ValueError):
            return
        for element in document.iter():
            if len(element) == 0:
                add_secret(evidence, element.tag.rpartition('}')[2], element.text, literal=True)


def column_value(headers, values, names):
    return next((values[index].strip() for index, header in enumerate(headers)
                 if header in names and index < len(values)), '')


def inspect_record(headers, values, evidence):
    name = column_value(headers, values, NAME_COLUMNS)
    phone = column_value(headers, values, PHONE_COLUMNS)
    address = column_value(headers, values, ADDRESS_COLUMNS)
    digits = re.sub(r'[^0-9]', '', phone)
    if name and 7 <= len(digits) <= 15 and any(char.isalpha() for char in address):
        evidence.delivery_records.add((name.casefold(), digits, address.casefold()))
    salary = column_value(headers, values, SALARY_COLUMNS)
    bank = column_value(headers, values, BANK_COLUMNS)
    if name and re.fullmatch(r'[0-9]+(?:\.[0-9]{1,2})?', salary.replace(',', '')) and re.fullmatch(r'[0-9 -]{8,34}', bank):
        evidence.payroll_records.add((name.casefold(), salary, bank))


def table_text(rows, evidence):
    headers = None
    for row in rows:
        values = [str(value) if value is not None else '' for value in row]
        if not any(value.strip() for value in values):
            continue
        if headers is None:
            headers = [normalized_key(value) for value in values]
        else:
            for header, value in zip(headers, values):
                add_secret(evidence, header, value, literal=True)
            inspect_record(headers, values, evidence)
        # Also accept headerless key/value exports and Setting,Value tables.
        if len(values) == 2:
            add_secret(evidence, values[0], values[1], literal=True)
        yield from (value for value in values if value)


def detect(text, evidence=None):
    if evidence is None:
        evidence = Evidence()
    inspect_text(text, evidence)
    # The user:password@host part of a connection URL is not a contact address.
    contact_text = CONNECTION_PASSWORD.sub('', text)
    addresses = {match.group().casefold() for match in EMAIL_ADDRESS.finditer(contact_text)}
    counts = {
        'distinct_email_address': len(addresses),
        'possible_secret': len(evidence.secrets),
        'personal_delivery_records': len(evidence.delivery_records),
        'payroll_bank_records': len(evidence.payroll_records),
    }
    return [{'category': category, 'count': count} for category, count in counts.items() if count]
