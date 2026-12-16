"""Content rules and ephemeral evidence. Only counts leave the scanner."""
from base64 import b64decode
from binascii import Error as Base64Error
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
    r"[ \t]*(?P<separator>[:=])[ \t]*"
    # A value may continue on another line only when explicitly quoted.
    r'''(?P<value>\r?\n[ \t]*"(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"|'''
    r'''\{\{[^{}\r\n]+\}\}|\$\{[^{}\r\n]+\}|'[^'\r\n]*'|[^\r\n,;{}\[\]"']+)''', re.I,
)
PROSE_PASSWORD = re.compile(
    r"\b(?P<key>password|passwd|api key|access token|client secret)[ \t]+is[ \t]+"
    r"(?P<value>[^\r\n]+)", re.I,
)
AUTH_HEADER = re.compile(r"\bAuthorization[ \t]*:[ \t]*((?:Bearer|Basic)[ \t]+[^\s\"',;]+)", re.I)
AUTH_VALUE = re.compile(r"(Bearer|Basic)[ \t]+([^\s\"',;]+)", re.I)
ODBC_FIELD = re.compile(r"(?:^|[;=])[ \t]*(?:driver|server|data source|uid|user id)[ \t]*=", re.I)
ODBC_PASSWORD = re.compile(r"(?:^|;)[ \t]*(?:pwd|password)[ \t]*=[ \t]*(\{(?:[^}]|}})*\}|[^;\r\n]+)", re.I)
XML_LEAF = re.compile(r"<(?P<tag>[A-Za-z_][\w.-]*)(?:\s[^<>]*)?>[^<>]*</(?P=tag)\s*>")
CONNECTION_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@[^\s/]+", re.I,
)
REFERENCE = re.compile(r"(?:\$\{[^{}\r\n]+\}|\{\{[^{}\r\n]+\}\}|\$[A-Za-z_][A-Za-z0-9_]*)")
MASK = re.compile(r"(?:\*{3,}|x{4,})", re.I)
INSTRUCTION = re.compile(
    r"^(?:(?:never|omit|choose|enter|insert|replace|reset|do not|don't|please)\s+|"
    r"(?:required|optional)\s+(?:when|to|for|if)\b|"
    r"(?:set|provided|chosen|generated|managed|stored)\s+(?:by|in|when|during)\b|"
    r"(?:a|the)\s+(?:value|credential|password|secret|token)\s+(?:provided|supplied|set|generated|used)\b)", re.I,
)
TYPE_NAMES = {'string', 'integer', 'boolean', 'number', 'object', 'array'}
PLACEHOLDERS = {
    'replace me', 'change me', 'redacted',
    'your password', 'your passwd', 'your api key', 'your secret', 'your token',
    'your password here', 'your api key here', 'your secret here', 'your token here',
    'insert password here', 'insert api key here', 'insert secret here', 'insert token here',
}
NAME_COLUMNS = {'name', 'full name', 'customer', 'customer name', 'employee', 'employee name'}
FIRST_NAME_COLUMNS = {'first name', 'given name'}
LAST_NAME_COLUMNS = {'last name', 'surname', 'family name'}
PHONE_COLUMNS = {'phone', 'phone number', 'mobile', 'mobile number', 'telephone'}
ADDRESS_COLUMNS = {'address', 'delivery address', 'street address', 'shipping address'}
SALARY_COLUMNS = {'salary', 'monthly salary', 'net salary', 'net pay', 'wages'}
BANK_COLUMNS = {'bank account', 'account number', 'bank account number'}
ACCOUNT_COLUMNS = {'user', 'username', 'login', 'account', 'email', 'service', 'system'}
AMOUNT = re.compile(r"(?:[₹$€£]|INR|USD|EUR|GBP)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(?:INR|USD|EUR|GBP)?", re.I)
# Match a whole run so a substring of a longer identifier cannot pass Luhn.
CARD_NUMBER = re.compile(r'(?<!\w)(?<![0-9][ -])[0-9](?:[ -]?[0-9])*+(?!\w)')
CONFIDENTIAL_MARKING = re.compile(
    r'^[ \t]*(?:classification[ \t]*:[ \t]*)?'
    r'(?:(?:company[ \t]+)?confidential|internal[ \t]+use[ \t]+only|'
    r'(?:company|trade)[ \t]+secret|proprietary[ \t]+information|'
    r'restricted[ \t]+document|classified[ \t]+company[ \t]+data)'
    r'(?=[ \t]*\r?$|[ \t]*:|[.!](?:[ \t]|\r?$)|[ \t]+-[ \t]+)',
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class Evidence:
    secrets: set[str] = field(default_factory=set)
    uncertain_secrets: set[str] = field(default_factory=set)
    delivery_records: set[tuple] = field(default_factory=set)
    payroll_records: set[tuple] = field(default_factory=set)


def normalized_key(value):
    spaced = re.sub(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', ' ', str(value))
    return ' '.join(re.findall(r'[a-z0-9]+', spaced.casefold()))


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


def add_secret(evidence, key, value, *, literal=False, declaration=False):
    kind = credential_kind(key)
    if kind is None or value is None:
        return
    raw = str(value).strip()
    if not literal and (raw == '#' or raw.startswith(('# ', '#\t'))):
        return
    if declaration and raw.casefold() in TYPE_NAMES:
        return
    quoted = len(raw) >= 2 and raw[0] in {'"', "'"} and raw[-1] == raw[0]
    if not (literal or quoted) and raw.casefold() in {'null', 'none', 'true', 'false'}:
        return
    value = raw if literal else decode_quoted(raw).strip()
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
    # Long alphabetic values under a generic label may be credentials, but
    # have less evidence than a password field or explicit auth header.
    if kind == 'ambiguous' and value.isalpha():
        if len(value) >= 16:
            evidence.uncertain_secrets.add(value)
        return
    evidence.secrets.add(value)


def inspect_authorization(value, evidence):
    match = AUTH_VALUE.fullmatch(value.strip())
    if not match:
        return
    scheme, credential = match.groups()
    if scheme.casefold() == 'bearer':
        add_secret(evidence, 'access token', credential)
        return
    try:
        decoded = b64decode(credential, validate=True).decode('utf-8')
    except (Base64Error, UnicodeError):
        return
    user, _, password = decoded.partition(':')
    if user and password:
        add_secret(evidence, 'password', password, literal=True)


def inspect_json(text, evidence):
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return False
    pending = [document]
    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, (dict, list)):
                    pending.append(value)
                elif isinstance(value, str) and normalized_key(key) == 'authorization':
                    inspect_authorization(value, evidence)
                elif isinstance(value, str) or type(value) is int:
                    add_secret(evidence, key, value, literal=True)
    return True


def inspect_xml(text, evidence):
    try:
        document = fromstring(text, forbid_dtd=True)
    except (ParseError, DefusedXmlException, ValueError):
        return False
    for element in document.iter():
        for key, value in element.attrib.items():
            add_secret(evidence, key.rpartition('}')[2], value, literal=True)
        if len(element) == 0 and element.text:
            if not INSTRUCTION.match(element.text.strip()):
                add_secret(evidence, element.tag.rpartition('}')[2], element.text, literal=True)
    return True


def inspect_text(text, evidence):
    start = text.lstrip()
    structured = (start.startswith(('{', '[')) and inspect_json(text, evidence)
                  or start.startswith('<') and inspect_xml(text, evidence))
    if not structured:
        for match in ASSIGNMENT.finditer(text):
            add_secret(evidence, decode_quoted(match['key']), match['value'], declaration=match['separator'] == ':')
        if '<!DOCTYPE' not in text.upper():
            for match in XML_LEAF.finditer(text):
                inspect_xml(match[0], evidence)
    for match in PROSE_PASSWORD.finditer(text):
        add_secret(evidence, match['key'], match['value'].rstrip('.'))
    for match in AUTH_HEADER.finditer(text):
        inspect_authorization(match[1], evidence)
    for line in text.splitlines():
        if ';' in line and ODBC_FIELD.search(line):
            for match in ODBC_PASSWORD.finditer(line):
                password = match[1].strip()
                if password.startswith('{') and password.endswith('}'):
                    password = password[1:-1].replace('}}', '}')
                add_secret(evidence, 'password', password, literal=True)
    for match in CONNECTION_PASSWORD.finditer(text):
        add_secret(evidence, 'password', unquote(match[1]), literal=True)


def column_value(headers, values, names):
    return next((values[index].strip() for index, header in enumerate(headers)
                 if header in names and index < len(values)), '')


def inspect_record(headers, values, evidence):
    name = column_value(headers, values, NAME_COLUMNS)
    if not name:
        first = column_value(headers, values, FIRST_NAME_COLUMNS)
        last = column_value(headers, values, LAST_NAME_COLUMNS)
        if first and last:
            name = f'{first} {last}'
    phone = column_value(headers, values, PHONE_COLUMNS)
    address = column_value(headers, values, ADDRESS_COLUMNS)
    digits = re.sub(r'[^0-9]', '', phone)
    if name and 7 <= len(digits) <= 15 and any(char.isalpha() for char in address):
        evidence.delivery_records.add((name.casefold(), digits, address.casefold()))
    salary = column_value(headers, values, SALARY_COLUMNS)
    bank = column_value(headers, values, BANK_COLUMNS)
    amount = AMOUNT.fullmatch(salary)
    if name and amount and bank and re.fullmatch(r'[0-9]{8,34}', re.sub(r'[ -]', '', bank)):
        evidence.payroll_records.add((name.casefold(), amount[1].replace(',', ''), bank))


def is_sensitive_header(columns):
    if len(columns) < 2:
        return False
    fields = set(columns)
    if any(credential_kind(column) for column in columns):
        return len(columns) > 2 or not credential_kind(columns[0]) or columns[1] in ACCOUNT_COLUMNS
    named = bool(fields & NAME_COLUMNS or (fields & FIRST_NAME_COLUMNS and fields & LAST_NAME_COLUMNS))
    return named and bool((fields & PHONE_COLUMNS and fields & ADDRESS_COLUMNS)
                          or (fields & SALARY_COLUMNS and fields & BANK_COLUMNS))


def table_text(rows, evidence):
    headers = None
    for row in rows:
        values = [str(value) if value is not None else '' for value in row]
        if not any(value.strip() for value in values):
            continue
        columns = [normalized_key(value) for value in values]
        if columns == headers or (headers is None and is_sensitive_header(columns)):
            headers = columns
            yield from (value for value in values if value)
            continue
        if headers is not None:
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
    card_numbers = set()
    for match in CARD_NUMBER.finditer(text):
        # A 19-digit card has at most 18 separators.
        if match.end() - match.start() > 37:
            continue
        digits = match.group().replace(' ', '').replace('-', '')
        if is_valid_card_number(digits):
            card_numbers.add(digits)

    counts = {
        'distinct_email_address': len(addresses),
        'possible_secret': len(evidence.secrets),
        'uncertain_secret': len(evidence.uncertain_secrets - evidence.secrets),
        'personal_delivery_records': len(evidence.delivery_records),
        'payroll_bank_records': len(evidence.payroll_records),
        'credit_debit_card': len(card_numbers),
        'company_confidential_information': int(bool(CONFIDENTIAL_MARKING.search(text))),
    }
    return [{'category': category, 'count': count} for category, count in counts.items() if count]
# =========================================================
# CREDIT/DEBIT CARD VALIDATION USING LUHN CHECKSUM
# =========================================================


def is_valid_card_number(digits):
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False

    total = 0
    for index, digit in enumerate(reversed(digits)):
        number = int(digit)
        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


# =========================================================
# ADDITIONAL SENSITIVE DATA DETECTION
# =========================================================

def detect_additional_sensitive_data(text):
    """Return counts for additional sensitive-data categories.

    CHANGED: Use the existing CONFIDENTIAL_MARKING regex. The previous
    version referenced CONFIDENTIAL_KEYWORDS, which was never defined.
    Card numbers are normalized before Luhn validation so spaces and
    hyphens are handled consistently with detect().
    """
    card_numbers = set()
    for match in CARD_NUMBER.finditer(text):
        raw_number = match.group(0)
        if match.end() - match.start() > 37:
            continue
        digits = raw_number.replace(' ', '').replace('-', '')
        if is_valid_card_number(digits):
            card_numbers.add(digits)

    confidential_matches = {
        match.group(0).casefold()
        for match in CONFIDENTIAL_MARKING.finditer(text)
    }

    return {
        'credit_debit_card': len(card_numbers),
        'company_confidential_information': len(confidential_matches),
    }
