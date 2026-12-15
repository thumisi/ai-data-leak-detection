"""Account integration tests use a disposable SQLite database, never project account data."""
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from fastapi.testclient import TestClient
from jose import jwt
from openpyxl import Workbook
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend import main, auth, models
from backend.database import Base


@pytest.fixture
def client(tmp_path, monkeypatch):
    engine = create_engine('sqlite:///' + (tmp_path / 'test.db').as_posix(), connect_args={'check_same_thread': False})
    sessions = sessionmaker(bind=engine)
    monkeypatch.setattr(main, 'engine', engine)
    def get_test_db():
        with sessions() as db:
            yield db
    main.app.dependency_overrides[main.get_db] = get_test_db
    with TestClient(main.app) as test_client:
        test_client.test_sessions = sessions
        yield test_client
    main.app.dependency_overrides.clear()
    engine.dispose()


ACCOUNT = {'username': 'student1', 'email': 'student1@example.com', 'password': 'FictionalDemo!123'}


def token_for(client, account=ACCOUNT):
    assert client.post('/api/register', json=account).status_code == 201
    result = client.post('/api/login', json={'username': account['username'], 'password': account['password']})
    assert result.status_code == 200
    return result.json()['access_token']


def test_registration_hashes_password_and_returns_no_hash(client):
    response = client.post('/api/register', json={**ACCOUNT, 'role': 'admin'})
    assert response.status_code == 201
    assert set(response.json()) == {'message'}
    with client.test_sessions() as db:
        user = db.query(models.User).first()
        assert user.role == 'employee'
        assert user.password != ACCOUNT['password']
        assert auth.verify_password(ACCOUNT['password'], user.password)


def test_duplicate_username_and_case_normalized_email(client):
    created = client.post('/api/register', json=ACCOUNT)
    assert created.status_code == 201
    for duplicate in (
        {**ACCOUNT, 'email': 'other@example.com'},
        {**ACCOUNT, 'username': 'other', 'email': 'STUDENT1@example.com'},
    ):
        response = client.post('/api/register', json=duplicate)
        assert response.status_code == created.status_code
        assert response.json() == created.json()
    with client.test_sessions() as db:
        assert db.query(models.User).count() == 1


@pytest.mark.parametrize('patch', [{'password':'weak'}, {'email':'invalid'}, {'username':'bad username'}, {'password':'A1!'+'x'*70}, {'password':'Aa1!'+chr(0x00e9)*35}])
def test_invalid_registration(client, patch):
    assert client.post('/api/register', json={**ACCOUNT, **patch}).status_code == 422


def test_login_then_verified_profile(client):
    token = token_for(client)
    result = client.get('/api/me', headers={'Authorization':'Bearer '+token})
    assert result.status_code == 200
    assert result.json()['username'] == 'student1'
    assert result.json()['role'] == 'employee'
    assert 'password' not in result.json()


def test_wrong_password_and_unknown_user(client):
    client.post('/api/register', json=ACCOUNT)
    for username in ['student1', 'unknown']:
        response = client.post('/api/login', json={'username':username, 'password':'WrongDemo!123'})
        assert response.status_code == 401
        assert response.json()['detail'] == 'Invalid username or password'


@pytest.mark.parametrize('header', [None, 'Bearer invalid', 'Basic invalid'])
def test_missing_or_invalid_token(client, header):
    assert client.get('/api/me', headers={'Authorization':header} if header else {}).status_code == 401


def test_expired_forged_missing_subject_and_deleted_account_tokens(client):
    token_for(client)
    for payload, secret in [({'sub':'1','exp':datetime.now(timezone.utc)-timedelta(seconds=1)},auth.SECRET_KEY), ({'sub':'1','exp':datetime.now(timezone.utc)+timedelta(minutes=5)},'different-secret'), ({'exp':datetime.now(timezone.utc)+timedelta(minutes=5)},auth.SECRET_KEY), ({'sub':'999','exp':datetime.now(timezone.utc)+timedelta(minutes=5)},auth.SECRET_KEY)]:
        token=jwt.encode(payload,secret,algorithm=auth.ALGORITHM)
        assert client.get('/api/me',headers={'Authorization':'Bearer '+token}).status_code == 401


def test_profile_role_comes_from_database_not_claim(client):
    token_for(client)
    token=auth.create_access_token({'sub':'1','role':'admin'})
    assert client.get('/api/me',headers={'Authorization':'Bearer '+token}).json()['role']=='employee'


def test_health_and_frontend_are_served_together(client):
    assert client.get('/health').json()=={'status':'healthy'}
    homepage = client.get('/', follow_redirects=False)
    assert homepage.status_code == 307
    assert homepage.headers['location'] == '/frontend/login.html'
    response=client.get('/app')
    assert response.status_code==200
    assert 'data-page="login"' in response.text
    assert 'demo-state.js' not in response.text
    assert client.get('/frontend/css/js/demo-state.js').status_code == 404
    assert 'data-page="overview"' in client.get('/frontend/employee.html').text
    assert 'data-page="transfer"' in client.get('/frontend/blocked.html').text
    assert 'data-page="admin"' in client.get('/frontend/admin.html').text
    assert 'data-page="admin-login"' in client.get('/admin/login').text


def test_cors_is_limited_to_local_development_origins(client):
    headers={'Origin':'http://127.0.0.1:5500','Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'content-type'}
    allowed=client.options('/api/login',headers=headers)
    assert allowed.headers['access-control-allow-origin']=='http://127.0.0.1:5500'
    headers['Origin']='https://untrusted.example'
    assert 'access-control-allow-origin' not in client.options('/api/login',headers=headers).headers


PUBLIC_API = {
    ('GET', '/api/config'), ('POST', '/api/register'), ('POST', '/api/login'),
    ('POST', '/api/auth/signup'), ('POST', '/api/auth/signin'), ('POST', '/api/admin/login'),
}


def test_separate_admin_login_uses_database_role(client):
    account = {**ACCOUNT, 'username': 'reviewer', 'email': 'reviewer@example.com'}
    assert client.post('/api/register', json=account).status_code == 201
    login = {'username': account['username'], 'password': account['password']}
    denied = client.post('/api/admin/login', json={**login, 'role': 'admin'})
    assert denied.status_code == 403
    assert 'access_token' not in denied.json()
    assert client.post('/api/login', json=login).status_code == 200

    with client.test_sessions.begin() as db:
        db.query(models.User).filter_by(username=account['username']).one().role = 'admin'
    assert client.post('/api/admin/login', json={**login, 'password': 'wrong'}).status_code == 401
    accepted = client.post('/api/admin/login', json=login)
    assert accepted.status_code == 200
    headers = {'Authorization': 'Bearer ' + accepted.json()['access_token']}
    assert client.get('/api/admin/incidents', headers=headers).status_code == 200


def test_separate_supabase_admin_login_checks_verified_app_metadata(client, monkeypatch):
    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    metadata = {}

    def request(path, *, data=None, token=None):
        if path == '/auth/v1/token?grant_type=password':
            assert data == {'email': ACCOUNT['email'], 'password': ACCOUNT['password']}
            return {'access_token': 'test-token'}
        assert path == '/auth/v1/user' and token == 'test-token'
        return {'id': '00000000-0000-4000-8000-000000000001', 'email': ACCOUNT['email'],
                'user_metadata': {'dlp_role': 'admin'}, 'app_metadata': metadata}

    monkeypatch.setattr(main.supabase_backend, 'request', request)
    credentials = {'email': ACCOUNT['email'], 'password': ACCOUNT['password']}
    denied = client.post('/api/admin/login', json=credentials)
    assert denied.status_code == 403
    assert 'access_token' not in denied.json()
    metadata['dlp_role'] = 'admin'
    assert client.post('/api/admin/login', json=credentials).json() == {
        'access_token': 'test-token', 'token_type': 'bearer',
    }


@pytest.mark.parametrize('use_supabase', [False, True])
def test_every_private_api_route_requires_a_verified_session(client, monkeypatch, use_supabase):
    monkeypatch.setattr(main, 'USE_SUPABASE', use_supabase)

    def reject_session(token):
        assert token == 'invalid'
        raise main.HTTPException(status_code=401, headers={'WWW-Authenticate': 'Bearer'})

    monkeypatch.setattr(main.supabase_backend, 'identity', reject_session)
    routes = client.get('/openapi.json').json()['paths']
    for path, methods in routes.items():
        if not path.startswith('/api/'):
            continue
        for method in methods:
            if (method.upper(), path) in PUBLIC_API:
                continue
            url = path.replace('{scan_id}', '1')
            options = {}
            if method == 'post':
                options = {'json': {'status': 'resolved'}} if path.startswith('/api/admin/') else {
                    'params': {'filename': 'test.txt'}, 'content': b'hello',
                }
            for headers in ({}, {'Authorization': 'Bearer invalid'}):
                response = client.request(method, url, headers=headers, **options)
                assert response.status_code == 401, (method, url, response.status_code)
                assert response.headers['www-authenticate'] == 'Bearer'
                assert response.headers['cache-control'] == 'no-store'


def test_validation_response_does_not_echo_submitted_password(client):
    response = client.post('/api/register', json={**ACCOUNT, 'password': 'test-private-value-' * 5})
    assert response.status_code == 422
    assert response.headers['cache-control'] == 'no-store'
    assert 'test-private-value-' not in response.text
    assert all('input' not in error for error in response.json()['detail'])


@pytest.mark.parametrize('code', ['user_already_exists', 'email_exists'])
def test_cloud_signup_does_not_expose_existing_email(client, monkeypatch, code):
    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    monkeypatch.setenv('SUPABASE_URL', 'https://test.example.com')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'sb_publishable_test')

    def duplicate_user(request, *, timeout):
        body = BytesIO(f'{{"error_code":"{code}"}}'.encode())
        raise HTTPError(request.full_url, 422, 'Rejected', {}, body)

    monkeypatch.setattr(main.supabase_backend, 'urlopen', duplicate_user)
    response = client.post('/api/auth/signup', json=ACCOUNT)
    assert response.status_code == 201
    assert response.json() == {'message': 'Check your inbox if confirmation is required, then sign in.'}


def test_cloud_anonymous_user_cannot_access_private_routes(client, monkeypatch):
    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    monkeypatch.setattr(main.supabase_backend, 'request', lambda path, *, token: {
        'id': '00000000-0000-4000-8000-000000000001', 'email': '', 'is_anonymous': True,
    })
    response = client.get('/api/scans', headers={'Authorization': 'Bearer anonymous'})
    assert response.status_code == 401


def upload_scan(client, headers, contents, filename='sample.txt'):
    response = client.post(
        '/api/scans', params={'filename': filename}, content=contents,
        headers={**headers, 'Content-Type': 'application/octet-stream'},
    )
    assert response.status_code == 201
    return response.json()


def test_owner_scope_covers_profile_creation_history_details_activity_and_policy(client):
    owner = {'Authorization': 'Bearer ' + token_for(client)}
    other = {'Authorization': 'Bearer ' + token_for(client, {
        **ACCOUNT, 'username': 'other', 'email': 'other@example.com',
    })}
    owned = upload_scan(client, owner, 'password = fictional-example', 'private.txt')
    other_scan = client.post('/api/scans', params={'filename': 'mine.txt', 'owner_id': 1},
                             headers={**other, 'Content-Type': 'text/plain'}, content=b'Notes')
    assert other_scan.status_code == 201
    other_id = other_scan.json()['id']
    assert client.get('/api/me', headers=other, params={'user_id': 1}).json()['username'] == 'other'
    history = client.get('/api/scans', headers=other, params={'owner_id': 1})
    assert history.headers['cache-control'] == 'no-store'
    assert [item['id'] for item in history.json()['items']] == [other_id]
    assert client.get('/api/scans', headers=other, params={'before': owned['id'] + 1}).json()['items'] == []
    for suffix in ('', '/activity', '/transfer-policy'):
        url = f"/api/scans/{owned['id']}{suffix}"
        assert client.get(url, headers=owner).status_code == 200
        foreign = client.get(url, headers=other)
        missing = client.get(f'/api/scans/999999{suffix}', headers=other)
        assert foreign.status_code == missing.status_code == 404
        assert foreign.json() == missing.json()
    assert client.get('/api/scans/9223372036854775808', headers=owner).status_code == 422
    assert client.get('/api/scans', params={'before': 9223372036854775808}, headers=owner).status_code == 422
    for method in ('PUT', 'PATCH', 'DELETE'):
        assert client.request(method, f"/api/scans/{owned['id']}", headers=other).status_code == 405
    assert client.get(f"/api/scans/{owned['id']}", headers=owner).json() == owned


def test_supabase_owner_scope_and_admin_permissions(client, monkeypatch):
    owner_id = '00000000-0000-4000-8000-000000000001'
    employee_id = '00000000-0000-4000-8000-000000000002'
    admin_id = '00000000-0000-4000-8000-000000000003'
    identities = {'owner': owner_id, 'employee': employee_id, 'administrator': admin_id}
    assessment = {'score': 60, 'level': 'High', 'reasons': []}
    scan = {'id': 7, 'filename': 'private.txt', 'owner_id': owner_id, 'risk': assessment,
            'size_bytes': 9, 'findings': [], 'created_at': '2026-12-14T12:00:00+00:00'}
    writes = []

    def request(path, *, token=None, storage=False, data=None, upsert=False, exact_count=False):
        url = urlsplit(path)
        query = parse_qs(url.query)
        if url.path == '/auth/v1/user':
            assert not storage
            return {'id': identities[token], 'email': token + '@example.com',
                    'user_metadata': {'dlp_role': 'admin'},
                    'app_metadata': {'dlp_role': 'admin'} if token == 'administrator' else {}}
        assert storage and token is None
        if url.path == '/rest/v1/dlp_incident_reviews':
            if data is not None:
                assert upsert
                writes.append(data)
            if query.get('select') == ['status']:
                assert query == {'scan_id': ['eq.7'], 'select': ['status'], 'limit': ['1']}
                return [{'status': writes[-1]['status']}] if writes else []
            return []
        assert url.path == '/rest/v1/dlp_scans'
        if 'owner_id' in query:
            assert len(query['owner_id']) == 1
            matches_owner = query['owner_id'] == [f'eq.{owner_id}']
            return int(matches_owner) if exact_count else [scan] if matches_owner else []
        assert query.get('risk->>level') == ['in.(High,Critical)'] or query == {
            'id': ['eq.7'], 'select': ['risk'], 'limit': ['1'],
        }
        return [scan]

    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    monkeypatch.setattr(main.supabase_backend, 'request', request)
    owner = {'Authorization': 'Bearer owner'}
    employee = {'Authorization': 'Bearer employee'}
    admin = {'Authorization': 'Bearer administrator'}
    assert client.get('/api/me', headers=employee).json()['role'] == 'employee'
    assert client.get('/api/scans', headers=employee, params={'owner_id': owner_id}).json()['items'] == []
    for suffix in ('', '/activity', '/transfer-policy'):
        url = '/api/scans/7' + suffix
        assert client.get(url, headers=owner).status_code == 200
        assert client.get(url, headers=employee).status_code == 404
        assert client.get(url, headers=admin).status_code == 404
    incidents = '/api/admin/incidents'
    review_path = incidents + '/7/review'
    review = {'status': 'resolved', 'note': 'Reviewed'}
    assert client.get(incidents, headers=employee).status_code == 403
    assert client.post(review_path, headers=employee, json=review).status_code == 403
    assert writes == []
    assert client.get(incidents, headers=admin).json()['items'][0]['id'] == 7
    assert client.post(review_path, headers=admin, json={**review, 'reviewer_id': owner_id}).status_code == 200
    assert writes == [{'scan_id': 7, 'reviewer_id': admin_id, **review}]
    detail = client.get('/api/scans/7', headers=owner).json()
    assert detail == {
        'id': 7, 'file_id': 7, 'filename': 'private.txt', 'size_bytes': 9, 'findings': [],
        'risk': assessment, 'review_status': 'resolved',
    }
    assert client.get('/api/scans/7', headers=employee).status_code == 404


def test_policy_uses_saved_findings_and_requires_scan_ownership(client):
    owner = {'Authorization': 'Bearer ' + token_for(client)}
    other = {'Authorization': 'Bearer ' + token_for(client, {
        **ACCOUNT, 'username': 'other', 'email': 'other@example.com',
    })}

    for contents, score, action in [
        ('Team meeting on Monday', 0, 'allow'),
        ('Contact student@example.com', 5, 'allow'),
        ('Card: 4111111111111111', 60, 'warn'),
        ('Card: 4111111111111111\na@example.com', 65, 'warn'),
        ('password = fictional-example', 80, 'block'),
        ('password = fictional-example\nsecret = second-example', 100, 'block'),
    ]:
        scan = upload_scan(client, owner, contents)
        path = f"/api/scans/{scan['id']}/transfer-policy"
        response = client.get(path, headers=owner)
        assert response.json() == {'filename': scan['filename'], 'action': action, 'risk': scan['risk']}
        assert response.json()['risk']['score'] == score
        assert client.get(path, headers=other).status_code == 404
        assert client.get(path).status_code == 401


@pytest.mark.parametrize('extension', ['csv', 'xlsx'])
def test_real_named_contact_list_counts_distinct_emails_once(client, extension):
    auth_headers = {'Authorization': 'Bearer ' + token_for(client)}
    rows = [('Name', 'Email')] + [
        (f'Example Person {index}', f'person{index}@example.com') for index in range(5)
    ]
    rows.append(rows[-1])
    if extension == 'csv':
        content = '\n'.join(','.join(row) for row in rows).encode()
    else:
        workbook = Workbook()
        for row in rows:
            workbook.active.append(row)
        buffer = BytesIO()
        workbook.save(buffer)
        workbook.close()
        content = buffer.getvalue()

    scan = upload_scan(client, auth_headers, content, f'contacts.{extension}')
    assert scan['risk'] == {
        'score': 40, 'level': 'Medium', 'reasons': [
            {'label': 'Distinct email addresses', 'count': 5, 'points': 40},
        ],
    }
    policy = client.get(f"/api/scans/{scan['id']}/transfer-policy", headers=auth_headers).json()
    assert policy['action'] == 'allow'
    assert policy['risk'] == scan['risk']


def test_legacy_scan_retains_original_score(client):
    auth_headers = {'Authorization': 'Bearer ' + token_for(client)}
    with client.test_sessions.begin() as db:
        account = db.query(models.User).one()
        file = models.FileRecord(owner_id=account.id, filename='original.txt', size_bytes=42)
        db.add(file)
        db.flush()
        scan = models.ScanResult(file_id=file.id, findings=[
            {'category': 'email_address', 'count': 1}, {'category': 'possible_secret', 'count': 1},
        ])
        db.add(scan)
        db.flush()
        scan_id = scan.id

    assert client.get(f'/api/scans/{scan_id}', headers=auth_headers).json()['risk']['score'] == 70
    assert client.get('/api/scans', headers=auth_headers).json()['items'][0]['score'] == 70


def test_repeated_contacts_score_less_than_distinct_addresses(client):
    auth_headers = {'Authorization': 'Bearer ' + token_for(client)}
    contact_rows = 'Name,Email\n' + 'A Person,person@example.com\n' * 6
    unnamed_rows = 'Team,Email\n' + '\n'.join(f'Support,person{i}@example.com' for i in range(6))
    for contents, score in ((contact_rows, 5), (unnamed_rows, 40)):
        scan = upload_scan(client, auth_headers, contents, 'addresses.csv')
        assert scan['risk']['score'] == score


@pytest.mark.parametrize('contents,score,action', [
    ('{"password": "fictional-example"}', 80, 'block'),
    ('password = <your-password>', 0, 'allow'),
    ('password =\napi_key =\nregion = south', 0, 'allow'),
    ('{"outer":{"password":"Maple-29!"}}', 80, 'block'),
    ('DATABASE_URL=postgresql://staff:Maple-29!@db.example.invalid/inventory', 80, 'block'),
    ('\n'.join(f'person{i}@example.com' for i in range(1000)), 60, 'warn'),
])
def test_detection_regressions_persist_through_api(client, contents, score, action):
    headers = {'Authorization': 'Bearer ' + token_for(client)}
    scan = upload_scan(client, headers, contents)
    assert scan['risk']['score'] == score
    assert client.get(f"/api/scans/{scan['id']}", headers=headers).json() == scan
    history = client.get('/api/scans', headers=headers).json()['items'][0]
    assert history['score'] == score
    policy = client.get(f"/api/scans/{scan['id']}/transfer-policy", headers=headers).json()
    assert policy['action'] == action
    assert policy['risk'] == scan['risk']


@pytest.mark.parametrize('contents,score,action', [
    ('System,Password\nWarehouse,Maple-29!', 80, 'block'),
    ('Customer,Phone,Address\nSample Customer,0000000000,12 Sample Road', 40, 'allow'),
    ('Employee,Salary,Bank account\nSample Employee,40000,000000000123', 60, 'warn'),
])
def test_structured_findings_reach_saved_policy(client, contents, score, action):
    headers = {'Authorization': 'Bearer ' + token_for(client)}
    scan = upload_scan(client, headers, contents, 'records.csv')
    assert scan['risk']['score'] == score
    assert client.get(f"/api/scans/{scan['id']}", headers=headers).json() == scan
    assert client.get(f"/api/scans/{scan['id']}/transfer-policy", headers=headers).json()['action'] == action


@pytest.mark.parametrize('filename,contents,expected_findings,score,action', [
    ('payment.txt', 'Card: 4111111111111111\nSame card: 4111-1111-1111-1111\n'
     'Same card again: 4111 1111 1111 1111',
     {'credit_debit_card': 1}, 60, 'warn'),
    ('payments.csv', 'Name,Payment card\nSample User,4111111111111111\n'
     'Another User,378282246310005',
     {'credit_debit_card': 2}, 100, 'block'),
    ('reference.txt', 'Reference: 0000000000000000\nInvalid card: 4111111111111112\n'
     'Long reference: 4111-1111-1111-1111-0000',
     {}, 0, 'allow'),
    ('forecast.txt', 'Title: Q3 projections\nClassification: Company confidential\n'
     'Internal use only. Finance estimates are attached.',
     {'company_confidential_information': 1}, 40, 'allow'),
    ('guide.txt', 'This public guide explains how to label a document as confidential.\n'
     'Confidential documents should be labelled before filing.',
     {}, 0, 'allow'),
])
def test_payment_cards_and_confidential_markings_reach_saved_policy(
    client, filename, contents, expected_findings, score, action,
):
    headers = {'Authorization': 'Bearer ' + token_for(client)}
    scan = upload_scan(client, headers, contents, filename)
    assert {item['category']: item['count'] for item in scan['findings']} == expected_findings
    assert scan['risk']['score'] == score
    assert client.get(f"/api/scans/{scan['id']}", headers=headers).json() == scan
    policy = client.get(f"/api/scans/{scan['id']}/transfer-policy", headers=headers)
    assert policy.status_code == 200
    assert policy.json()['action'] == action
    assert policy.json()['risk'] == scan['risk']


def test_admin_review_persists_across_accounts_and_keeps_policy(client):
    employee = {'Authorization': 'Bearer ' + token_for(client)}
    admin = {'Authorization': 'Bearer ' + token_for(client, {
        **ACCOUNT, 'username': 'reviewer', 'email': 'reviewer@example.com',
    })}
    with client.test_sessions() as db:
        db.query(models.User).filter_by(username='reviewer').one().role = 'admin'
        db.commit()

    clean = upload_scan(client, employee, 'Team meeting on Monday', 'clean.txt')
    incident = upload_scan(client, employee, 'password = fictional-example', 'review.txt')
    index = '/api/admin/incidents'
    review_path = f"{index}/{incident['id']}/review"
    review = {'status': 'false_alarm', 'note': '\nTraining example <internal>'}
    assert client.get(index, headers=employee).status_code == 403
    assert client.post(review_path, json=review, headers=employee).status_code == 403
    assert client.get(f"/api/scans/{incident['id']}", headers=admin).status_code == 404
    initial = client.get(index, headers=admin).json()
    assert initial['next_before'] is None
    assert [item['id'] for item in initial['items']] == [incident['id']]
    assert initial['items'][0]['review'] is None
    own_scan_path = f"/api/scans/{incident['id']}"
    assert client.get(own_scan_path, headers=employee).json() == {**incident, 'review_status': None}
    assert initial['items'][0]['risk'] == incident['risk']
    assert client.post(f"{index}/{clean['id']}/review", json=review, headers=admin).status_code == 404
    assert client.post(review_path, json={**review, 'status': 'invalid'}, headers=admin).status_code == 422
    assert client.post(review_path, json=review, headers=admin).json() == review
    assert client.get(index, headers=admin).json()['items'][0]['review'] == review
    assert client.get(own_scan_path, headers=employee).json() == {**incident, 'review_status': 'false_alarm'}

    review['status'] = 'resolved'
    assert client.post(review_path, json=review, headers=admin).json() == review
    assert client.get(index, headers=admin).json()['items'][0]['review'] == review
    assert client.get(own_scan_path, headers=employee).json() == {**incident, 'review_status': 'resolved'}
    policy = client.get(own_scan_path + '/transfer-policy', headers=employee).json()
    assert policy['action'] == 'block'
    assert policy['risk'] == incident['risk']
    with client.test_sessions() as db:
        assert db.query(models.IncidentReview).count() == 1


@pytest.mark.parametrize('score,level,action', [
    (59, 'Medium', 'allow'),
    (60, 'High', 'warn'),
    (65, 'High', 'warn'),
    (79, 'High', 'warn'),
    (80, 'High', 'block'),
    (100, 'Critical', 'block'),
])
def test_policy_applies_current_thresholds_to_saved_cloud_scores(client, monkeypatch, score, level, action):
    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    monkeypatch.setattr(main.supabase_backend, 'identity', lambda token: {'id': 'test-owner'})
    assessment = {'score': score, 'level': level, 'reasons': []}

    def read_scan(owner, scan_id):
        assert (owner, scan_id) == ('test-owner', 7)
        return {'filename': 'saved.txt', 'risk': assessment}

    monkeypatch.setattr(main.supabase_backend, 'read_scan', read_scan)
    response = client.get('/api/scans/7/transfer-policy', headers={'Authorization': 'Bearer token'})
    assert response.json() == {'filename': 'saved.txt', 'action': action, 'risk': assessment}
