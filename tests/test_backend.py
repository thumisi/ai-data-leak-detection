"""Account integration tests use a disposable SQLite database, never project account data."""
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import sys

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
    assert response.json()['role'] == 'employee'
    assert 'password' not in response.json()
    with client.test_sessions() as db:
        user = db.query(models.User).first()
        assert user.password != ACCOUNT['password']
        assert auth.verify_password(ACCOUNT['password'], user.password)


def test_duplicate_username_and_case_normalized_email(client):
    assert client.post('/api/register', json=ACCOUNT).status_code == 201
    assert client.post('/api/register', json={**ACCOUNT, 'email': 'other@example.com'}).status_code == 400
    assert client.post('/api/register', json={**ACCOUNT, 'username': 'other', 'email': 'STUDENT1@example.com'}).status_code == 400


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
    response=client.get('/app')
    assert response.status_code==200
    assert 'data-page="login"' in response.text
    assert 'demo-state.js' not in response.text
    assert client.get('/frontend/css/js/demo-state.js').status_code == 404
    assert 'data-page="overview"' in client.get('/frontend/employee.html').text
    assert 'data-page="transfer"' in client.get('/frontend/blocked.html').text
    assert 'data-page="admin"' in client.get('/frontend/admin.html').text


def test_cors_is_limited_to_local_development_origins(client):
    headers={'Origin':'http://127.0.0.1:5500','Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'content-type'}
    allowed=client.options('/api/login',headers=headers)
    assert allowed.headers['access-control-allow-origin']=='http://127.0.0.1:5500'
    headers['Origin']='https://untrusted.example'
    assert 'access-control-allow-origin' not in client.options('/api/login',headers=headers).headers


def upload_scan(client, headers, contents, filename='sample.txt'):
    response = client.post(
        '/api/scans', params={'filename': filename}, content=contents,
        headers={**headers, 'Content-Type': 'application/octet-stream'},
    )
    assert response.status_code == 201
    return response.json()


def test_policy_uses_saved_findings_and_requires_scan_ownership(client):
    owner = {'Authorization': 'Bearer ' + token_for(client)}
    other = {'Authorization': 'Bearer ' + token_for(client, {
        **ACCOUNT, 'username': 'other', 'email': 'other@example.com',
    })}

    for contents, score, action in [
        ('Team meeting on Monday', 0, 'allow'),
        ('Contact student@example.com', 5, 'allow'),
        ('password = fictional-example', 60, 'block'),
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
def test_real_named_contact_list_gets_warn_without_counting_emails_twice(client, extension):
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
    assert policy['action'] == 'warn'
    assert policy['risk'] == scan['risk']


def test_legacy_scan_retains_original_score(client):
    auth_headers = {'Authorization': 'Bearer ' + token_for(client)}
    with client.test_sessions.begin() as db:
        account = db.query(models.User).one()
        file = models.FileRecord(owner_id=account.id, filename='original.txt', size_bytes=42)
        db.add(file)
        db.flush()
        scan = models.ScanResult(file_id=file.id, findings=[{'category': 'email_address', 'count': 1}])
        db.add(scan)
        db.flush()
        scan_id = scan.id

    assert client.get(f'/api/scans/{scan_id}', headers=auth_headers).json()['risk']['score'] == 10
    assert client.get('/api/scans', headers=auth_headers).json()['items'][0]['score'] == 10


def test_repeated_contacts_stay_low_and_unnamed_lists_warn(client):
    auth_headers = {'Authorization': 'Bearer ' + token_for(client)}
    contact_rows = 'Name,Email\n' + 'A Person,person@example.com\n' * 6
    unnamed_rows = 'Team,Email\n' + '\n'.join(f'Support,person{i}@example.com' for i in range(6))
    for contents, score in ((contact_rows, 5), (unnamed_rows, 40)):
        scan = upload_scan(client, auth_headers, contents, 'addresses.csv')
        assert scan['risk']['score'] == score


@pytest.mark.parametrize('contents,score,action', [
    ('{"password": "fictional-example"}', 60, 'block'),
    ('password = <your-password>', 0, 'allow'),
    ('password =\napi_key =\nregion = south', 0, 'allow'),
    ('{"outer":{"password":"Maple-29!"}}', 60, 'block'),
    ('DATABASE_URL=postgresql://staff:Maple-29!@db.example.invalid/inventory', 60, 'block'),
    ('\n'.join(f'person{i}@example.com' for i in range(1000)), 60, 'block'),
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
    ('System,Password\nWarehouse,Maple-29!', 60, 'block'),
    ('Customer,Phone,Address\nSample Customer,0000000000,12 Sample Road', 40, 'warn'),
    ('Employee,Salary,Bank account\nSample Employee,40000,000000000123', 60, 'block'),
])
def test_structured_findings_reach_saved_policy(client, contents, score, action):
    headers = {'Authorization': 'Bearer ' + token_for(client)}
    scan = upload_scan(client, headers, contents, 'records.csv')
    assert scan['risk']['score'] == score
    assert client.get(f"/api/scans/{scan['id']}", headers=headers).json() == scan
    assert client.get(f"/api/scans/{scan['id']}/transfer-policy", headers=headers).json()['action'] == action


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
    assert initial['items'][0]['risk'] == incident['risk']
    assert client.post(f"{index}/{clean['id']}/review", json=review, headers=admin).status_code == 404
    assert client.post(review_path, json={**review, 'status': 'invalid'}, headers=admin).status_code == 422
    assert client.post(review_path, json=review, headers=admin).json() == review
    assert client.get(index, headers=admin).json()['items'][0]['review'] == review

    review['status'] = 'resolved'
    assert client.post(review_path, json=review, headers=admin).json() == review
    assert client.get(index, headers=admin).json()['items'][0]['review'] == review
    policy = client.get(f"/api/scans/{incident['id']}/transfer-policy", headers=employee).json()
    assert policy['action'] == 'block'
    assert policy['risk'] == incident['risk']
    with client.test_sessions() as db:
        assert db.query(models.IncidentReview).count() == 1


def test_policy_warns_for_a_saved_medium_score(client, monkeypatch):
    monkeypatch.setattr(main, 'USE_SUPABASE', True)
    monkeypatch.setattr(main.supabase_backend, 'identity', lambda token: {'id': 'test-owner'})
    assessment = {'score': 45, 'level': 'Medium', 'reasons': []}

    def read_scan(owner, scan_id):
        assert (owner, scan_id) == ('test-owner', 7)
        return {'filename': 'saved.txt', 'risk': assessment}

    monkeypatch.setattr(main.supabase_backend, 'read_scan', read_scan)
    response = client.get('/api/scans/7/transfer-policy', headers={'Authorization': 'Bearer token'})
    assert response.json() == {'filename': 'saved.txt', 'action': 'warn', 'risk': assessment}
