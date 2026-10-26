"""Account integration tests use a disposable SQLite database, never project account data."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from fastapi.testclient import TestClient
from jose import jwt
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


def token_for(client):
    assert client.post('/api/register', json=ACCOUNT).status_code == 201
    result = client.post('/api/login', json={'username': ACCOUNT['username'], 'password': ACCOUNT['password']})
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
    assert 'Phase I Prototype' in response.text
    assert client.get('/frontend/css/js/demo-state.js').status_code==200


def test_cors_is_limited_to_local_development_origins(client):
    headers={'Origin':'http://127.0.0.1:5500','Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'content-type'}
    allowed=client.options('/api/login',headers=headers)
    assert allowed.headers['access-control-allow-origin']=='http://127.0.0.1:5500'
    headers['Origin']='https://untrusted.example'
    assert 'access-control-allow-origin' not in client.options('/api/login',headers=headers).headers
