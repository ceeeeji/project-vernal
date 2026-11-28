"""Registration availability and persisted middle initial; disposable databases only."""
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.main import app
from app.models import User, IpBlock, ActivityLog
from test_registration_api import context, csrf_headers, registration_data


def test_middle_initial_persists_and_rejects_nonletters(context):
    client, engine, _, _, _ = context
    hdr = csrf_headers(client)
    for invalid in ('1', '.', 'AB'):
        assert client.post('/api/auth/register', json=registration_data(middle_initial=invalid), headers=hdr).status_code == 422
    assert client.post('/api/auth/register', json=registration_data(middle_initial='a'), headers=hdr).status_code == 201
    with Session(engine) as db:
        assert db.scalar(select(User.middle_initial)) == 'A'


def test_availability_requires_csrf_captcha_and_limits_checks(context):
    _, engine, _, monkeypatch, api = context
    IpBlock.__table__.create(engine)
    async def captcha(token, **kwargs):
        return token == 'ok' and kwargs['expected_action'] in {'registration_availability','registration'}
    monkeypatch.setattr(api, 'verify_captcha', captcha)
    with TestClient(app, client=('192.0.2.50', 50000)) as c:
        path = '/api/auth/registration-availability'
        payload = {'username': 'juan123', 'email': 'juan@example.com', 'captcha_token': 'ok'}
        assert c.post(path, json=payload).status_code == 403
        hdr = csrf_headers(c)
        assert c.post(path, json={**payload, 'captcha_token': None}, headers=hdr).status_code == 400
        assert c.post(path, json=payload, headers=hdr).json() == {'username':False,'email':False}
        assert c.post('/api/auth/register', json=registration_data(captcha_token='ok'), headers=hdr).status_code == 201
        r = c.post(path, json={**payload,'username':'JUAN123','email':'JUAN@EXAMPLE.COM'}, headers=hdr)
        assert r.status_code == 200 and r.json() == {'username':True,'email':True}
        for _ in range(8):
            assert c.post(path, json=payload, headers=hdr).status_code == 200
        assert c.post(path, json=payload, headers=hdr).status_code == 429
    with Session(engine) as db:
        events = db.scalars(select(ActivityLog).where(ActivityLog.event_type=='REGISTRATION_AVAILABILITY_CHECK')).all()
        assert len(events) == 10 and all(event.username_typed is None and event.user_id is None for event in events)
