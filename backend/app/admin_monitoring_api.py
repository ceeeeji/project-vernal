"""Read-only, independently authorized monitoring endpoint."""
from datetime import datetime, timezone, date
from uuid import UUID
from typing import Any
from pydantic import BaseModel
import ipaddress
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from app.registration_api import get_db,_metadata
from app.session_security import check_session,SESSION_COOKIE
from app.models import ActivityLog
from app.monitoring import dashboard
from app.safe_logging import logger
router=APIRouter(prefix='/api/admin',tags=['security monitoring'])

class Summary(BaseModel):
    successful_logins: int
    failed_logins: int
    accounts_locked_now: int
    ips_blocked_now: int
    otps_sent: int
    otps_failed: int
    alert_emails_sent: int

class Hour(BaseModel):
    start: datetime
    failures: int

class TopIP(BaseModel):
    ip_address: str
    failures: int
    blocked: bool

class Flag(BaseModel):
    id: int
    pattern: str
    target: str
    severity: str
    details: dict[str, Any]
    flag_date: date
    created_at: datetime

class Event(BaseModel):
    id: int
    event_type: str
    username_typed: str | None
    username: str | None
    user_id: UUID | None
    ip_address: str | None
    user_agent: str | None
    details: dict[str, Any]
    created_at: datetime

class Dashboard(BaseModel):
    generated_at: datetime
    summary: Summary
    failed_logins_per_hour: list[Hour]
    top_ips: list[TopIP]
    flags: list[Flag]
    recent_events: list[Event]


@router.get('/monitoring',response_model=Dashboard,description='Admin only. Passive read, 60-second UI refresh. Each request audits access. Treat all returned strings as text, never HTML.')
def monitoring(request:Request, date_from:datetime|None=None,date_to:datetime|None=None,event_type:str|None=Query(None,max_length=50),username:str|None=Query(None,max_length=255),ip:str|None=Query(None,max_length=45),db:Session=Depends(get_db)):
    if any(t and t.tzinfo is None for t in (date_from,date_to)) or (date_from and date_to and date_from>date_to): raise HTTPException(422,'Use a valid date range with timezone offsets.')
    try:
        if ip: ip=str(ipaddress.ip_address(ip))
    except ValueError: raise HTTPException(422,'Invalid IP address.') from None
    if any(v and ('\x00' in v or any(0xD800<=ord(c)<=0xDFFF for c in v)) for v in (event_type,username)): raise HTTPException(422,'Invalid filter text.')
    try:
        with db.begin():
            info=check_session(db,request.cookies.get(SESSION_COOKIE))
            allowed=info is not None and info.role=='admin'
            db.add(ActivityLog(event_type='ADMIN_VIEWED_DASHBOARD' if allowed else 'ADMIN_ACCESS_DENIED',user_id=info.user_id if info else None,**_metadata(request),details={}))
            if allowed:
                db.flush()
                data=dashboard(db,datetime.now(timezone.utc),date_from=date_from,date_to=date_to,event_type=event_type,username=username,ip=ip)
        if not allowed: raise HTTPException(403 if info else 401,'Access denied.')
        return data
    except SQLAlchemyError:
        logger.warning('MONITORING_SERVICE_UNAVAILABLE')
        raise HTTPException(503,'Monitoring unavailable.') from None
