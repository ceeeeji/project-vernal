"""Security monitoring queries and four handout patterns; never mutate activity logs."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from sqlalchemy import select, func, or_
from sqlalchemy.dialects.postgresql import insert
from app.models import ActivityLog, SecurityFlag, AccountSecurityState, IpBlock, User
from app.login_ip_block import IP_FAILURE_THRESHOLD
PHT=ZoneInfo('Asia/Manila')
def utc(t): return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

def findings(events, at):
    ips=defaultdict(list); accounts=defaultdict(set); otp=defaultdict(list); off=set()
    for e in events:
        t=utc(e.created_at)
        if e.event_type in ('LOGIN_FAILED','RESET_ANSWER_FAILED'):
            if e.ip_address: ips[str(e.ip_address)].append(e)
            if e.username_typed and e.ip_address: accounts[e.username_typed.lower()].add(str(e.ip_address))
        elif e.event_type=='OTP_FAILED' and e.user_id: otp[str(e.user_id)].append(t)
        elif e.event_type=='LOGIN_SUCCESS' and e.user_id and t.astimezone(PHT).hour<5: off.add(str(e.user_id))
    out=[]
    def add(pattern,target,severity,details): out.append(dict(pattern=pattern,target=target[:255],severity=severity,details=details,flag_date=at.astimezone(PHT).date()))
    for ip,rows in ips.items():
        if len(rows)>=IP_FAILURE_THRESHOLD: add('IP_OVER_THRESHOLD',ip,'HIGH',{'failures':len(rows),'usernames':len({(r.username_typed or '').lower() for r in rows})})
    for name,addresses in accounts.items():
        if len(addresses)>=3: add('ACCOUNT_TARGETED',name,'MED',{'distinct_ips':len(addresses)})
    for uid,times in otp.items():
        q=deque(); peak=0
        for t in sorted(times):
            q.append(t)
            while t-q[0]>timedelta(minutes=10): q.popleft()
            peak=max(peak,len(q))
        if peak>=5: add('OTP_GUESSING',uid,'MED',{'failures_in_10_minutes':peak})
    for uid in off: add('OFF_HOURS_LOGIN',uid,'MED',{'window':'00:00–05:00 PHT'})
    return out

def run_monitor(db,at=None):
    at=at or datetime.now(timezone.utc)
    # The CLI scans a fixed 24-hour interval, independent of demo timers.
    events=db.scalars(select(ActivityLog).where(ActivityLog.created_at>=at-timedelta(hours=24),ActivityLog.created_at<=at).order_by(ActivityLog.created_at)).all()
    rows=findings(events,at); new=0
    for row in rows:
        if db.get_bind().dialect.name=='postgresql':
            # PostgreSQL returns an ID only when an insertion actually occurs.
            # Driver rowcount may be -1 (unknown), so do not use it here.
            stmt=(insert(SecurityFlag).values(**row,created_at=at)
                  .on_conflict_do_nothing(constraint='uq_security_flag_daily')
                  .returning(SecurityFlag.id))
            if db.execute(stmt).scalar_one_or_none() is not None:
                new+=1
        else:
            exists=db.scalar(select(SecurityFlag.id).where(SecurityFlag.pattern==row['pattern'],SecurityFlag.target==row['target'],SecurityFlag.flag_date==row['flag_date']))
            if not exists: db.add(SecurityFlag(**row,created_at=at)); db.flush(); new+=1
    return len(events),rows,new

def dashboard(db,at,*,date_from=None,date_to=None,event_type=None,username=None,ip=None):
    start=at-timedelta(hours=24)
    today=at.astimezone(PHT).replace(hour=0,minute=0,second=0,microsecond=0).astimezone(timezone.utc)
    counts=dict(db.execute(select(ActivityLog.event_type,func.count(ActivityLog.id)).where(ActivityLog.created_at>=today,ActivityLog.created_at<=at).group_by(ActivityLog.event_type)).all())
    blocked={str(i) for i in db.scalars(select(IpBlock.ip_address).where(IpBlock.blocked_until>at)).all()}
    locked=db.scalar(select(func.count(AccountSecurityState.user_id)).where(AccountSecurityState.locked_until>at)) or 0
    summary={'successful_logins':counts.get('LOGIN_SUCCESS',0),'failed_logins':counts.get('LOGIN_FAILED',0),'accounts_locked_now':locked,'ips_blocked_now':len(blocked),'otps_sent':counts.get('OTP_SENT',0),'otps_failed':counts.get('OTP_FAILED',0),'alert_emails_sent':counts.get('ALERT_EMAIL_SENT',0)}
    failures=db.execute(select(ActivityLog.created_at,ActivityLog.ip_address).where(ActivityLog.event_type=='LOGIN_FAILED',ActivityLog.created_at>=start,ActivityLog.created_at<=at)).all()
    # 24 consecutive one-hour buckets, ending at the generated timestamp.
    bins=[0]*24; ips=Counter()
    for t,address in failures:
        k=min(23,max(0,int((utc(t)-start).total_seconds()//3600))); bins[k]+=1
        if address: ips[str(address)]+=1
    hours=[{'start':start+timedelta(hours=i),'failures':n} for i,n in enumerate(bins)]
    top=[{'ip_address':ip,'failures':n,'blocked':ip in blocked} for ip,n in sorted(ips.items(),key=lambda item:(-item[1],item[0]))[:5]]
    flags=db.scalars(select(SecurityFlag).order_by(SecurityFlag.created_at.desc(),SecurityFlag.id.desc()).limit(100)).all()
    q=select(ActivityLog,User.username).outerjoin(User,User.id==ActivityLog.user_id)
    if date_from: q=q.where(ActivityLog.created_at>=date_from)
    if date_to: q=q.where(ActivityLog.created_at<=date_to)
    if event_type: q=q.where(ActivityLog.event_type==event_type)
    if username: q=q.where(or_(func.lower(ActivityLog.username_typed)==username.lower(),func.lower(User.username)==username.lower()))
    if ip: q=q.where(ActivityLog.ip_address==ip)
    rows=db.execute(q.order_by(ActivityLog.created_at.desc(),ActivityLog.id.desc()).limit(50)).all()
    recent=[{'id':e.id,'event_type':e.event_type,'username_typed':e.username_typed,'username':name,'user_id':e.user_id,'ip_address':str(e.ip_address) if e.ip_address else None,'user_agent':e.user_agent,'details':e.details,'created_at':utc(e.created_at)} for e,name in rows]
    return {'generated_at':at,'summary':summary,'failed_logins_per_hour':hours,'top_ips':top,'flags':[{'id':f.id,'pattern':f.pattern,'target':f.target,'severity':f.severity,'details':f.details,'flag_date':f.flag_date,'created_at':utc(f.created_at)} for f in flags],'recent_events':recent}
