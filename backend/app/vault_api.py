"""Minimal system-specific field: one encrypted private vault note per owner."""
import base64
import os
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from app.config import Settings
from app.login_api import require_session_csrf, _get_session, _meta
from app.models import VaultNote, ActivityLog
from app.registration_api import get_db, get_settings
from app.safe_logging import logger

router=APIRouter(prefix='/api/vault',tags=['private encrypted vault note'])
class Note(BaseModel):
    model_config=ConfigDict(extra='forbid',hide_input_in_errors=True)
    note: str=Field(max_length=1000,repr=False)

class NoteResult(BaseModel):
    note: str
    updated_at: datetime | None

def cipher(settings):
    try:
        key=bytes.fromhex(settings.vault_encryption_key.get_secret_value() if settings.vault_encryption_key else '')
        if len(key)!=32: raise ValueError
        if settings.otp_hmac_key and key==bytes.fromhex(settings.otp_hmac_key.get_secret_value()): raise ValueError
        return AESGCM(key)
    except ValueError:
        raise HTTPException(503,'Vault encryption is not configured.') from None

def encrypt_note(note,uid,settings):
    nonce=os.urandom(12)
    return 'v1:'+base64.b64encode(nonce+cipher(settings).encrypt(nonce,note.encode(),b'vernal:note:v1:'+uid.bytes)).decode('ascii')

def decrypt_note(value,uid,settings):
    if not value.startswith('v1:'): raise ValueError('Unsupported format')
    raw=base64.b64decode(value[3:],validate=True)
    return cipher(settings).decrypt(raw[:12],raw[12:],b'vernal:note:v1:'+uid.bytes).decode()

@router.get('/note',response_model=NoteResult)
def read(request:Request,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    try:
        with db.begin():
            info=_get_session(db,request)
            row=db.get(VaultNote,info.user_id)
            return {'note':decrypt_note(row.ciphertext,info.user_id,settings) if row else '', 'updated_at':row.updated_at if row else None}
    except (SQLAlchemyError,ValueError,InvalidTag):
        logger.warning('VAULT_NOTE_UNAVAILABLE')
        raise HTTPException(503,'Vault note unavailable.') from None

@router.put('/note',dependencies=[Depends(require_session_csrf)],response_model=NoteResult)
def write(data:Note,request:Request,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    try:
        with db.begin():
            info=_get_session(db,request)
            encrypted=encrypt_note(data.note,info.user_id,settings)
            row=db.get(VaultNote,info.user_id); at=datetime.now(timezone.utc)
            if row: row.ciphertext=encrypted; row.updated_at=at
            else: db.add(VaultNote(user_id=info.user_id,ciphertext=encrypted,updated_at=at))
            meta=_meta(request)
            db.add(ActivityLog(event_type='VAULT_NOTE_UPDATED',user_id=info.user_id,ip_address=meta['client_ip'],user_agent=meta['user_agent'],details={}))
            return {'note':data.note,'updated_at':at}
    except (SQLAlchemyError,ValueError,InvalidTag):
        logger.warning('VAULT_NOTE_UNAVAILABLE')
        raise HTTPException(503,'Vault note unavailable.') from None
