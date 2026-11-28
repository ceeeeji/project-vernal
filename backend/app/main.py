"""Vernal security API: registration and login endpoints."""
import logging
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.registration_api import router as registration_router
from app.login_api import router as login_router
from app.admin_security_api import router as admin_security_router

from app.safe_logging import configure_diagnostics

configure_diagnostics()
app = FastAPI(title="Vernal Security API", version="0.2.0")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    try:
        response = await call_next(request)
    except Exception:
        # Do not emit exception strings, tracebacks, submitted inputs or SQL values.
        logging.getLogger("uvicorn.error.vernal").error("UNHANDLED_API_ERROR")
        response = JSONResponse(status_code=500, content={"detail":"An unexpected error occurred."})
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith(("/api/auth/", "/api/admin/", "/api/vault/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok"}


@app.exception_handler(RequestValidationError)
async def safe_validation_errors(request: Request, exc: RequestValidationError):
    # FastAPI's default errors can echo submitted passwords or OTP values.
    # Only return field paths and messages, never the submitted input/context.
    cleaned = [{"loc": list(error.get("loc", ())),
                "msg": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error")}
               for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": cleaned})


app.include_router(registration_router)

app.include_router(login_router)

app.include_router(admin_security_router)

from app.recovery_api import router as recovery_router
from app.admin_monitoring_api import router as monitoring_router
from app.vault_api import router as vault_router
app.include_router(recovery_router)
app.include_router(monitoring_router)
app.include_router(vault_router)

from app.password_change_api import router as password_change_router
app.include_router(password_change_router)
