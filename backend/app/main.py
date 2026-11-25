"""Vernal security API: staged registration endpoints, no sessions yet."""
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.registration_api import router as registration_router

app = FastAPI(title="Vernal Security API", version="0.1.0")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/auth/"):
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
