"""LogSieve HTTP API + dashboard.  Run: uvicorn logsieve.api:app --port 8401"""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .detect import analyze

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
MAX_BODY = 20_000_000

app = FastAPI(title="LogSieve", version=__version__, description="Log template mining (Drain) and anomaly detection.")


@app.middleware("http")
async def guard(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "request is too large (max 20 MB)"}, status_code=413)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
    return response


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_BODY)
    window_s: int = Field(default=60, ge=5, le=86_400)
    baseline_frac: float = Field(default=0.4, ge=0.1, le=0.8)
    z_threshold: float = Field(default=6.0, ge=2, le=50)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/samples")
def samples() -> list[dict]:
    return [{"name": p.stem, "bytes": p.stat().st_size} for p in sorted(SAMPLES.glob("*.log"))]


@app.get("/api/samples/{name}/analysis")
def sample_analysis(name: str, window_s: int = 60) -> dict:
    path = SAMPLES / f"{name}.log"
    if not name.replace("-", "").isalnum() or not path.exists():
        raise HTTPException(404, "unknown sample")
    try:
        return {"name": name, "result": analyze(path.read_text(encoding="utf-8"), window_s)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/analyze")
def post_analyze(body: AnalyzeRequest) -> dict:
    try:
        return {"name": "upload", "result": analyze(body.text, body.window_s, body.baseline_frac, body.z_threshold)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")
