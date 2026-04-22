import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.requests import Request

os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")

from app.api.routes.analyze import router as analyze_router
from app.core.config import get_settings
from app.core.logging_config import setup_app_logging
from app.observability.langfuse_tracing import flush_client

settings = get_settings()
setup_app_logging()
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    flush_client()


app = FastAPI(
    title="DataSec POC API",
    version="0.1.0",
    description="Minimal analysis API powered by FastAPI, pandas and Strands Agents.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_http_lifecycle(request: Request, call_next):
    path = request.url.path
    if path == "/health":
        return await call_next(request)
    t0 = time.perf_counter()
    log.info("HTTP %s %s · inicio", request.method, path)
    response = await call_next(request)
    log.info(
        "HTTP %s %s · %s · %.2fs",
        request.method,
        path,
        response.status_code,
        time.perf_counter() - t0,
    )
    return response


@app.get("/health")
def healthcheck() -> dict[str, str]:
    return {"status": "ok"}


app.include_router(analyze_router)
