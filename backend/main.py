# backend/main.py

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from api.predict_router import router as predict_router

app = FastAPI(
    title="PhishGuard AI",
    description="Detect phishing URLs using an AI model.",
    version="1.0"
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Allow frontend to talk to backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:9002",
        "http://127.0.0.1:9002",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include prediction routes (mounted at /api/predict)
app.include_router(predict_router, prefix="/api")

@app.get("/")
def root():
    return {"status": "ok", "service": "PhishGuard AI Backend"}

@app.get("/api/health")
def health_check():
    return {"status": "healthy"}

