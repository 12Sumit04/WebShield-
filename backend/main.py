
from fastapi import FastAPI

app = FastAPI(
    title="WebShield",
    description="AI-assisted Web Application Security Scanner",
    version="1.0.0"
)

@app.get("/")
def home():
    return {
        "message": "Welcome to WebShield!",
        "status": "running"
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }
