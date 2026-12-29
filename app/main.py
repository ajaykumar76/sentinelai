from fastapi import FastAPI

app = FastAPI(
    title="SentinelAI",
    description="AI-powered SOC investigation platform",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "application": "SentinelAI",
        "status": "running",
        "version": "0.1.0"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "SentinelAI API"
    }