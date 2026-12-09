from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health_status():
    return {"status": "ok"}


@router.get("/ready")
def ready_status():
    return {"status": "ready"}
