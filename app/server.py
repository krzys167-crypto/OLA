"""OLA ASGI composition root.

Keeps the existing Core application intact and mounts explicitly reviewed routers.
"""
from .main import app
from .google_auth import router as google_auth_router

app.include_router(google_auth_router)
