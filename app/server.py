"""OLA ASGI composition root.

Keeps the existing Core application intact and mounts explicitly reviewed routers.
"""
from .agent_firewall import router as agent_firewall_router
from .google_auth import router as google_auth_router
from .main import app

app.include_router(google_auth_router)
app.include_router(agent_firewall_router)
