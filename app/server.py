"""OLA ASGI composition root."""
from .agent_firewall_signed import router as agent_firewall_router
from .google_auth import router as google_auth_router
from .main import app

app.include_router(google_auth_router)
app.include_router(agent_firewall_router)
