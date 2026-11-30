"""OLA ASGI composition root."""
from .agent_firewall import store

# Compatibility with the existing in-memory v0.2 store until SQL persistence
# owns nonce consumption. Initialization is fail-safe and process-local.
if not hasattr(store, "consumed_nonces"):
    store.consumed_nonces = set()

from .agent_firewall_signed import router as agent_firewall_router
from .google_auth import router as google_auth_router
from .main import app

app.include_router(google_auth_router)
app.include_router(agent_firewall_router)
