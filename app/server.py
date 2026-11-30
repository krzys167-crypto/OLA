"""OLA ASGI composition root."""
from . import agent_firewall
from .firewall_state_sqlalchemy import SqlAlchemyFirewallStore, configured_database_url

agent_firewall.store = SqlAlchemyFirewallStore(
    configured_database_url(),
    request_factory=agent_firewall.AuthorizeRequest.model_validate,
    decision_factory=lambda value: value,
)

from .agent_firewall_signed import SignedDecisionRecord, router as agent_firewall_router
from .google_auth import router as google_auth_router
from .main import app

# Decisions persisted by the signed router need reconstruction as its extended model.
agent_firewall.store.decisions.decode = SignedDecisionRecord.model_validate

app.include_router(google_auth_router)
app.include_router(agent_firewall_router)
