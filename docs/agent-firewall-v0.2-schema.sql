-- OLA Agent Firewall v0.2 reference persistence schema.
-- PostgreSQL-oriented; migrations remain authoritative when persistence is wired.

CREATE TABLE firewall_agents (
    agent_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_type TEXT NOT NULL,
    environment TEXT NOT NULL,
    credential_scope JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, agent_id)
);

CREATE TABLE firewall_policies (
    policy_id TEXT NOT NULL,
    version TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    definition JSONB NOT NULL,
    definition_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('DRAFT', 'ACTIVE', 'RETIRED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id, version)
);

CREATE TABLE firewall_requests (
    request_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    action JSONB NOT NULL,
    execution_context JSONB NOT NULL,
    request_hash TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, request_hash),
    FOREIGN KEY (tenant_id, agent_id)
        REFERENCES firewall_agents (tenant_id, agent_id)
);

CREATE TABLE firewall_decisions (
    request_id TEXT PRIMARY KEY REFERENCES firewall_requests(request_id),
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'REVIEW', 'BLOCK')),
    approval_required BOOLEAN NOT NULL,
    execution_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, policy_id, policy_version)
        REFERENCES firewall_policies (tenant_id, policy_id, version),
    CHECK (decision <> 'BLOCK' OR execution_authorized = FALSE),
    CHECK (decision <> 'REVIEW' OR approval_required = TRUE)
);

CREATE TABLE firewall_approvals (
    approval_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES firewall_requests(request_id),
    tenant_id TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'DENIED')),
    approval_hash TEXT NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE firewall_executions (
    execution_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE REFERENCES firewall_requests(request_id),
    tenant_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    executor_identity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('STARTED', 'SUCCESS', 'FAILED', 'ROLLED_BACK')),
    result_reference TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE firewall_evidence (
    evidence_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES firewall_requests(request_id),
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN ('REQUEST', 'DECISION', 'APPROVAL', 'EXECUTION', 'BLOCK')
    ),
    policy_id TEXT,
    policy_version TEXT,
    risk_score INTEGER CHECK (risk_score BETWEEN 0 AND 100),
    decision TEXT CHECK (decision IN ('ALLOW', 'REVIEW', 'BLOCK')),
    previous_hash TEXT,
    content_hash TEXT NOT NULL,
    payload JSONB NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX firewall_requests_tenant_received_idx
    ON firewall_requests (tenant_id, received_at DESC);
CREATE INDEX firewall_evidence_tenant_request_idx
    ON firewall_evidence (tenant_id, request_id, captured_at);
CREATE INDEX firewall_approvals_tenant_request_idx
    ON firewall_approvals (tenant_id, request_id);
