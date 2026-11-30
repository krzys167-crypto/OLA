"""Durable SQLAlchemy state store for the Agent Firewall vertical slice."""
from __future__ import annotations

import json
import os
from collections.abc import Iterator, MutableMapping, MutableSet
from threading import RLock
from typing import Any, Callable

from sqlalchemy import String, Text, create_engine, delete, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


class StateBase(DeclarativeBase):
    pass


class FirewallStateRow(StateBase):
    __tablename__ = "ola_firewall_state"
    namespace: Mapped[str] = mapped_column(String(32), primary_key=True)
    item_key: Mapped[str] = mapped_column(String(256), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text, nullable=False)


class FirewallNonceRow(StateBase):
    __tablename__ = "ola_firewall_consumed_nonce"
    nonce: Mapped[str] = mapped_column(String(36), primary_key=True)


class SqlMapping(MutableMapping[str, Any]):
    def __init__(self, sessions: sessionmaker[Session], namespace: str, encode: Callable[[Any], Any], decode: Callable[[Any], Any]):
        self.sessions = sessions
        self.namespace = namespace
        self.encode = encode
        self.decode = decode

    def __getitem__(self, key: str) -> Any:
        with self.sessions() as session:
            row = session.get(FirewallStateRow, (self.namespace, key))
            if row is None:
                raise KeyError(key)
            return self.decode(json.loads(row.value_json))

    def __setitem__(self, key: str, value: Any) -> None:
        encoded = json.dumps(self.encode(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.sessions.begin() as session:
            row = session.get(FirewallStateRow, (self.namespace, key))
            if row is None:
                session.add(FirewallStateRow(namespace=self.namespace, item_key=key, value_json=encoded))
            else:
                row.value_json = encoded

    def __delitem__(self, key: str) -> None:
        with self.sessions.begin() as session:
            row = session.get(FirewallStateRow, (self.namespace, key))
            if row is None:
                raise KeyError(key)
            session.delete(row)

    def __iter__(self) -> Iterator[str]:
        with self.sessions() as session:
            values = session.scalars(select(FirewallStateRow.item_key).where(FirewallStateRow.namespace == self.namespace)).all()
        return iter(values)

    def __len__(self) -> int:
        with self.sessions() as session:
            return len(session.scalars(select(FirewallStateRow.item_key).where(FirewallStateRow.namespace == self.namespace)).all())

    def clear(self) -> None:
        with self.sessions.begin() as session:
            session.execute(delete(FirewallStateRow).where(FirewallStateRow.namespace == self.namespace))


class SqlNonceSet(MutableSet[str]):
    def __init__(self, sessions: sessionmaker[Session]):
        self.sessions = sessions

    def __contains__(self, value: object) -> bool:
        if not isinstance(value, str):
            return False
        with self.sessions() as session:
            return session.get(FirewallNonceRow, value) is not None

    def __iter__(self) -> Iterator[str]:
        with self.sessions() as session:
            values = session.scalars(select(FirewallNonceRow.nonce)).all()
        return iter(values)

    def __len__(self) -> int:
        with self.sessions() as session:
            return len(session.scalars(select(FirewallNonceRow.nonce)).all())

    def add(self, value: str) -> None:
        with self.sessions.begin() as session:
            if session.get(FirewallNonceRow, value) is None:
                session.add(FirewallNonceRow(nonce=value))

    def discard(self, value: str) -> None:
        with self.sessions.begin() as session:
            row = session.get(FirewallNonceRow, value)
            if row is not None:
                session.delete(row)

    def clear(self) -> None:
        with self.sessions.begin() as session:
            session.execute(delete(FirewallNonceRow))


class SqlAlchemyFirewallStore:
    def __init__(self, database_url: str, *, request_factory: Callable[[Any], Any], decision_factory: Callable[[Any], Any]):
        self.lock = RLock()
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine = create_engine(database_url, pool_pre_ping=True, connect_args=connect_args)
        StateBase.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine, expire_on_commit=False)
        model_encode = lambda value: value.model_dump(mode="json")
        self.requests = SqlMapping(self.sessions, "requests", model_encode, request_factory)
        self.decisions = SqlMapping(self.sessions, "decisions", model_encode, decision_factory)
        identity = lambda value: value
        self.evidence = SqlMapping(self.sessions, "evidence", identity, identity)
        self.executions = SqlMapping(self.sessions, "executions", identity, identity)
        self.consumed_nonces = SqlNonceSet(self.sessions)

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()
            self.decisions.clear()
            self.evidence.clear()
            self.executions.clear()
            self.consumed_nonces.clear()


def configured_database_url() -> str:
    return os.getenv("OLA_AGENT_FIREWALL_DATABASE_URL", "sqlite:///./ola-agent-firewall.db")
