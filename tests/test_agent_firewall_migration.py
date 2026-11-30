from pathlib import Path
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"ola_firewall_state", "ola_firewall_consumed_nonce"}


def config_for(url: str) -> Config:
    config = Config(toml_file=ROOT / "pyproject.toml")
    config.set_main_option("sqlalchemy.url", url)
    return config


def test_upgrade_and_downgrade_firewall_state(tmp_path):
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = config_for(url)
    engine = create_engine(url)
    try:
        assert EXPECTED.isdisjoint(set(inspect(engine).get_table_names()))
        command.upgrade(config, "head")
        assert EXPECTED.issubset(set(inspect(engine).get_table_names()))
        command.downgrade(config, "base")
        assert EXPECTED.isdisjoint(set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()
