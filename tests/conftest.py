import os

import pytest

from pim_db import PIMStateDB

TABLES = ('promoted_owners', 'pim_team_members')


@pytest.fixture(autouse=True)
def _no_database_url(monkeypatch):
    """A DATABASE_URL from the developer's environment must never reach a test."""
    monkeypatch.delenv('DATABASE_URL', raising=False)


@pytest.fixture
def pg_url(monkeypatch):
    """A throwaway PostgreSQL database; its state tables are dropped."""
    url = os.getenv('TEST_DATABASE_URL')
    if not url:
        pytest.skip('TEST_DATABASE_URL is not set')
    import psycopg
    with psycopg.connect(url, autocommit=True) as conn:
        for table in TABLES:
            conn.execute(f'DROP TABLE IF EXISTS {table}')
    return url


@pytest.fixture(params=['sqlite', 'postgres'])
def db(request, monkeypatch, tmp_path):
    if request.param == 'postgres':
        monkeypatch.setenv('DATABASE_URL', request.getfixturevalue('pg_url'))
    db = PIMStateDB(str(tmp_path / 'state.db'))
    db.connect()
    yield db
    db.close()
