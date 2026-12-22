"""Tests for the state storage, run against SQLite and PostgreSQL."""
import re

import pytest

from pim_db import PIMStateDB, StateDBError

TIMESTAMP = re.compile(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')
# Nothing listens on port 1
UNREACHABLE = 'postgresql://app:S3cretPw@127.0.0.1:1/pim'


class TestPimTeamMemberState:
    """Tests for the pim_team_members state table."""

    def test_save_and_get(self, db):
        db.save_pim_team_member('alice', 'copilot', 'entra-1', 'a@example.com', 'Alice')
        members = db.get_pim_team_members('copilot')
        assert len(members) == 1
        assert members[0]['github_login'] == 'alice'
        assert members[0]['team_slug'] == 'copilot'
        assert members[0]['entra_id'] == 'entra-1'

    def test_filters_by_team(self, db):
        db.save_pim_team_member('alice', 'copilot', 'e1', '', '')
        db.save_pim_team_member('bob', 'deploy', 'e2', '', '')
        assert [m['github_login'] for m in db.get_pim_team_members('copilot')] == ['alice']
        assert len(db.get_pim_team_members()) == 2

    def test_team_slug_is_case_insensitive(self, db):
        db.save_pim_team_member('alice', 'CoPilot', 'e1', '', '')
        assert len(db.get_pim_team_members('copilot')) == 1

    def test_same_user_in_two_teams(self, db):
        db.save_pim_team_member('alice', 'copilot', 'e1', '', '')
        db.save_pim_team_member('alice', 'deploy', 'e1', '', '')
        assert len(db.get_pim_team_members()) == 2

    def test_remove_is_scoped_to_team(self, db):
        db.save_pim_team_member('alice', 'copilot', 'e1', '', '')
        db.save_pim_team_member('alice', 'deploy', 'e1', '', '')
        db.remove_pim_team_member('alice', 'copilot')
        assert [m['team_slug'] for m in db.get_pim_team_members()] == ['deploy']

    def test_managed_teams(self, db):
        db.save_pim_team_member('alice', 'copilot', 'e1', '', '')
        db.save_pim_team_member('bob', 'copilot', 'e2', '', '')
        db.save_pim_team_member('bob', 'deploy', 'e2', '', '')
        assert sorted(db.get_pim_managed_teams()) == ['copilot', 'deploy']


class TestPromotedOwnerState:

    def test_save_get_remove(self, db):
        db.save_promoted_user('alice', 'e1', 'a@example.com', 'Alice')
        [user] = db.get_promoted_users()
        assert TIMESTAMP.fullmatch(user.pop('promoted_at'))
        assert user == {'github_login': 'alice', 'entra_id': 'e1',
                        'email': 'a@example.com', 'display_name': 'Alice'}
        assert db.is_user_promoted('alice') is True
        assert db.get_promoted_count() == 1
        db.remove_promoted_user('alice')
        assert db.get_promoted_users() == []
        assert db.is_user_promoted('alice') is False
        assert db.get_promoted_count() == 0

    def test_save_twice_updates_the_row(self, db):
        db.save_promoted_user('alice', 'e1', '', 'Old')
        db.save_promoted_user('alice', 'e2', '', 'New')
        [user] = db.get_promoted_users()
        assert (user['entra_id'], user['display_name']) == ('e2', 'New')

    def test_team_member_upsert_and_timestamp(self, db):
        db.save_pim_team_member('alice', 'copilot', 'e1', '', 'Old')
        db.save_pim_team_member('alice', 'copilot', 'e1', '', 'New')
        [row] = db.get_pim_team_members()
        assert row['display_name'] == 'New'
        assert TIMESTAMP.fullmatch(row['added_at'])

    def test_state_survives_reconnect(self, db):
        db.save_promoted_user('alice', 'e1', '', '')
        db.close()
        db.close()
        db.connect()
        assert db.is_user_promoted('alice')

    def test_failed_statement_does_not_poison_the_connection(self, db):
        with pytest.raises(Exception):
            db.save_promoted_user('alice', object(), '', '')
        db.save_promoted_user('bob', 'e2', '', '')
        assert [u['github_login'] for u in db.get_promoted_users()] == ['bob']


class TestBackendSelection:

    def test_empty_database_url_means_sqlite(self, monkeypatch, tmp_path):
        monkeypatch.setenv('DATABASE_URL', '')
        db = PIMStateDB(str(tmp_path / 'state.db'))
        db.connect()
        db.close()
        assert (tmp_path / 'state.db').exists()

    def test_database_url_needs_no_data_directory(self, monkeypatch, pg_url, tmp_path):
        monkeypatch.setenv('DATABASE_URL', pg_url)
        db = PIMStateDB(str(tmp_path / 'missing-dir' / 'state.db'))
        db.connect()
        db.close()
        assert not (tmp_path / 'missing-dir').exists()


class TestPostgresConnection:

    @pytest.fixture
    def pg(self, monkeypatch, pg_url):
        monkeypatch.setenv('DATABASE_URL', pg_url)
        db = PIMStateDB('unused')
        db.connect()
        yield db
        db.close()

    def kill_backends(self, url):
        import psycopg
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute('SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity '
                         'WHERE datname = current_database() AND pid <> pg_backend_pid()')

    def test_reconnects_after_dropped_connection(self, pg, pg_url):
        pg.save_promoted_user('alice', 'e1', '', '')
        self.kill_backends(pg_url)
        assert [u['github_login'] for u in pg.get_promoted_users()] == ['alice']
        self.kill_backends(pg_url)
        pg.save_promoted_user('bob', 'e2', '', '')
        assert pg.get_promoted_count() == 2

    def test_no_transaction_stays_open(self, pg, pg_url):
        import psycopg
        pg.get_promoted_users()
        with psycopg.connect(pg_url) as conn:
            states = conn.execute(
                'SELECT state FROM pg_stat_activity WHERE datname = current_database() '
                'AND pid <> pg_backend_pid()').fetchall()
        assert states == [('idle',)]

    def test_outage_raises_instead_of_returning_empty(self, pg, monkeypatch, pg_url):
        pg.save_promoted_user('alice', 'e1', '', '')
        pg.database_url = UNREACHABLE
        self.kill_backends(pg_url)
        for call in (pg.get_promoted_users, pg.get_pim_team_members,
                     pg.get_pim_managed_teams, pg.get_promoted_count, pg.ping):
            with pytest.raises(StateDBError):
                call()


@pytest.mark.parametrize('url', [
    UNREACHABLE,
    'postgresql://app:S3cretPw@nonexistent.invalid:5432/pim',
    'postgresql://app:S3cret@Pw@127.0.0.1:1/pim',
    'postgresql://app:S3cret%Pw@127.0.0.1:1/pim',
    'postgresql://app:S3cretPw@127.0.0.1:port/pim',
    'S3cretPw',
])
def test_connection_errors_never_contain_the_password(url, monkeypatch, caplog):
    monkeypatch.setenv('DATABASE_URL', url)
    caplog.set_level('DEBUG')
    db = PIMStateDB('unused')
    with pytest.raises(StateDBError) as error:
        db.connect()
    text = f'{error.value} {caplog.text}'
    assert 'S3cret' not in text and 'Pw@' not in text
    assert error.value.__suppress_context__
