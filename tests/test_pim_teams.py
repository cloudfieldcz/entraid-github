"""Tests for PIM team membership sync."""
import pytest

import sync as sync_module
from pim_db import PIMStateDB
from sync import (parse_pim_teams, get_pim_group_names, sync_pim_teams,
                  load_pim_protected_team_members)


@pytest.fixture(autouse=True)
def _isolate_clients():
    """Never let a cached client leak between tests."""
    sync_module.reset_clients()
    yield
    sync_module.reset_clients()


class TestParsePimTeams:
    """Tests for PIM_TEAMS configuration parsing."""

    def test_explicit_mapping(self):
        assert parse_pim_teams('github_pim_copilot:copilot') == [('github_pim_copilot', 'copilot')]

    def test_entry_without_team_slug_is_ignored(self):
        assert parse_pim_teams('github_pim_copilot') == []

    def test_multiple_entries_and_whitespace(self):
        result = parse_pim_teams(' github_pim_copilot : copilot , github_pim_deploy:Deploy ')
        assert result == [('github_pim_copilot', 'copilot'), ('github_pim_deploy', 'deploy')]

    def test_team_slug_is_lowercased(self):
        assert parse_pim_teams('github_pim_x:COPILOT') == [('github_pim_x', 'copilot')]

    def test_empty_config(self):
        assert parse_pim_teams('') == []

    def test_duplicate_team_is_ignored(self):
        result = parse_pim_teams('github_pim_a:copilot,github_pim_b:copilot')
        assert result == [('github_pim_a', 'copilot')]

    def test_entry_without_group_name_is_ignored(self):
        assert parse_pim_teams(':copilot') == []

    def test_reads_env_when_no_argument(self, monkeypatch):
        monkeypatch.setenv('PIM_TEAMS', 'github_pim_copilot:copilot')
        assert parse_pim_teams() == [('github_pim_copilot', 'copilot')]


class TestGetPimGroupNames:
    """Tests for collecting the PIM-managed Entra ID group names."""

    def test_includes_owners_and_team_groups(self, monkeypatch):
        monkeypatch.setenv('PIM_OWNERS_GROUP', 'github_pim_owners')
        monkeypatch.setenv('PIM_TEAMS', 'github_PIM_copilot:copilot')
        assert get_pim_group_names() == {'github_pim_owners', 'github_pim_copilot'}


class TestPimTeamMemberState:
    """Tests for the pim_team_members state table."""

    @pytest.fixture
    def db(self, tmp_path):
        db = PIMStateDB(str(tmp_path / 'state.db'))
        db.connect()
        yield db
        db.close()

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


class TestLoadPimProtectedTeamMembers:
    """Tests for the state the full sync uses to protect PIM-granted members."""

    def test_returns_empty_without_config(self, monkeypatch, tmp_path):
        monkeypatch.setenv('PIM_TEAMS', '')
        monkeypatch.setenv('PIM_STATE_FILE', str(tmp_path / 'state.db'))
        assert load_pim_protected_team_members() == {}

    def test_returns_logins_grouped_by_team_lowercased(self, monkeypatch, tmp_path):
        db_path = str(tmp_path / 'state.db')
        db = PIMStateDB(db_path)
        db.connect()
        db.save_pim_team_member('Alice', 'copilot', 'e1', '', '')
        db.save_pim_team_member('Bob', 'copilot', 'e2', '', '')
        db.save_pim_team_member('Bob', 'deploy', 'e2', '', '')
        db.close()

        monkeypatch.setenv('PIM_TEAMS', 'github_pim_copilot:copilot')
        monkeypatch.setenv('PIM_STATE_FILE', db_path)

        assert load_pim_protected_team_members() == {
            'copilot': {'alice', 'bob'},
            'deploy': {'bob'},
        }

    def test_unreadable_state_is_not_fatal(self, monkeypatch, tmp_path):
        monkeypatch.setenv('PIM_TEAMS', 'github_pim_copilot:copilot')
        monkeypatch.setenv('PIM_STATE_FILE', str(tmp_path / 'missing-dir' / 'state.db'))
        assert load_pim_protected_team_members() == {}


class FakeGitHub:
    """Minimal in-memory stand-in for GitHubOrgManager."""

    def __init__(self, teams=None, team_members=None, org_members=None):
        self.teams = teams if teams is not None else ['copilot']
        self.team_members = team_members if team_members is not None else {}
        self.org_members = org_members if org_members is not None else set()
        self.added = []
        self.removed = []
        self.created = []

    def list_teams(self):
        return list(self.teams)

    def create_team(self, name):
        self.created.append(name)
        self.teams.append(name)

    def get_team_members(self, slug):
        return list(self.team_members.get(slug, []))

    def is_org_member(self, login):
        return login in self.org_members

    def add_user_to_team(self, slug, login):
        self.added.append((slug, login))
        self.team_members.setdefault(slug, []).append(login)

    def remove_user_from_team(self, slug, login):
        self.removed.append((slug, login))
        self.team_members[slug] = [m for m in self.team_members[slug] if m != login]


class FakeAAD:
    """Minimal in-memory stand-in for AzureADGroupMembers."""

    def __init__(self, groups):
        self.groups = groups

    async def get_group_members(self, group_name):
        return self.groups.get(group_name)


@pytest.fixture
def pim_env(monkeypatch, tmp_path):
    """Configure a single copilot PIM team backed by a temp state DB."""
    monkeypatch.setenv('PIM_TEAMS', 'github_pim_copilot:copilot')
    monkeypatch.setenv('PIM_STATE_FILE', str(tmp_path / 'state.db'))
    monkeypatch.setenv('GITHUB_ORG', 'testorg')
    monkeypatch.setenv('PIM_NOTIFY_USERS', 'false')
    monkeypatch.setenv('PIM_TEAMS_ALLOW_EMPTY_GROUP', 'true')
    monkeypatch.delenv('PIM_TEAMS_NEVER_REMOVE', raising=False)
    monkeypatch.setattr(sync_module, 'GitHubAppTokenManager', lambda **kw: object())
    return str(tmp_path / 'state.db')


def wire(monkeypatch, gh, aad):
    """Point sync_pim_teams at the fake GitHub / Entra ID clients."""
    monkeypatch.setattr(sync_module, 'GitHubOrgManager', lambda tm, org: gh)
    monkeypatch.setattr(sync_module, 'AzureADGroupMembers', lambda **kw: aad)
    # Clients are cached for the process lifetime, so drop them to pick up the fakes
    sync_module.reset_clients()


def member(login, uid='e1', name=None):
    return {'id': uid, 'display_name': name or login, 'type': '#microsoft.graph.user',
            'github_username': login, 'email': f'{login}@example.com'}


def tracked_logins(db_path, team='copilot'):
    db = PIMStateDB(db_path)
    db.connect()
    try:
        return sorted(m['github_login'] for m in db.get_pim_team_members(team))
    finally:
        db.close()


class TestSyncPimTeams:
    """Tests for the sync_pim_teams flow."""

    @pytest.mark.asyncio
    async def test_no_config_is_noop(self, monkeypatch):
        monkeypatch.setenv('PIM_TEAMS', '')
        assert await sync_pim_teams() == []

    @pytest.mark.asyncio
    async def test_adds_active_pim_member(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))

        errors = await sync_pim_teams()

        assert errors == []
        assert gh.added == [('copilot', 'alice')]
        assert tracked_logins(pim_env) == ['alice']

    @pytest.mark.asyncio
    async def test_removes_member_after_pim_expiry(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
        await sync_pim_teams()

        # PIM session expired - group is now empty
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': []}))
        errors = await sync_pim_teams()

        assert errors == []
        assert gh.removed == [('copilot', 'alice')]
        assert tracked_logins(pim_env) == []

    @pytest.mark.asyncio
    async def test_does_not_take_over_permanent_member(self, monkeypatch, pim_env):
        """A user already in the team is left alone and never tracked."""
        gh = FakeGitHub(team_members={'copilot': ['bob']}, org_members={'bob'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('bob')]}))
        await sync_pim_teams()

        assert gh.added == []
        assert tracked_logins(pim_env) == []

        # PIM expires - bob keeps his permanent membership
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': []}))
        await sync_pim_teams()

        assert gh.removed == []
        assert gh.team_members['copilot'] == ['bob']

    @pytest.mark.asyncio
    async def test_skips_user_not_in_org(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members=set())
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('carol')]}))

        errors = await sync_pim_teams()

        assert errors == []
        assert gh.added == []
        assert tracked_logins(pim_env) == []

    @pytest.mark.asyncio
    async def test_skips_user_without_github_username(self, monkeypatch, pim_env):
        no_login = member('dave')
        no_login['github_username'] = None
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'dave'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [no_login]}))

        errors = await sync_pim_teams()

        assert errors == []
        assert gh.added == []

    @pytest.mark.asyncio
    async def test_creates_missing_team(self, monkeypatch, pim_env):
        gh = FakeGitHub(teams=[], team_members={}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))

        await sync_pim_teams()

        assert gh.created == ['copilot']
        assert gh.added == [('copilot', 'alice')]

    @pytest.mark.asyncio
    async def test_missing_aad_group_is_an_error(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({}))

        errors = await sync_pim_teams()

        assert len(errors) == 1
        assert 'not found' in errors[0]
        assert gh.removed == []

    @pytest.mark.asyncio
    async def test_empty_group_blocked_when_not_allowed(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
        await sync_pim_teams()

        monkeypatch.setenv('PIM_TEAMS_ALLOW_EMPTY_GROUP', 'false')
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': []}))
        errors = await sync_pim_teams()

        assert len(errors) == 1
        assert gh.removed == []
        assert tracked_logins(pim_env) == ['alice']

    @pytest.mark.asyncio
    async def test_never_remove_whitelist(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
        await sync_pim_teams()

        monkeypatch.setenv('PIM_TEAMS_NEVER_REMOVE', 'Alice')
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': []}))
        await sync_pim_teams()

        assert gh.removed == []
        assert tracked_logins(pim_env) == ['alice']

    @pytest.mark.asyncio
    async def test_clears_tracking_when_removed_manually(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
        await sync_pim_teams()

        # Someone removed alice from the team by hand, then PIM expired
        gh.team_members['copilot'] = []
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': []}))
        errors = await sync_pim_teams()

        assert errors == []
        assert gh.removed == []
        assert tracked_logins(pim_env) == []

    @pytest.mark.asyncio
    async def test_readds_member_removed_from_team_while_active(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
        await sync_pim_teams()

        gh.team_members['copilot'] = []
        await sync_pim_teams()

        assert gh.added == [('copilot', 'alice'), ('copilot', 'alice')]
        assert tracked_logins(pim_env) == ['alice']

    @pytest.mark.asyncio
    async def test_one_broken_group_does_not_block_the_other(self, monkeypatch, pim_env):
        monkeypatch.setenv('PIM_TEAMS', 'github_pim_missing:ghost,github_pim_copilot:copilot')
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))

        errors = await sync_pim_teams()

        assert len(errors) == 1
        assert gh.added == [('copilot', 'alice')]

    @pytest.mark.asyncio
    async def test_add_failure_is_reported_and_not_tracked(self, monkeypatch, pim_env):
        gh = FakeGitHub(team_members={'copilot': []}, org_members={'alice'})

        def boom(slug, login):
            raise Exception('GitHub said no')
        gh.add_user_to_team = boom
        wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))

        errors = await sync_pim_teams()

        assert len(errors) == 1
        assert 'GitHub said no' in errors[0]
        assert tracked_logins(pim_env) == []
