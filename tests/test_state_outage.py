"""The syncs must not revoke or forget anything while the state is unavailable."""
import pytest

import sync as sync_module
from pim_db import PIMStateDB, StateDBError
from test_pim_teams import FakeAAD, FakeGitHub, member, tracked_logins, wire
from test_state_db import UNREACHABLE


class FakeOrg(FakeGitHub):

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.roles = []
        self.removed_from_org = []

    def set_member_role(self, login, role):
        self.roles.append((login, role))

    def list_owners(self):
        return ['root', 'other']

    def list_users(self):
        return ['alice', 'bob']

    def remove_user(self, login):
        self.removed_from_org.append(login)

    def invite_user(self, login):
        pass

    def list_repos(self):
        return []


class FullSyncAAD(FakeAAD):

    async def list_groups(self, prefix):
        return [{'id': 'g1', 'display_name': 'github_dev'}]

    async def list_group_members_by_id(self, group_id):
        return []


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setenv('PIM_TEAMS', 'github_pim_copilot:copilot')
    monkeypatch.setenv('PIM_STATE_FILE', str(tmp_path / 'state.db'))
    monkeypatch.setenv('PIM_NOTIFY_USERS', 'false')
    monkeypatch.setenv('GITHUB_ORG', 'testorg')
    for name in ('PIM_TEAMS_NEVER_REMOVE', 'PIM_NEVER_DEMOTE', 'SYNC_NEVER_REMOVE',
                 'PIM_OWNERS_GROUP', 'PIM_ALLOW_EMPTY_GROUP'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sync_module, 'GitHubAppTokenManager', lambda **kw: object())
    monkeypatch.setattr(sync_module, 'send_alert_email', lambda message: None)
    yield str(tmp_path / 'state.db')
    sync_module.reset_clients()


def full_sync_fakes(monkeypatch):
    gh = FakeOrg(teams=['dev'], team_members={'dev': ['alice']})
    wire(monkeypatch, gh, FullSyncAAD({'github_all': [member('alice'), member('bob')]}))
    return gh


@pytest.mark.asyncio
async def test_full_sync_removes_no_team_member_without_state(monkeypatch):
    monkeypatch.setenv('DATABASE_URL', UNREACHABLE)
    gh = full_sync_fakes(monkeypatch)
    errors = await sync_module.sync()
    assert gh.removed == []
    assert any('team state' in e for e in errors)


@pytest.mark.asyncio
async def test_full_sync_removes_as_before_with_readable_state(monkeypatch):
    gh = full_sync_fakes(monkeypatch)
    assert await sync_module.sync() == []
    assert gh.removed == [('dev', 'alice')]


@pytest.mark.asyncio
@pytest.mark.parametrize('run', ['sync_pim_owners', 'sync_pim_teams'])
async def test_pim_sync_touches_nothing_when_unreachable(monkeypatch, run):
    monkeypatch.setenv('DATABASE_URL', UNREACHABLE)
    gh = FakeOrg(org_members={'alice'}, team_members={'copilot': ['bob']})
    wire(monkeypatch, gh, FakeAAD({'github_pim_owners': [member('alice')],
                                   'github_pim_copilot': [member('alice')]}))
    errors = await getattr(sync_module, run)()
    assert errors and 'CRITICAL' in errors[0]
    assert (gh.roles, gh.added, gh.removed) == ([], [], [])


@pytest.mark.asyncio
@pytest.mark.parametrize('run', ['sync_pim_owners', 'sync_pim_teams'])
async def test_nothing_is_granted_once_the_state_stops_answering(monkeypatch, run):
    def fail(self):
        raise StateDBError('down')
    monkeypatch.setattr(PIMStateDB, 'ping', fail)
    gh = FakeOrg(org_members={'alice'})
    wire(monkeypatch, gh, FakeAAD({'github_pim_owners': [member('alice')],
                                   'github_pim_copilot': [member('alice')]}))
    errors = await getattr(sync_module, run)()
    assert errors
    assert (gh.roles, gh.added) == ([], [])


@pytest.mark.asyncio
async def test_team_grant_is_undone_when_it_cannot_be_recorded(monkeypatch, env):
    def fail(self, **kwargs):
        raise StateDBError('down')
    monkeypatch.setattr(PIMStateDB, 'save_pim_team_member', fail)
    gh = FakeOrg(org_members={'alice'})
    wire(monkeypatch, gh, FakeAAD({'github_pim_copilot': [member('alice')]}))
    errors = await sync_module.sync_pim_teams()
    assert errors
    assert gh.team_members['copilot'] == []
    assert tracked_logins(env) == []
