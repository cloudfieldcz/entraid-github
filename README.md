# github - Entra ID sync

## Idea behind

For GitHub Free plan or Team plan, you can't use SAML SSO. So you can't use Entra ID for authentication. This script will sync users from Entra ID to GitHub.

## How it works

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ENTRA ID (Azure AD)                            │
│                                                                             │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐              │
│  │  github_all     │  │  github_devs    │  │  github_admins  │   ...        │
│  │  (dynamic)      │  │                 │  │                 │              │
│  ├─────────────────┤  ├─────────────────┤  ├─────────────────┤              │
│  │ user1           │  │ user1           │  │ user3           │              │
│  │ user2           │  │ user2           │  │                 │              │
│  │ user3           │  │                 │  │                 │              │
│  │ (postalCode=    │  │                 │  │                 │              │
│  │  github_login)  │  │                 │  │                 │              │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘              │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │
                                    │  sync.py
                                    │  (scheduled via cron/k8s job)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              GITHUB ORGANIZATION                            │
│                                                                             │
│  MEMBERS:                        TEAMS:                                     │
│  ┌─────────────────┐             ┌─────────────────┐  ┌─────────────────┐   │
│  │ github_login1   │             │  all            │  │  devs           │   │
│  │ github_login2   │             ├─────────────────┤  ├─────────────────┤   │
│  │ github_login3   │             │ github_login1   │  │ github_login1   │   │
│  └─────────────────┘             │ github_login2   │  │ github_login2   │   │
│                                  │ github_login3   │  └─────────────────┘   │
│  REPOSITORIES:                   └─────────────────┘                        │
│  ┌─────────────────┐                    │                                   │
│  │ repo1           │◄───────────────────┘ (pull permission)                 │
│  │ repo2           │◄───────────────────┘                                   │
│  │ repo3           │◄───────────────────┘                                   │
│  │ aida-secret     │  (ignored via READALL_IGNORE_PREFIXES)                 │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Sync Process

1. **User Sync**: Users in `github_all` group are synced to GitHub organization
   - Users in Entra ID but not in GitHub → invited
   - Users in GitHub but not in Entra ID → removed

2. **Team Sync**: Groups starting with `github_` are synced to GitHub teams
   - Group `github_devs` → Team `devs`
   - Group `github_admins` → Team `admins`
   - Teams are created if they don't exist
   - PIM groups (`PIM_OWNERS_GROUP`, `PIM_TEAMS`) are skipped, and members granted access through
     the PIM team sync are kept in their team

3. **Read-All Permissions**: Team specified in `READALL_TEAM` (default: `all`) gets `pull` permission on all repositories
   - Excludes archived repositories
   - Excludes repos matching `READALL_IGNORE_REPOS` or `READALL_IGNORE_PREFIXES`

### User Mapping

We use the `postalCode` property in Entra ID to store GitHub username. This is not ideal, but it's the only way to store custom information in Entra ID without additional licensing.

The `github_all` group should be a dynamic group with rule like:
```
(user.postalCode -ne null) and (user.accountEnabled -eq true)
```

## PIM Owner Sync (Privileged Identity Management)

GitHub Team license doesn't have native PIM like Azure/Entra ID. This feature enables temporary elevation of users to GitHub Organization Owner via Entra ID PIM.

For temporary **team** membership (e.g. ad-hoc access to the `copilot` team) see
[PIM Team Membership Sync](#pim-team-membership-sync-ad-hoc-team-access).

### How PIM Sync Works

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ENTRA ID                                       │
│                                                                             │
│  ┌─────────────────────────────┐      ┌─────────────────────────────┐       │
│  │  github_pim_owners          │      │  Entra ID PIM               │       │
│  │  (security group)           │◄─────│  (user activates role)      │       │
│  ├─────────────────────────────┤      └─────────────────────────────┘       │
│  │ user1 (active PIM)          │                                            │
│  │ user2 (active PIM)          │                                            │
│  └─────────────────────────────┘                                            │
└────────────────────────────────────────┬────────────────────────────────────┘
                                         │
                                         │  sync.py --mode pim-owners
                                         │  (runs continuously, 30s interval)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SYNC PROCESS                                      │
│  ┌─────────────────────────────┐                                            │
│  │  State DB: promoted_owners  │  ← Tracks users WE promoted                │
│  ├─────────────────────────────┤                                            │
│  │ user1_gh (promoted by us)   │                                            │
│  │ user2_gh (promoted by us)   │                                            │
│  └─────────────────────────────┘                                            │
│                                                                             │
│  Logic: Only demote users in our DB that are no longer in PIM group         │
└────────────────────────────────────────┬────────────────────────────────────┘
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         GITHUB ORGANIZATION                                 │
│                                                                             │
│  OWNERS (role=admin):                  NEVER TOUCHED (not in our DB):       │
│  ┌─────────────────────────────┐       ┌─────────────────────────────┐      │
│  │ user1_gh (from PIM)         │       │ break-glass-admin           │      │
│  │ user2_gh (from PIM)         │       │ service-account             │      │
│  │ break-glass-admin           │       │ manual-owner                │      │
│  │ service-account             │       └─────────────────────────────┘      │
│  └─────────────────────────────┘                                            │
│                                                                             │
│  MEMBERS (role=member):                                                     │
│  ┌─────────────────────────────┐                                            │
│  │ user3_gh (regular member)   │                                            │
│  │ user4_gh (PIM expired)      │  ← demoted because was in our DB           │
│  └─────────────────────────────┘                                            │
└─────────────────────────────────────────────────────────────────────────────┘
```

### User Workflow

1. User needs owner privileges on GitHub
2. Activates PIM role in Entra ID (e.g., "GitHub Owner")
3. PIM adds user to `github_pim_owners` group
4. Within 30 seconds, sync detects the change
5. User is promoted to GitHub Organization Owner
6. User receives email notification about the promotion
7. After PIM expires, user is removed from the group
8. Within 30 seconds, user is demoted back to member
9. User receives email notification about the demotion

### Stateful Approach - Safety by Design

Unlike traditional whitelisting, PIM sync uses a **stateful approach**:
- We track which users **we promoted** in the state database (see [State Storage](#state-storage))
- We **only demote users that we promoted**
- This provides implicit protection for:
  - Break-glass accounts (we never promoted them)
  - Service accounts (we never promoted them)
  - Manual owner assignments (we never promoted them)
- No whitelist configuration needed
- No risk of accidental mass demotion due to config errors

### State Storage

The operator chooses where the state lives:

| `DATABASE_URL` | Backend |
|----------------|---------|
| unset or empty (default) | SQLite file at `PIM_STATE_FILE` |
| `postgresql://user:password@host:5432/db?sslmode=require` | PostgreSQL |

Switching the backend starts with an empty state: switch when no PIM elevation is active, otherwise
a user promoted before the switch is not demoted automatically. The same applies to team memberships.

The tables are created on connect. With PostgreSQL no data directory or volume is needed.
Percent-encode special characters in the password (`@` is `%40`).

If the database cannot be reached, nobody is promoted, demoted, added to a team or removed from one
by the PIM syncs, and an alert is sent. With PostgreSQL the full sync then also removes no team
member (organization membership is synced as usual). With SQLite the full sync logs the error and
continues without PIM protection.

To run the storage tests against PostgreSQL too, point `TEST_DATABASE_URL` at a throwaway database
(its state tables are dropped):

```bash
TEST_DATABASE_URL=postgresql://postgres:password@127.0.0.1:5432/test python -m pytest
```

### Safety Mechanisms

1. **Minimum Owner Count**: Never reduces owner count below 1
2. **Empty PIM Group Protection**: By default, empty group is treated as error (configurable via `PIM_ALLOW_EMPTY_GROUP`)
3. **Fail-Safe on Errors**: API errors prevent any demotions
4. **Database Loss Protection**: If DB is lost, no demotions occur (alert sent)
5. **Audit Logging**: All owner changes logged with timestamp, user, and trigger

**Note on Empty Groups**: The stateful approach means break-glass accounts are always protected (they're never in our database). The empty group check protects against config errors and API issues. Set `PIM_ALLOW_EMPTY_GROUP=true` if you want to allow demoting all promoted users when the PIM group is legitimately empty.

**Extra Safety: Never-Demote Whitelist**: Use `PIM_NEVER_DEMOTE` to specify GitHub usernames that should never be demoted, even if they're in the database. This provides defense-in-depth for critical accounts like break-glass administrators. Example:
```bash
PIM_NEVER_DEMOTE=break-glass-admin,emergency-owner,svc-github-admin
```

### PIM Sync Commands

```bash
# Single run of PIM owner sync
python sync.py --mode pim-owners

# Single run of PIM team membership sync
python sync.py --mode pim-teams

# Both PIM syncs in one process (recommended - single state writer)
python sync.py --mode pim

# Continuous run with 30-second interval (default for deployment)
python sync.py --mode pim --continuous --interval 30

# Custom interval (e.g., 60 seconds)
python sync.py --mode pim --continuous --interval 60

# Regular full sync (unchanged)
python sync.py
```

### PIM Configuration

Add these environment variables to your `.env` file:

```bash
# PIM Owner sync configuration
PIM_OWNERS_GROUP=github_pim_owners              # Entra ID group for PIM owners
PIM_STATE_FILE=/data/pim_state.db               # SQLite file for tracking promoted users
# Set to use PostgreSQL instead of SQLite
DATABASE_URL=
PIM_NOTIFY_USERS=true                           # Send email to users on role change
PIM_ALLOW_EMPTY_GROUP=false                     # Allow empty PIM group (will demote all promoted users)
PIM_NEVER_DEMOTE=break-glass-admin,svc-account  # Comma-separated GitHub usernames to never demote

# PIM Team membership sync configuration (see "PIM Team Membership Sync" below)
PIM_TEAMS=github_pim_copilot:copilot            # aad_group:github_team pairs, comma-separated
PIM_TEAMS_ALLOW_EMPTY_GROUP=true                # Empty group is normal for ad-hoc access
PIM_TEAMS_NEVER_REMOVE=                         # GitHub usernames to never remove from a PIM team
SYNC_IGNORE_PIM_GROUPS=true                     # Full sync ignores PIM groups (no team created for them)
```

### Deployment with Docker Compose

Use the provided `docker-compose.yml`:

```bash
# Start PIM sync service (runs continuously)
docker-compose up -d pim-sync

# Run full sync once
docker-compose run --rm sync

# View PIM sync logs
docker-compose logs -f pim-sync

# Stop PIM sync
docker-compose down
```

The `pim-sync` service runs `--mode pim`, i.e. both the owner sync and the team membership sync in
a single process (one state writer). It includes:
- Automatic restart on failure
- Health check monitoring (alerts if sync hasn't run in 2 minutes)
- Persistent volume for the SQLite database (unused with `DATABASE_URL`)
- Graceful shutdown handling (SIGTERM)

### IMPORTANT: postalCode Security

The security of this system depends on users **NOT** being able to modify their own `postalCode` attribute in Entra ID.

**Why this matters:**
- If a malicious user can modify their `postalCode` to match an existing GitHub username
- They could get added to `github_pim_owners` group
- And gain owner access to the organization

**Recommendation:** Periodically audit Entra ID permissions to ensure `postalCode` write access remains restricted to admins only.

## PIM Team Membership Sync (ad-hoc team access)

The same just-in-time mechanism applied to **GitHub team membership** instead of org ownership.
The primary use case is the `copilot` team: an Entra ID PIM group grants temporary membership,
which is how a Copilot seat is handed out ad hoc without a permanent assignment.

Each entry in `PIM_TEAMS` maps one Entra ID PIM group to one GitHub team, so multiple teams
can be driven independently (`copilot`, `deploy`, …).

### How it works

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ENTRA ID                                       │
│  ┌─────────────────────────────┐      ┌─────────────────────────────┐       │
│  │  github_pim_copilot         │◄─────│  Entra ID PIM               │       │
│  │  (security group)           │      │  (user activates role)      │       │
│  ├─────────────────────────────┤      └─────────────────────────────┘       │
│  │ user1 (active PIM)          │                                            │
│  └─────────────────────────────┘                                            │
└────────────────────────────────────────┬────────────────────────────────────┘
                                         │  sync.py --mode pim-teams
                                         │  (runs continuously, 30s interval)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SYNC PROCESS                                      │
│  ┌──────────────────────────────────────┐                                   │
│  │  State DB: pim_team_members          │  ← Tracks memberships WE granted  │
│  ├──────────────────────────────────────┤                                   │
│  │ user1_gh  →  copilot                 │                                   │
│  └──────────────────────────────────────┘                                   │
│                                                                             │
│  Logic: only remove members in our DB that are no longer in the PIM group   │
└────────────────────────────────────────┬────────────────────────────────────┘
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    GITHUB TEAM "copilot"                                    │
│  PIM-granted (tracked, expire automatically):   Permanent (never touched):   │
│  ┌─────────────────────────────┐       ┌─────────────────────────────┐      │
│  │ user1_gh (from PIM)         │       │ user9_gh (from github_copilot)│    │
│  └─────────────────────────────┘       │ manual-member               │      │
│                                        └─────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
```

### User Workflow

1. User needs access to the `copilot` team
2. Activates the PIM role in Entra ID
3. PIM adds the user to `github_pim_copilot`
4. Within 30 seconds, sync adds the user to the GitHub `copilot` team
5. User receives an email notification
6. After PIM expires, the user is removed from the group
7. Within 30 seconds, sync removes the user from the team and notifies them

### Stateful Approach - Safety by Design

Same principle as the owner sync: we track which memberships **we granted** in
`pim_team_members` and **only remove those**. Consequences worth knowing:

- **Permanent members are never taken over.** If a user is already in the team when the sync
  runs (e.g. granted through the `github_copilot` group in the full sync), the sync does not
  record them and therefore never removes them when their PIM session expires.
- **Full sync does not revoke PIM access.** The full sync reads `pim_team_members` and excludes
  those users from team removals, so PIM-granted membership survives a full sync run.
- **PIM groups do not become teams.** With `SYNC_IGNORE_PIM_GROUPS=true` (default), the full sync
  skips groups listed in `PIM_TEAMS` and `PIM_OWNERS_GROUP`, so no `pim_copilot` team is created.
  Set it to `false` to restore the previous behaviour.
- **Manual removals self-heal.** If a tracked user is removed from the team by hand while PIM is
  still active, the next cycle re-adds them; if PIM has already expired, the stale tracking row is
  just cleared.

### Safety Mechanisms

1. **Org Membership Required**: Users not in the organization are skipped, so the sync never
   consumes a seat by inviting someone through a team assignment
2. **Missing Group Is an Error**: A group name that does not resolve in Entra ID is reported as an
   error and causes no removals (protects against typos in `PIM_TEAMS`)
3. **Empty Group Handling**: `PIM_TEAMS_ALLOW_EMPTY_GROUP` defaults to `true` because an empty group
   is the normal resting state for ad-hoc access. Set it to `false` to treat an empty group as an
   API error and block all removals
4. **Never-Remove Whitelist**: `PIM_TEAMS_NEVER_REMOVE` keeps listed users in the team even if
   tracked and expired
5. **Per-Group Isolation**: A failure on one group does not block the other configured groups
6. **Database Loss Protection**: If the DB is lost, no removals occur (alert sent)
7. **Audit Logging**: All team changes logged as `AUDIT: action=team_added|team_removed`

### Configuration

```bash
# Mapping: Entra ID group -> GitHub team slug (always explicit)
PIM_TEAMS=github_pim_copilot:copilot

# Multiple teams
PIM_TEAMS=github_pim_copilot:copilot,github_pim_deploy:deploy
```

Entries without both parts are ignored with a warning.

The target team is created if it does not exist. Notifications reuse `PIM_NOTIFY_USERS` and
`ALERT_EMAIL_URL`, and state is stored in the same database as the owner sync (see [State Storage](#state-storage)).

### Copilot seats

Assign Copilot seats to the **`copilot` team** in GitHub's Copilot billing settings
(*Settings → Copilot → Access*). The sync manages team membership only; seat assignment then
follows the team automatically.

## Known limitations

- Script cannot manipulate with GitHub seats, so you need to have enough seats for all users
- No support for GitHub Enterprise (only Free/Team plans)
- User mapping relies on `postalCode` field (not ideal but works)
- PIM sync requires a persistent state database (SQLite volume or PostgreSQL), and it must be backed up

## Configuration

### GitHub App Setup

This script uses a GitHub App for authentication instead of a personal access token (PAT). This provides better security with short-lived tokens (1 hour) and granular permissions.

#### Creating the GitHub App

1. Go to your organization: `https://github.com/organizations/YOUR_ORG/settings/apps`
2. Click "New GitHub App"
3. Configure the app:
   - **GitHub App name**: e.g., `entraid-sync`
   - **Homepage URL**: any valid URL
   - **Webhook**: uncheck "Active" (not needed)

4. Set **Repository permissions**:
   | Permission | Access |
   |------------|--------|
   | Administration | Read and write |
   | Metadata | Read-only |

5. Set **Organization permissions**:
   | Permission | Access |
   |------------|--------|
   | Members | Read and write |
   | Administration | Read and write |

   **Note on permissions:**
   - **Organization: Members** - invite/remove users, manage team memberships
   - **Organization: Administration** - create teams
   - **Repository: Administration** - set team permissions on repositories
   - **Repository: Metadata** - list repositories (required for repo operations)

6. Click "Create GitHub App"

7. Note the **App ID** from the app's settings page

8. Generate a **Private key**:
   - Scroll down to "Private keys" section
   - Click "Generate a private key"
   - Save the downloaded `.pem` file

9. Install the app on your organization:
   - Go to "Install App" in the left sidebar
   - Select your organization
   - Note the **Installation ID** from the URL: `https://github.com/organizations/YOUR_ORG/settings/installations/INSTALLATION_ID`

### Environment Variables

Create a `.env` file with the following content:

```bash
# GitHub App configuration
GITHUB_APP_ID=123456                    # App ID from GitHub App settings
GITHUB_APP_INSTALLATION_ID=987654       # Installation ID (from URL after installing the app)
GITHUB_APP_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----
...your private key content...
-----END RSA PRIVATE KEY-----"
GITHUB_ORG=your_github_org              # Github organization name

# Entra ID configuration
AZURE_TENANT_ID=your_azure_tenant_id    # Entra ID tenant ID
AZURE_CLIENT_ID=your_azure_client_id    # Entra ID application client ID
AZURE_CLIENT_SECRET=your_azure_client_secret # Entra ID application secret

# Alerting configuration
ALERT_EMAIL_URL=your_alert_email_url    # URL for sending alerts
ALERT_EMAIL_RECIPIENT=your_alert_email_recipient # Email for sending alerts

# Read-all team permissions (optional)
READALL_TEAM=all                        # Team to grant read access (default: "all")
READALL_IGNORE_REPOS=secret-repo        # Comma-separated list of repos to skip
READALL_IGNORE_PREFIXES=secret-repo,another-private-repo # Comma-separated prefixes to skip (case-insensitive)

# Full sync safety (optional)
SYNC_NEVER_REMOVE=break-glass-admin     # Comma-separated GitHub logins never removed from org in full sync
```

**Note**: For the private key in environment variables, you can either:
- Include the full PEM content with newlines (as shown above)
- Or use escaped newlines: `GITHUB_APP_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"`

## How to build

```bash
docker build -t YOUR_DOCKER_IMAGE_NAME .
```

## How to use

### Using Docker Compose (Recommended)

```bash
# Start PIM sync service (runs continuously in background)
docker-compose up -d pim-sync

# Run full sync once (can be scheduled via cron)
docker-compose run --rm sync

# View PIM sync logs
docker-compose logs -f pim-sync

# Stop all services
docker-compose down
```

### Using Docker directly

```bash
# Full sync (can be scheduled in cron)
docker run -it --rm -v $(pwd)/.env:/app/.env -w /app YOUR_DOCKER_IMAGE_NAME python sync.py

# PIM sync - owners + teams (single run)
docker run -it --rm -v $(pwd)/.env:/app/.env -v pim-data:/data -w /app YOUR_DOCKER_IMAGE_NAME python sync.py --mode pim

# PIM sync - owners + teams (continuous)
docker run -it --rm -v $(pwd)/.env:/app/.env -v pim-data:/data -w /app YOUR_DOCKER_IMAGE_NAME python sync.py --mode pim --continuous --interval 30
```
