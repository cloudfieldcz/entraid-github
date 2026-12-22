import requests
import asyncio
import os
import time
import jwt
import signal
from azure.identity.aio import ClientSecretCredential
from msgraph import GraphServiceClient
from msgraph.generated.groups.groups_request_builder import GroupsRequestBuilder
from dotenv import load_dotenv
import logging
from pim_db import PIMStateDB
from retry import async_retry_transient, retry_on_closed_transport

# log format with timestamp 
LOGLEVEL = os.environ.get('LOGLEVEL', 'INFO').upper()
logging.basicConfig(format='%(asctime)s - %(levelname)s - %(message)s', level=LOGLEVEL)

# Suppress logging for specific modules
logging.getLogger('azure.identity').setLevel(logging.WARNING)
logging.getLogger('msgraph').setLevel(logging.WARNING)
logging.getLogger('msgraph.generated.groups').setLevel(logging.WARNING)
# Suppress HTTP request/response logs
logging.getLogger('azure.core.pipeline.policies.http_logging_policy').setLevel(logging.WARNING)
logging.getLogger('azure.identity.aio').setLevel(logging.WARNING)

# Load environment variables from a .env file
load_dotenv()


class GitHubAppTokenManager:
    """
    Manages GitHub App installation tokens with automatic refresh.
    Tokens are valid for 1 hour, but we refresh 5 minutes before expiry.
    """
    TOKEN_REFRESH_MARGIN = 300  # Refresh 5 minutes before expiry
    REQUEST_TIMEOUT = (10, 30)  # (connect, read) - never block the sync loop forever
    MAX_FETCH_RETRIES = 3
    BASE_SLEEP = 2  # seconds

    def __init__(self, app_id: str, installation_id: str, private_key: str):
        self.app_id = app_id
        self.installation_id = installation_id
        self.private_key = private_key
        self.token = None
        self.token_expires_at = 0

    def _fetch_token(self) -> tuple[str, int]:
        """
        Fetch a new installation access token from GitHub.

        :return: Tuple of (token, expires_at_timestamp)
        """
        # Create JWT for GitHub App authentication
        now = int(time.time())
        payload = {
            'iat': now - 60,  # Issued at (60s in past for clock skew)
            'exp': now + 540,  # Expires in 9 minutes (max 10 min)
            'iss': self.app_id
        }

        # Sign JWT with private key
        app_jwt = jwt.encode(payload, self.private_key, algorithm='RS256')

        # Exchange JWT for installation access token
        headers = {
            'Authorization': f'Bearer {app_jwt}',
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28'
        }

        url = f'https://api.github.com/app/installations/{self.installation_id}/access_tokens'
        last_error = None

        for attempt in range(1, self.MAX_FETCH_RETRIES + 1):
            try:
                response = requests.post(url, headers=headers, timeout=self.REQUEST_TIMEOUT)
            except requests.exceptions.RequestException as e:
                # Network-level failure (DNS, connect timeout, reset) - retry
                last_error = f'{type(e).__name__}: {e}'
                logging.warning(f'Token request failed ({last_error}), '
                                f'attempt {attempt}/{self.MAX_FETCH_RETRIES}')
                if attempt < self.MAX_FETCH_RETRIES:
                    time.sleep(self.BASE_SLEEP * (2 ** (attempt - 1)))
                continue

            if response.status_code == 201:
                token_data = response.json()
                # Parse expires_at (ISO format: 2024-01-01T12:00:00Z)
                expires_at_str = token_data.get('expires_at', '')
                if expires_at_str:
                    from datetime import datetime
                    expires_at = int(datetime.fromisoformat(expires_at_str.replace('Z', '+00:00')).timestamp())
                else:
                    # Fallback: assume 1 hour from now
                    expires_at = now + 3600
                logging.debug(f'GitHub App token obtained, expires at: {expires_at_str}')
                return token_data['token'], expires_at

            last_error = f'HTTP {response.status_code} - {response.text}'
            # Only server-side errors are worth retrying; bad credentials are not
            if not 500 <= response.status_code < 600:
                break
            logging.warning(f'Token request failed ({last_error}), '
                            f'attempt {attempt}/{self.MAX_FETCH_RETRIES}')
            if attempt < self.MAX_FETCH_RETRIES:
                time.sleep(self.BASE_SLEEP * (2 ** (attempt - 1)))

        raise Exception(f'Error getting GitHub App token: {last_error}')

    def get_token(self) -> str:
        """
        Get a valid token, refreshing if necessary.

        :return: Valid installation access token
        """
        now = int(time.time())
        if self.token is not None and now < (self.token_expires_at - self.TOKEN_REFRESH_MARGIN):
            return self.token

        logging.info('Refreshing GitHub App token...')
        try:
            self.token, self.token_expires_at = self._fetch_token()
        except Exception as e:
            # The refresh happens 5 minutes before expiry, so on a transient
            # failure the current token is usually still valid - keep using it
            # instead of failing the whole sync cycle.
            if self.token is not None and now < self.token_expires_at:
                remaining = self.token_expires_at - now
                logging.warning(f'GitHub App token refresh failed ({e}) - '
                                f'reusing current token, valid for another {remaining}s')
                return self.token
            raise
        return self.token

class NonClosingCredential:
    """
    Credential wrapper whose close() does nothing.

    kiota's AzureIdentityAccessTokenProvider calls `await credential.close()`
    after *every* token acquisition, which closes the credential's aiohttp
    transport (azure-core sets session=None and refuses to reopen). msgraph-sdk
    requests CAE-enabled tokens, which Entra issues with a 24-hour lifetime, so
    everything keeps working from the token cache and the damage only surfaces
    24 hours later, when the cached token expires and the credential tries a
    real token request:

      ClientSecretCredential.get_token failed: HTTP transport has already been
      closed. You may check if you're calling a function outside of the
      `async with` of your client creation, ...

    From then on every sync cycle fails until the process is restarted. Keeping
    the transport open lets the credential refresh its own token; the process
    owns the credential for its whole lifetime, so nothing else needs to close
    it.
    """

    def __init__(self, credential):
        self._credential = credential

    def get_token(self, *scopes, **kwargs):
        return self._credential.get_token(*scopes, **kwargs)

    def get_token_info(self, *scopes, **kwargs):
        return self._credential.get_token_info(*scopes, **kwargs)

    async def close(self):
        """Intentionally a no-op - see the class docstring."""

    async def close_credential(self):
        """Really close the wrapped credential (shutdown only)."""
        await self._credential.close()


class AzureADGroupMembers:
    def __init__(self, tenant_id: str, client_id: str, client_secret: str):
        """
        Initialize the AzureADGroupMembers class with Azure AD credentials.

        :param tenant_id: Azure AD Tenant ID
        :param client_id: Azure AD Application (Client) ID
        :param client_secret: Azure AD Application Client Secret
        """
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.client = None
        self.credential = None

    async def authenticate(self):
        """
        Authenticates the service principal and initializes the GraphServiceClient.
        """
        self.credential = NonClosingCredential(ClientSecretCredential(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret
        ))
        self.client = GraphServiceClient(self.credential, scopes=['https://graph.microsoft.com/.default'])

    async def close(self):
        """Release the Graph client so the next call authenticates from scratch."""
        credential, self.credential, self.client = self.credential, None, None
        if credential:
            await credential.close_credential()

    @retry_on_closed_transport
    @async_retry_transient
    async def list_group_members_by_id(self, group_id: str):
        """
        Lists all effective members of the specified Azure AD group.

        :param group_id: The ID of the Azure AD group
        :return: A list of dictionaries containing member details
        """
        if not self.client:
            await self.authenticate()

        members = []
        query_params = GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
            select = ['id', 'displayName', 'postalCode', 'mail', 'userPrincipalName'],
        )
        request_configuration = GroupsRequestBuilder.GroupsRequestBuilderGetRequestConfiguration(
            query_parameters = query_params,
        )
        request_configuration.headers.add("ConsistencyLevel", "eventual")
        result_page = await self.client.groups.by_group_id(group_id).transitive_members.get(
            request_configuration = request_configuration
        )

        while result_page:
            members.extend(result_page.value)
            # Check for the presence of @odata.nextLink in additional_data
            next_link = result_page.odata_next_link
            if next_link:
                # Fetch the next page of results
                result_page = await self.client.groups.by_group_id(group_id).transitive_members.with_url(next_link).get()
            else:
                # No more pages available
                break

        member_details = [
            {
                'id': member.id,
                'display_name': member.display_name,
                'type': member.odata_type,
                'github_username': member.postal_code,
                'email': member.mail or member.user_principal_name,
            }
            for member in members
            if member.odata_type == '#microsoft.graph.user'
        ]

        return member_details

    @retry_on_closed_transport
    @async_retry_transient
    async def get_group_members(self, group_name: str):
        """
        Gets the members of an Azure AD group by name.

        :param group_name: The name of the Azure AD group
        :return: A list of dictionaries containing member details
        """
        if not self.client:
            await self.authenticate()

        normalized_group_name = group_name.replace("'", "''")
        query_params = GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
    		filter = f"displayName eq '{group_name}'",
    		count = True,
    		top = 1,
    		orderby = ["displayName"],
        )
        request_configuration = GroupsRequestBuilder.GroupsRequestBuilderGetRequestConfiguration(
            query_parameters = query_params,
        )
        request_configuration.headers.add("ConsistencyLevel", "eventual")
        response = await self.client.groups.get(request_configuration = request_configuration)

        if response and response.value:
                group_id = response.value[0].id
                return await self.list_group_members_by_id(group_id)
        else:
            logging.debug(f"No group found with the name '{group_name}'")
            return None

    @retry_on_closed_transport
    @async_retry_transient
    async def list_groups(self, group_name_prefix:str):
        """
        Gets the groups in Azure AD that match the specified prefix.

        :param group_name_prefix: The prefix of the group name
        :return: A list of dictionaries containing group details
        """
        if not self.client:
            await self.authenticate()

        groups = []
        normalized_group_name_prefix = group_name_prefix.replace("'", "''")
        query_params = GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
    		filter = f"startswith(displayName, '{group_name_prefix}')",
        )
        request_configuration = GroupsRequestBuilder.GroupsRequestBuilderGetRequestConfiguration(
            query_parameters = query_params,
        )
        request_configuration.headers.add("ConsistencyLevel", "eventual")
        result_page = await self.client.groups.get(request_configuration = request_configuration)

        while result_page:
            groups.extend(result_page.value)
            # Check for the presence of @odata.nextLink in additional_data
            next_link = result_page.odata_next_link
            if next_link:
                # Fetch the next page of results
                result_page = await self.client.groups.with_url(next_link).get()
            else:
                # No more pages available
                break

        group_details = [
            {
                'id': group.id,
                'display_name': group.display_name,
                'type': group.odata_type,
            }
            for group in groups
        ]

        return group_details

class GitHubOrgManager:
    # Rate limiting configuration
    MAX_RETRIES = 5
    BASE_SLEEP = 2  # seconds
    PAUSE_MUTATION = 0.5  # pause between write operations
    SAFETY_MARGIN = 5  # if remaining <= margin, wait for reset
    REQUEST_TIMEOUT = (10, 30)  # (connect, read) - never block the sync loop forever

    def __init__(self, token_manager: GitHubAppTokenManager, org_name: str):
        """
        Initialize the GitHubOrgManager with a token manager and organization name.

        :param token_manager: GitHubAppTokenManager instance for automatic token refresh.
        :param org_name: Name of the GitHub organization.
        """
        self.token_manager = token_manager
        self.org_name = org_name
        self.base_url = f'https://api.github.com/orgs/{self.org_name}'

    def _get_headers(self):
        """Get headers with fresh token."""
        return {
            'Authorization': f'Bearer {self.token_manager.get_token()}',
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28'
        }

    def _handle_rate_limit(self, response):
        """
        Check rate limit headers and wait if necessary.
        """
        remaining = response.headers.get('X-RateLimit-Remaining')
        reset_time = response.headers.get('X-RateLimit-Reset')

        if remaining is not None and int(remaining) <= self.SAFETY_MARGIN:
            if reset_time:
                wait_time = int(reset_time) - int(time.time()) + 1
                if wait_time > 0:
                    logging.warning(f'Rate limit low (remaining={remaining}), waiting {wait_time}s until reset')
                    time.sleep(wait_time)

    def _request_with_retry(self, method, url, **kwargs):
        """
        Make HTTP request with retry logic for rate limits and server errors.

        :param method: HTTP method (get, post, put, delete)
        :param url: Request URL
        :param kwargs: Additional arguments for requests
        :return: Response object
        """
        kwargs.setdefault('timeout', self.REQUEST_TIMEOUT)
        response = None
        last_exception = None

        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                # Get fresh headers (with potentially refreshed token) for each attempt.
                # This can also fail at the network level while fetching a token.
                response = getattr(requests, method)(url, headers=self._get_headers(), **kwargs)
            except requests.exceptions.RequestException as e:
                last_exception = e
                backoff = self.BASE_SLEEP * (2 ** (attempt - 1))
                logging.warning(f'Network error ({type(e).__name__}: {e}), backoff {backoff}s, '
                                f'attempt {attempt}/{self.MAX_RETRIES}')
                time.sleep(backoff)
                continue

            # Check rate limit headers proactively
            self._handle_rate_limit(response)

            # Success
            if response.status_code in [200, 201, 202, 204]:
                return response

            # Rate limit hit (GitHub uses both 403 and 429)
            if response.status_code in [403, 429]:
                retry_after = response.headers.get('Retry-After')
                remaining = response.headers.get('X-RateLimit-Remaining')
                reset_time = response.headers.get('X-RateLimit-Reset')

                # Secondary rate limit with Retry-After header
                if retry_after:
                    wait_time = int(retry_after)
                    logging.warning(f'Rate limit (HTTP {response.status_code}), Retry-After={wait_time}s, attempt {attempt}/{self.MAX_RETRIES}')
                    time.sleep(wait_time)
                    continue

                # Primary rate limit exhausted
                if remaining is not None and int(remaining) == 0 and reset_time:
                    wait_time = int(reset_time) - int(time.time()) + 1
                    if wait_time > 0:
                        logging.warning(f'Rate limit exhausted (HTTP {response.status_code}), waiting {wait_time}s until reset, attempt {attempt}/{self.MAX_RETRIES}')
                        time.sleep(wait_time)
                        continue

                # Secondary rate limit without headers - exponential backoff
                backoff = self.BASE_SLEEP * (2 ** (attempt - 1))
                logging.warning(f'Probable secondary rate limit (HTTP {response.status_code}), backoff {backoff}s, attempt {attempt}/{self.MAX_RETRIES}')
                time.sleep(backoff)
                continue

            # Server errors - exponential backoff
            if 500 <= response.status_code < 600:
                backoff = self.BASE_SLEEP * (2 ** (attempt - 1))
                logging.warning(f'Server error (HTTP {response.status_code}), backoff {backoff}s, attempt {attempt}/{self.MAX_RETRIES}')
                time.sleep(backoff)
                continue

            # 401 Unauthorized - token might have expired, force refresh and retry
            if response.status_code == 401:
                logging.warning(f'Unauthorized (HTTP 401), forcing token refresh, attempt {attempt}/{self.MAX_RETRIES}')
                # Force token refresh by resetting expiry
                self.token_manager.token_expires_at = 0
                time.sleep(self.BASE_SLEEP)
                continue

            # Other errors - don't retry
            break

        if response is None:
            # Every attempt failed at the network level
            raise last_exception

        return response

    def list_users_full(self):
        """
        List all active members in the organization, handling pagination.

        :return: List of usernames.
        """
        url = f'{self.base_url}/members'
        members = []
        page = 1
        per_page = 100  # Maximum allowed per page

        while True:
            params = {'per_page': per_page, 'page': page}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_members = response.json()
                if not page_members:
                    break
                members.extend(page_members)
                page += 1
            else:
                raise Exception(f'Error listing users: {response.status_code} - {response.text}')

        return members

    def list_users(self):
        members = self.list_users_full()
        return [member['login'] for member in members]

    def list_owners(self):
        """
        List all organization owners.

        :return: List of owner usernames.
        """
        url = f'{self.base_url}/members'
        owners = []
        page = 1
        per_page = 100

        while True:
            params = {'role': 'admin', 'per_page': per_page, 'page': page}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_owners = response.json()
                if not page_owners:
                    break
                owners.extend([owner['login'] for owner in page_owners])
                page += 1
            else:
                raise Exception(f'Error listing owners: {response.status_code} - {response.text}')

        return owners

    def set_member_role(self, username, role='member'):
        """
        Set the organization membership role for a user.

        :param username: GitHub username.
        :param role: Role to set ('admin' for owner, 'member' for regular member).
        """
        url = f'{self.base_url}/memberships/{username}'
        data = {'role': role}
        response = self._request_with_retry('put', url, json=data)
        if response.status_code == 200:
            logging.debug(f'Set role {role} for {username}.')
        else:
            raise Exception(f'Error setting member role: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def is_org_member(self, username):
        """
        Check if a user is a member of the organization.

        :param username: GitHub username.
        :return: True if user is a member, False otherwise.
        """
        url = f'{self.base_url}/members/{username}'
        response = self._request_with_retry('get', url)
        return response.status_code == 204

    def invite_user(self, username):
        """
        Invite a user to the organization.

        :param username: GitHub username of the user to invite.
        """
        url = f'{self.base_url}/invitations'
        data = {'invitee_id': self.get_user_id(username)}
        response = self._request_with_retry('post', url, json=data)
        if response.status_code == 201:
            logging.debug(f'Invitation sent to {username}.')
        else:
            raise Exception(f'Error inviting user: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def remove_user(self, username):
        """
        Remove a user from the organization.

        :param username: GitHub username of the user to remove.
        """
        url = f'{self.base_url}/members/{username}'
        response = self._request_with_retry('delete', url)
        if response.status_code == 204:
            logging.debug(f'{username} removed from the organization.')
        else:
            raise Exception(f'Error removing user: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def list_teams(self):
        """
        List all teams in the organization.

        :return: List of team slugs.
        """
        url = f'{self.base_url}/teams'
        teams = []
        page = 1
        per_page = 100

        while True:
            params = {'per_page': per_page, 'page': page}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_teams = response.json()
                if not page_teams:
                    break
                teams.extend(page_teams)
                page += 1
            else:
                raise Exception(f'Error listing teams: {response.status_code} - {response.text}')

        return [team['slug'] for team in teams]

    def create_team(self, team_name):
        """
        Create a new team in the organization.

        :param team_name: Name of the team.
        """
        url = f'{self.base_url}/teams'
        data = {'name': team_name}
        response = self._request_with_retry('post', url, json=data)
        if response.status_code == 201:
            logging.debug(f'Team {team_name} created.')
        else:
            raise Exception(f'Error creating team: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def get_team_members(self, team_slug):
        """
        List all members of a team.

        :param team_slug: Slug of the team.
        :return: List of usernames.
        """
        url = f'{self.base_url}/teams/{team_slug}/members'
        members = []
        page = 1
        per_page = 100  # Maximum allowed per page

        while True:
            params = {'per_page': per_page, 'page': page}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_members = response.json()
                if not page_members:
                    break
                members.extend(page_members)
                page += 1
            else:
                raise Exception(f'Error listing team members: {response.status_code} - {response.text}')

        return [member['login'] for member in members]

    def add_user_to_team(self, team_slug, username):
        """
        Add a user to a team.

        :param team_slug: Slug of the team.
        :param username: GitHub username of the user to add.
        """
        url = f'{self.base_url}/teams/{team_slug}/memberships/{username}'
        response = self._request_with_retry('put', url)
        if response.status_code == 200:
            logging.debug(f'{username} added to team {team_slug}.')
        else:
            raise Exception(f'Error adding user to team: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def remove_user_from_team(self, team_slug, username):
        """
        Remove a user from a team.

        :param team_slug: Slug of the team.
        :param username: GitHub username of the user to remove.
        """
        url = f'{self.base_url}/teams/{team_slug}/memberships/{username}'
        response = self._request_with_retry('delete', url)
        if response.status_code == 204:
            logging.debug(f'{username} removed from team {team_slug}.')
        else:
            raise Exception(f'Error removing user from team: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def get_pending_invitations(self):
        """
        Retrieve all pending invitations for the organization, handling pagination.

        :return: List of pending invitations.
        """
        url = f'{self.base_url}/invitations'
        invitations = []
        page = 1
        per_page = 100  # Maximum allowed per page

        while True:
            params = {'per_page': per_page, 'page': page}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_invitations = response.json()
                if not page_invitations:
                    break
                invitations.extend(page_invitations)
                page += 1
            else:
                raise Exception(f'Error retrieving invitations: {response.status_code} - {response.text}')

        return invitations

    def get_seat_usage(self):
        """
        Approximate the number of seats in use by counting active members and pending invitations.

        :return: Dictionary with counts of active members, pending invitations, and total seats in use.
        """
        active_members = self.list_users()
        pending_invitations = self.get_pending_invitations()
        total_seats_in_use = len(active_members) + len(pending_invitations)

        return {
            'active_members_count': len(active_members),
            'pending_invitations_count': len(pending_invitations),
            'total_seats_in_use': total_seats_in_use
        }

    def get_billing_info(self):
        """
        Retrieve billing information for the organization, including total seats and used seats.

        :return: Dictionary with billing information.
        """
        url = f'{self.base_url}/billing'
        response = self._request_with_retry('get', url)
        if response.status_code == 200:
            billing_info = response.json()
            return {
                'total_seats': billing_info.get('total_seats', 0),
                'used_seats': billing_info.get('used_seats', 0),
                'billing_amount': billing_info.get('billing_amount', 0)
            }
        else:
            raise Exception(f'Error retrieving billing information: {response.status_code} - {response.text}')

    def get_copilot_seat_info(self):
        """
        Retrieve GitHub Copilot seat information.

        :return: Dictionary with total seats and seats in use.
        """
        url = f'{self.base_url}/copilot/billing'
        response = self._request_with_retry('get', url)
        if response.status_code == 200:
            return response.json()
        else:
            raise Exception(f'Error retrieving Copilot seat info: {response.status_code} - {response.text}')

    def assign_copilot_seat(self, username):
        """
        Assign a GitHub Copilot seat to a user.

        :param username: GitHub username of the user to assign.
        """
        url = f'{self.base_url}/copilot/billing/selected_users/{username}'
        response = self._request_with_retry('put', url)
        if response.status_code == 204:
            logging.debug(f'Copilot seat assigned to {username}.')
        else:
            raise Exception(f'Error assigning Copilot seat: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def unassign_copilot_seat(self, username):
        """
        Unassign a GitHub Copilot seat from a user.

        :param username: GitHub username of the user to unassign.
        """
        url = f'{self.base_url}/copilot/billing/selected_users/{username}'
        response = self._request_with_retry('delete', url)
        if response.status_code == 204:
            logging.debug(f'Copilot seat unassigned from {username}.')
        else:
            raise Exception(f'Error unassigning Copilot seat: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

    def get_user_id(self, username):
        """
        Retrieve the user ID for a given username.

        :param username: GitHub username.
        :return: User ID.
        """
        url = f'https://api.github.com/users/{username}'
        response = self._request_with_retry('get', url)
        if response.status_code == 200:
            user_info = response.json()
            return user_info['id']
        else:
            raise Exception(f'Error retrieving user ID: {response.status_code} - {response.text}')

    def get_organization(self):
        """
        Retrieve information about the organization.

        :return: Dictionary with organization information.
        """
        url = f'{self.base_url}'
        response = self._request_with_retry('get', url)
        if response.status_code == 200:
            return response.json()
        else:
            raise Exception(f'Error retrieving organization information: {response.status_code} - {response.text}')

    def list_repos(self):
        """
        List all non-archived repositories in the organization.

        :return: List of repository names.
        """
        url = f'{self.base_url}/repos'
        repos = []
        page = 1
        per_page = 100

        while True:
            params = {'per_page': per_page, 'page': page, 'type': 'all', 'sort': 'full_name', 'direction': 'asc'}
            response = self._request_with_retry('get', url, params=params)
            if response.status_code == 200:
                page_repos = response.json()
                if not page_repos:
                    break
                # Filter out archived repos
                repos.extend([repo['name'] for repo in page_repos if not repo.get('archived', False)])
                page += 1
            else:
                raise Exception(f'Error listing repos: {response.status_code} - {response.text}')

        return repos

    def set_team_repo_permission(self, team_slug, repo_name, permission='pull'):
        """
        Set team permission on a repository.

        :param team_slug: Slug of the team.
        :param repo_name: Name of the repository.
        :param permission: Permission level (pull, push, admin, maintain, triage).
        """
        url = f'{self.base_url}/teams/{team_slug}/repos/{self.org_name}/{repo_name}'
        data = {'permission': permission}
        response = self._request_with_retry('put', url, json=data)
        if response.status_code in [200, 204]:
            logging.debug(f'Team {team_slug} granted {permission} on {repo_name}.')
        else:
            raise Exception(f'Error setting team permission: {response.status_code} - {response.text}')
        time.sleep(self.PAUSE_MUTATION)  # Pause between mutations

def remove_prefix(text, prefix):
    if text.startswith(prefix):
        return text[len(prefix):]
    return text


def should_skip_repo(repo_name: str, ignore_repos: list, ignore_prefixes: list) -> bool:
    """
    Check if a repository should be skipped based on ignore lists.

    :param repo_name: Name of the repository.
    :param ignore_repos: List of exact repo names to ignore.
    :param ignore_prefixes: List of prefixes to ignore (case-insensitive).
    :return: True if repo should be skipped.
    """
    # Check exact match
    if repo_name in ignore_repos:
        return True
    # Check prefixes (case-insensitive)
    repo_lower = repo_name.lower()
    for prefix in ignore_prefixes:
        if repo_lower.startswith(prefix.lower()):
            return True
    return False


def parse_csv_env(var_name: str) -> list[str]:
    """
    Parse comma-separated environment variable into a list of trimmed values.

    :param var_name: Environment variable name.
    :return: List of non-empty values.
    """
    value = os.getenv(var_name, '')
    return [item.strip() for item in value.split(',') if item.strip()]


def parse_pim_teams(value: str | None = None) -> list[tuple[str, str]]:
    """
    Parse the PIM_TEAMS configuration into (aad_group_name, github_team_slug) pairs.

    Format (comma-separated): 'github_pim_copilot:copilot' - the AAD group name
    and the target GitHub team slug are always given explicitly.

    :param value: Raw configuration string. Read from PIM_TEAMS when omitted.
    :return: List of (aad_group_name, github_team_slug) tuples, team slug lowercased.
    """
    if value is None:
        value = os.getenv('PIM_TEAMS', '')

    mappings = []
    seen_teams = set()

    for entry in value.split(','):
        entry = entry.strip()
        if not entry:
            continue
        group_name, _, team_slug = entry.partition(':')
        group_name = group_name.strip()
        team_slug = team_slug.strip().lower()
        if not group_name or not team_slug:
            logging.warning(f'Ignoring malformed PIM_TEAMS entry "{entry}" '
                            '- expected format "aad_group:github_team"')
            continue
        if team_slug in seen_teams:
            logging.warning(f'Ignoring duplicate PIM_TEAMS entry for team "{team_slug}": "{entry}"')
            continue
        seen_teams.add(team_slug)
        mappings.append((group_name, team_slug))

    return mappings


def get_pim_group_names() -> set[str]:
    """
    Get all Entra ID group names that are managed by the PIM syncs.

    These groups are just-in-time access carriers, so the full sync must not
    materialize them as GitHub teams of their own.

    :return: Set of Entra ID group names (lowercased).
    """
    names = {os.getenv('PIM_OWNERS_GROUP', 'github_pim_owners').lower()}
    names.update(group.lower() for group, _ in parse_pim_teams())
    return {n for n in names if n}


# Long-lived API clients, reused across sync cycles. Rebuilding them every cycle
# means a fresh GitHub installation token and a fresh Entra ID token every 30
# seconds - wasteful, and every fetch is another chance to hit a network blip.
# Reused, the GitHub token is fetched roughly once an hour (see
# GitHubAppTokenManager.TOKEN_REFRESH_MARGIN).
_token_manager = None
_gh_manager = None
_aad_client = None


def get_token_manager() -> GitHubAppTokenManager:
    """Get the process-wide GitHub App token manager, creating it on first use."""
    global _token_manager
    if _token_manager is None:
        _token_manager = GitHubAppTokenManager(
            app_id=os.getenv('GITHUB_APP_ID'),
            installation_id=os.getenv('GITHUB_APP_INSTALLATION_ID'),
            private_key=os.getenv('GITHUB_APP_PRIVATE_KEY')
        )
    return _token_manager


def get_github_manager() -> GitHubOrgManager:
    """Get the process-wide GitHub org manager, creating it on first use."""
    global _gh_manager
    if _gh_manager is None:
        _gh_manager = GitHubOrgManager(get_token_manager(), os.getenv('GITHUB_ORG'))
    return _gh_manager


def get_aad_client() -> AzureADGroupMembers:
    """
    Get the process-wide Entra ID client, creating it on first use.

    Safe to share: the continuous loop runs in a single asyncio event loop, and
    the credential caches and refreshes its own access token (which needs
    NonClosingCredential - see its docstring).
    """
    global _aad_client
    if _aad_client is None:
        _aad_client = AzureADGroupMembers(
            tenant_id=os.getenv('AZURE_TENANT_ID'),
            client_id=os.getenv('AZURE_CLIENT_ID'),
            client_secret=os.getenv('AZURE_CLIENT_SECRET'),
        )
    return _aad_client


def reset_clients():
    """Drop the cached clients so the next call rebuilds them (used by tests)."""
    global _token_manager, _gh_manager, _aad_client
    _token_manager = None
    _gh_manager = None
    _aad_client = None


async def close_aad_client():
    """Close the shared Entra ID client on shutdown, releasing its HTTP session."""
    if _aad_client:
        await _aad_client.close()


def load_pim_protected_team_members() -> dict[str, set[str]] | None:
    """
    Load PIM-granted team memberships so the full sync does not revoke them.

    Failure to read the state is non-fatal for the full sync, but it is logged
    loudly: without this data the full sync would strip PIM-granted access.
    With PostgreSQL an outage is to be expected, so it returns None and the
    full sync removes no team member.

    :return: Mapping of team slug (lowercase) to set of GitHub logins (lowercase).
    """
    protected: dict[str, set[str]] = {}
    if not parse_pim_teams():
        return protected

    db_path = os.getenv('PIM_STATE_FILE', '/data/pim_state.db')
    db = None
    try:
        db = PIMStateDB(db_path)
        db.connect()
        for row in db.get_pim_team_members():
            protected.setdefault(row['team_slug'].lower(), set()).add(row['github_login'].lower())
    except Exception as e:
        if db and db.database_url:
            logging.error(f'Could not read PIM team state from {db.description}: {e}')
            return None
        logging.error(f'Could not read PIM team state from {db_path}: {e} - '
                      'PIM-granted team members may be removed by this sync')
    finally:
        if db:
            db.close()

    return protected


async def sync():
    logging.info("SYNC")

    gh_prefix = 'github_'  # prefix for AAD groups
    gh_all_group = f'{gh_prefix}all'  # name of the group with all users
    
    error_log = []
    
    # Shared clients - the installation token is reused across cycles
    gh = get_github_manager()
    aad = get_aad_client()

    gh_users = []
    try:
        gh_users = gh.list_users()
    except Exception as e:
        error_log.append(f'Error listing GitHub users: {e}')
    logging.info('GH users: %s', gh_users)    
    
    aad_users = []
    try:
        aad_users = await aad.get_group_members(gh_all_group)
    except Exception as e:
        error_log.append(f'Error listing AAD users: {e}')
    logging.info('AAD users: %s', aad_users)
    
    # gh users or aad users are empty, raise an error and skip the rest of the script
    if not gh_users or not aad_users:
        error_log.append('No users found in GitHub or Azure AD.')
        return error_log
        
    aad_gh_users = [user['github_username'] for user in aad_users]
    logging.info('AAD GH users: %s', aad_gh_users)

    never_remove_users = parse_csv_env('SYNC_NEVER_REMOVE')
    never_remove_users_lower = {u.lower() for u in never_remove_users}
    if never_remove_users:
        logging.info('SYNC_NEVER_REMOVE users: %s', never_remove_users)

    gh_users_to_delete = [
        user for user in gh_users
        if user not in aad_gh_users and user.lower() not in never_remove_users_lower
    ]
    gh_users_to_add = [user for user in aad_gh_users if user not in gh_users]
    logging.info('GH users to remove: %s', gh_users_to_delete)
    
    # deleting users from github
    for user in gh_users_to_delete:
        try:
            gh.remove_user(user)
        except Exception as e:
            error_log.append(f'Error removing user {user} from GitHub: {e}')
            
    logging.info('GH users to add: %s', gh_users_to_add)
    # inviting users to github
    for user in gh_users_to_add:
        try:
            gh.invite_user(user)
        except Exception as e:
            error_log.append(f'Error inviting user {user} to GitHub: {e}')
    
    # teams
    try:
        gh_teams = gh.list_teams()
    except Exception as e:
        error_log.append(f'Error listing GitHub teams: {e}')
        return error_log
    logging.info('GH teams: %s', gh_teams)

    # process AAD groups
    try:
        aad_gh_groups = await aad.list_groups(gh_prefix)
    except Exception as e:
        error_log.append(f'Error listing AAD groups: {e}')
        return error_log
    logging.info('AAD GH groups: %s', aad_gh_groups)

    # PIM groups carry just-in-time access and are handled by the PIM syncs -
    # do not materialize them as GitHub teams of their own.
    if os.getenv('SYNC_IGNORE_PIM_GROUPS', 'true').lower() == 'true':
        pim_group_names = get_pim_group_names()
        skipped = [g['display_name'] for g in aad_gh_groups
                   if (g['display_name'] or '').lower() in pim_group_names]
        if skipped:
            logging.info('Skipping PIM-managed AAD groups: %s', skipped)
        aad_gh_groups = [g for g in aad_gh_groups
                         if (g['display_name'] or '').lower() not in pim_group_names]

    # Team members granted through PIM must survive the full sync
    pim_protected = load_pim_protected_team_members()
    if pim_protected is None:
        error_log.append('PIM team state unavailable - no team members were removed')
    if pim_protected:
        logging.info('PIM-protected team members: %s', {k: sorted(v) for k, v in pim_protected.items()})

    for tmp_group in aad_gh_groups:
        group_id = tmp_group['id']
        # aad group members
        try:
            aad_group_members = await aad.list_group_members_by_id(group_id)
            tmp_aad_gh_group_members = [user['github_username'] for user in aad_group_members]
            # filter out users that are not in aad_gh_users
            aad_gh_group_members = [user for user in tmp_aad_gh_group_members if user in aad_gh_users]
            logging.info(f'AAD GH group {tmp_group["display_name"]} members: %s', aad_gh_group_members)
            # gh team members
            gh_team_slug = remove_prefix(tmp_group["display_name"], gh_prefix)
            # check if team in gh_teams exists, if not, create it
            if gh_team_slug.lower() not in [team.lower() for team in gh_teams]:
                logging.info(f'GH team {gh_team_slug} does not exist, creating it...')
                gh.create_team(gh_team_slug)
            # get members of the team        
            gh_team_members = gh.get_team_members(gh_team_slug)
            logging.info(f'GH team {gh_team_slug} members: %s', gh_team_members)
            # users to add
            users_to_add = [user for user in aad_gh_group_members if user not in gh_team_members]
            logging.info(f'Users to add to GH team {gh_team_slug}: %s', users_to_add)
            # add users to team
            for user in users_to_add:
                try:
                    gh.add_user_to_team(gh_team_slug, user)
                except Exception as e:
                    error_log.append(f'Error adding user {user} to GH team {gh_team_slug}: {e}')
            # users to remove (PIM-granted members are owned by the PIM teams sync)
            protected_members = (pim_protected or {}).get(gh_team_slug.lower(), set())
            users_to_remove = [] if pim_protected is None else [
                user for user in gh_team_members
                if user not in aad_gh_group_members and user.lower() not in protected_members
            ]
            kept = [user for user in gh_team_members
                    if user not in aad_gh_group_members and user.lower() in protected_members]
            if kept:
                logging.info(f'Keeping PIM-granted members of GH team {gh_team_slug}: %s', kept)
            logging.info(f'Users to remove from GH team {gh_team_slug}: %s', users_to_remove)
            # remove users from team
            for user in users_to_remove:
                try:
                    gh.remove_user_from_team(gh_team_slug, user)
                except Exception as e:
                    error_log.append(f'Error removing user {user} from GH team {gh_team_slug}: {e}')
        except Exception as e:
            error_log.append(f'Error processing AAD group {tmp_group["display_name"]}: {e}')

    # Sync team "all" read permissions on all repos
    readall_team = os.getenv('READALL_TEAM', 'all')
    ignore_repos_str = os.getenv('READALL_IGNORE_REPOS', '')
    ignore_prefixes_str = os.getenv('READALL_IGNORE_PREFIXES', '')

    # Parse ignore lists (comma-separated)
    ignore_repos = [r.strip() for r in ignore_repos_str.split(',') if r.strip()]
    ignore_prefixes = [p.strip() for p in ignore_prefixes_str.split(',') if p.strip()]

    logging.info(f'Syncing read permissions for team "{readall_team}"')
    logging.info(f'Ignore repos: {ignore_repos}')
    logging.info(f'Ignore prefixes: {ignore_prefixes}')

    try:
        all_repos = gh.list_repos()
        logging.info(f'Found {len(all_repos)} non-archived repos')

        for repo in all_repos:
            if should_skip_repo(repo, ignore_repos, ignore_prefixes):
                logging.info(f'Skipping repo {repo} (ignored)')
                continue
            try:
                gh.set_team_repo_permission(readall_team, repo, 'pull')
                logging.info(f'Set pull permission for team {readall_team} on {repo}')
            except Exception as e:
                error_log.append(f'Error setting permission on repo {repo}: {e}')
        logging.info('Read permissions synced successfully.')
    except Exception as e:
        error_log.append(f'Error syncing read permissions: {e}')

    logging.info('Sync completed with %d errors.', len(error_log))

    return error_log


def send_email(errors):
    url = os.getenv('ALERT_EMAIL_URL')
    body = "<h3>Errors:</h3>"
    for err in errors:
        body += f"<p>{err}</p>"
    data = {
        "recipient": os.getenv('ALERT_EMAIL_RECIPIENT'),
        "subject": "GITHUB Sync errors",
        "body": body
    }
    logging.warning(f"Sending email with errors to {data['recipient']}")
    try:
        requests.post(url, json=data, timeout=10)
    except Exception as e:
        # A hanging alert endpoint must not stall the sync loop
        logging.warning(f'Error sending error email: {e}')

def notify_user(email: str, action: str, display_name: str, org_name: str):
    """
    Send email notification to user about role change.

    :param email: User's email address.
    :param action: 'promoted' or 'demoted'.
    :param display_name: User's display name.
    :param org_name: GitHub organization name.
    """
    # Check if user notifications are enabled
    if os.getenv('PIM_NOTIFY_USERS', 'true').lower() != 'true':
        return

    url = os.getenv('ALERT_EMAIL_URL')
    if not url:
        logging.warning('PIM_NOTIFY_USERS is enabled but ALERT_EMAIL_URL is not set')
        return

    if action == 'promoted':
        subject = 'GitHub Owner Access Granted'
        body = f'''<h3>GitHub Owner Access Granted</h3>
<p>Hi {display_name},</p>
<p>You have been granted Owner access to the GitHub organization <strong>{org_name}</strong>.</p>
<p>This access was activated through Entra ID PIM.</p>
<p><strong>Remember:</strong> This access will be automatically revoked when your PIM session expires.</p>
'''
    else:  # demoted
        subject = 'GitHub Owner Access Revoked'
        body = f'''<h3>GitHub Owner Access Revoked</h3>
<p>Hi {display_name},</p>
<p>Your Owner access to the GitHub organization <strong>{org_name}</strong> has been revoked.</p>
<p>You are now a regular member of the organization.</p>
<p>If you need Owner access again, please activate it through Entra ID PIM.</p>
'''

    data = {
        "recipient": email,
        "subject": subject,
        "body": body
    }

    try:
        logging.info(f'Sending {action} notification to {email}')
        response = requests.post(url, json=data, timeout=10)
        if response.status_code not in [200, 201, 202]:
            logging.warning(f'Failed to send notification email: {response.status_code} - {response.text}')
    except Exception as e:
        # Don't fail the sync if email notification fails
        logging.warning(f'Error sending notification email to {email}: {e}')

def notify_team_change(email: str, action: str, display_name: str, org_name: str, team_slug: str):
    """
    Send email notification to user about a PIM team membership change.

    :param email: User's email address.
    :param action: 'added' or 'removed'.
    :param display_name: User's display name.
    :param org_name: GitHub organization name.
    :param team_slug: Slug of the GitHub team.
    """
    if os.getenv('PIM_NOTIFY_USERS', 'true').lower() != 'true':
        return

    url = os.getenv('ALERT_EMAIL_URL')
    if not url:
        logging.warning('PIM_NOTIFY_USERS is enabled but ALERT_EMAIL_URL is not set')
        return

    if action == 'added':
        subject = f'GitHub Team Access Granted: {team_slug}'
        body = f'''<h3>GitHub Team Access Granted</h3>
<p>Hi {display_name},</p>
<p>You have been added to the team <strong>{team_slug}</strong> in the GitHub organization <strong>{org_name}</strong>.</p>
<p>This access was activated through Entra ID PIM.</p>
<p><strong>Remember:</strong> This access will be automatically revoked when your PIM session expires.</p>
'''
    else:  # removed
        subject = f'GitHub Team Access Revoked: {team_slug}'
        body = f'''<h3>GitHub Team Access Revoked</h3>
<p>Hi {display_name},</p>
<p>You have been removed from the team <strong>{team_slug}</strong> in the GitHub organization <strong>{org_name}</strong>.</p>
<p>If you need this access again, please activate it through Entra ID PIM.</p>
'''

    data = {
        "recipient": email,
        "subject": subject,
        "body": body
    }

    try:
        logging.info(f'Sending team {action} notification to {email}')
        response = requests.post(url, json=data, timeout=10)
        if response.status_code not in [200, 201, 202]:
            logging.warning(f'Failed to send notification email: {response.status_code} - {response.text}')
    except Exception as e:
        # Don't fail the sync if email notification fails
        logging.warning(f'Error sending notification email to {email}: {e}')

async def sync_pim_owners():
    """
    Fast synchronization of PIM-based GitHub organization owners.

    Uses a stateful approach: only demotes users that we promoted.
    This provides implicit protection for break-glass accounts and service accounts.
    """
    logging.info("PIM OWNERS SYNC")

    pim_group_name = os.getenv('PIM_OWNERS_GROUP', 'github_pim_owners')
    db_path = os.getenv('PIM_STATE_FILE', '/data/pim_state.db')
    org_name = os.getenv('GITHUB_ORG')

    error_log = []

    # Initialize database
    try:
        db = PIMStateDB(db_path)
        db.connect()
    except Exception as e:
        error_msg = f'CRITICAL: PIM state database unavailable - {e}'
        logging.critical(error_msg)
        error_log.append(error_msg)
        send_alert_email('PIM state database error - manual intervention required')
        return error_log

    try:
        # Shared clients - the installation token is reused across cycles
        gh = get_github_manager()
        aad = get_aad_client()

        # 1. Get members of Entra ID PIM owners group
        pim_members = []
        try:
            pim_members = await aad.get_group_members(pim_group_name)
            if pim_members is None:
                pim_members = []
        except Exception as e:
            error_msg = f'Error fetching PIM group members: {e}'
            logging.error(error_msg)
            error_log.append(error_msg)
            db.close()
            return error_log

        # Empty PIM group protection
        allow_empty = os.getenv('PIM_ALLOW_EMPTY_GROUP', 'false').lower() == 'true'
        if len(pim_members) == 0:
            if allow_empty:
                logging.info('PIM group returned 0 members - will demote all promoted users (PIM_ALLOW_EMPTY_GROUP=true)')
            else:
                error_msg = 'PIM group returned 0 members - treating as API error (set PIM_ALLOW_EMPTY_GROUP=true to allow)'
                logging.error(error_msg)
                error_log.append(error_msg)
                db.close()
                return error_log

        logging.info(f'PIM group has {len(pim_members)} members')
        pim_logins = {m['github_username'] for m in pim_members if m.get('github_username')}

        # 2. Get users WE have promoted (from local DB)
        our_promoted = db.get_promoted_users()
        our_promoted_logins = {u['github_login'] for u in our_promoted}
        logging.info(f'We have promoted {len(our_promoted)} users')

        # 3. Promote: users in PIM but not yet promoted by us
        to_promote = [m for m in pim_members
                     if m.get('github_username')
                     and m['github_username'] not in our_promoted_logins]

        for member in to_promote:
            login = member['github_username']
            try:
                # Check if user is an org member
                if not gh.is_org_member(login):
                    logging.warning(f'User {login} is in PIM group but not in GitHub org - skipping')
                    continue

                # Do not grant what we could not record
                db.ping()

                # Promote to owner
                gh.set_member_role(login, role='admin')

                # Save to database
                db.save_promoted_user(
                    github_login=login,
                    entra_id=member['id'],
                    email=member.get('email', ''),
                    display_name=member.get('display_name', '')
                )

                # Audit log
                logging.info(f'AUDIT: action=promoted user={login} entra_id={member["id"]} trigger=pim_sync')

                # Notify user
                if member.get('email'):
                    notify_user(member['email'], 'promoted', member.get('display_name', login), org_name)

            except Exception as e:
                error_msg = f'Error promoting user {login}: {e}'
                logging.error(error_msg)
                error_log.append(error_msg)

        # 4. Demote: users WE promoted who are no longer in PIM
        to_demote = [u for u in our_promoted if u['github_login'] not in pim_logins]

        if to_demote:
            # Safety check: ensure we don't remove last owner
            try:
                current_owners = gh.list_owners()
                if len(current_owners) - len(to_demote) < 1:
                    error_msg = 'Cannot demote: would leave org with 0 owners'
                    logging.error(error_msg)
                    error_log.append(error_msg)
                    send_alert_email('PIM sync blocked - would remove last owner')
                    db.close()
                    return error_log
            except Exception as e:
                error_msg = f'Error checking owner count: {e}'
                logging.error(error_msg)
                error_log.append(error_msg)
                db.close()
                return error_log

        # Get whitelist of users to never demote (extra safety)
        whitelist_str = os.getenv('PIM_NEVER_DEMOTE', '')
        whitelist = {u.strip() for u in whitelist_str.split(',') if u.strip()}

        for user in to_demote:
            login = user['github_login']

            # Whitelist check: skip users in never-demote list
            if login in whitelist:
                logging.warning(f'Skipping demotion of {login} - in PIM_NEVER_DEMOTE whitelist')
                continue

            try:
                # Demote to member
                gh.set_member_role(login, role='member')

                # Remove from database
                db.remove_promoted_user(login)

                # Audit log
                logging.info(f'AUDIT: action=demoted user={login} entra_id={user["entra_id"]} trigger=pim_sync')

                # Notify user
                if user.get('email'):
                    notify_user(user['email'], 'demoted', user.get('display_name', login), org_name)

            except Exception as e:
                error_msg = f'Error demoting user {login}: {e}'
                logging.error(error_msg)
                error_log.append(error_msg)

        logging.info(f'PIM sync completed: promoted {len(to_promote)}, demoted {len(to_demote)}')

    except Exception as e:
        error_msg = f'Unexpected error in PIM sync: {e}'
        logging.error(error_msg)
        error_log.append(error_msg)
    finally:
        db.close()

    return error_log

async def sync_pim_teams():
    """
    Fast synchronization of PIM-based GitHub team membership.

    Each Entra ID PIM group configured in PIM_TEAMS is mapped to a GitHub team
    (primarily used for ad-hoc access to the "copilot" team). Uses the same
    stateful approach as the owner sync: only members that we added are removed,
    so permanent team members (e.g. granted through the full sync) are never
    touched.
    """
    logging.info("PIM TEAMS SYNC")

    pim_teams = parse_pim_teams()
    if not pim_teams:
        logging.info('PIM_TEAMS is not configured - nothing to do')
        return []

    db_path = os.getenv('PIM_STATE_FILE', '/data/pim_state.db')
    org_name = os.getenv('GITHUB_ORG')
    allow_empty = os.getenv('PIM_TEAMS_ALLOW_EMPTY_GROUP', 'true').lower() == 'true'
    never_remove = {u.lower() for u in parse_csv_env('PIM_TEAMS_NEVER_REMOVE')}

    error_log = []

    # Initialize database
    try:
        db = PIMStateDB(db_path)
        db.connect()
    except Exception as e:
        error_msg = f'CRITICAL: PIM state database unavailable - {e}'
        logging.critical(error_msg)
        error_log.append(error_msg)
        send_alert_email('PIM state database error - manual intervention required')
        return error_log

    try:
        # Shared clients - the installation token is reused across cycles
        gh = get_github_manager()
        aad = get_aad_client()

        # Warn about teams still tracked in the DB but no longer configured -
        # their members are left untouched to avoid surprise revocations.
        configured_slugs = {slug for _, slug in pim_teams}
        for stale_slug in db.get_pim_managed_teams():
            if stale_slug not in configured_slugs:
                logging.warning(
                    f'Team {stale_slug} has PIM-tracked members but is no longer in PIM_TEAMS '
                    '- leaving membership untouched'
                )

        try:
            gh_teams_lower = {team.lower() for team in gh.list_teams()}
        except Exception as e:
            error_msg = f'Error listing GitHub teams: {e}'
            logging.error(error_msg)
            error_log.append(error_msg)
            return error_log

        for group_name, team_slug in pim_teams:
            total_added = 0
            total_removed = 0
            try:
                # 1. Get members of the Entra ID PIM group
                pim_members = await aad.get_group_members(group_name)
                if pim_members is None:
                    error_msg = f'Entra ID group "{group_name}" not found - check PIM_TEAMS configuration'
                    logging.error(error_msg)
                    error_log.append(error_msg)
                    continue

                logging.info(f'PIM group {group_name} has {len(pim_members)} members (team: {team_slug})')

                if len(pim_members) == 0 and not allow_empty:
                    error_msg = (f'PIM group {group_name} returned 0 members - treating as API error '
                                 '(set PIM_TEAMS_ALLOW_EMPTY_GROUP=true to allow)')
                    logging.error(error_msg)
                    error_log.append(error_msg)
                    continue

                pim_logins = {m['github_username'].lower() for m in pim_members if m.get('github_username')}

                # 2. Make sure the target team exists
                if team_slug not in gh_teams_lower:
                    logging.info(f'GH team {team_slug} does not exist, creating it...')
                    gh.create_team(team_slug)
                    gh_teams_lower.add(team_slug)

                # 3. Current state: actual team membership + what we track as PIM-granted
                gh_team_members = gh.get_team_members(team_slug)
                gh_team_members_lower = {m.lower() for m in gh_team_members}
                tracked = db.get_pim_team_members(team_slug)
                logging.debug(f'GH team {team_slug} members: {gh_team_members}, '
                              f'PIM-tracked: {[t["github_login"] for t in tracked]}')

                # 4. Add members from PIM that are not in the team yet.
                #    Members already in the team keep their existing (permanent)
                #    membership and are deliberately not tracked by us.
                for member in pim_members:
                    login = member.get('github_username')
                    if not login:
                        logging.warning(f'User {member.get("display_name")} in PIM group {group_name} '
                                        'has no GitHub username set - skipping')
                        continue
                    if login.lower() in gh_team_members_lower:
                        continue
                    try:
                        if not gh.is_org_member(login):
                            logging.warning(f'User {login} is in PIM group {group_name} but not in '
                                            'GitHub org - skipping')
                            continue

                        db.ping()
                        gh.add_user_to_team(team_slug, login)
                        try:
                            db.save_pim_team_member(
                                github_login=login,
                                team_slug=team_slug,
                                entra_id=member['id'],
                                email=member.get('email', ''),
                                display_name=member.get('display_name', '')
                            )
                        except Exception:
                            # An untracked member looks permanent and is never removed
                            gh.remove_user_from_team(team_slug, login)
                            raise
                        gh_team_members_lower.add(login.lower())
                        total_added += 1
                        logging.info(f'AUDIT: action=team_added user={login} team={team_slug} '
                                     f'entra_id={member["id"]} trigger=pim_teams_sync')

                        if member.get('email'):
                            notify_team_change(member['email'], 'added',
                                               member.get('display_name', login), org_name, team_slug)
                    except Exception as e:
                        error_msg = f'Error adding user {login} to GH team {team_slug}: {e}'
                        logging.error(error_msg)
                        error_log.append(error_msg)

                # 5. Remove members WE added that are no longer in the PIM group
                for user in tracked:
                    login = user['github_login']
                    if login.lower() in pim_logins:
                        continue
                    if login.lower() in never_remove:
                        logging.warning(f'Skipping removal of {login} from team {team_slug} '
                                        '- in PIM_TEAMS_NEVER_REMOVE whitelist')
                        continue
                    try:
                        if login.lower() in gh_team_members_lower:
                            gh.remove_user_from_team(team_slug, login)
                            total_removed += 1
                            logging.info(f'AUDIT: action=team_removed user={login} team={team_slug} '
                                         f'entra_id={user["entra_id"]} trigger=pim_teams_sync')
                            if user.get('email'):
                                notify_team_change(user['email'], 'removed',
                                                   user.get('display_name', login), org_name, team_slug)
                        else:
                            logging.info(f'{login} is no longer a member of team {team_slug} '
                                         '- clearing PIM tracking only')
                        db.remove_pim_team_member(login, team_slug)
                    except Exception as e:
                        error_msg = f'Error removing user {login} from GH team {team_slug}: {e}'
                        logging.error(error_msg)
                        error_log.append(error_msg)

                logging.info(f'PIM team sync for {team_slug}: added {total_added}, removed {total_removed}')
            except Exception as e:
                error_msg = f'Error processing PIM group {group_name} for team {team_slug}: {e}'
                logging.error(error_msg)
                error_log.append(error_msg)

    except Exception as e:
        error_msg = f'Unexpected error in PIM teams sync: {e}'
        logging.error(error_msg)
        error_log.append(error_msg)
    finally:
        db.close()

    return error_log

def send_alert_email(message: str):
    """
    Send alert email to admin.

    :param message: Alert message to send.
    """
    url = os.getenv('ALERT_EMAIL_URL')
    if not url:
        logging.warning('Cannot send alert: ALERT_EMAIL_URL not set')
        return

    data = {
        "recipient": os.getenv('ALERT_EMAIL_RECIPIENT'),
        "subject": "PIM Sync Alert",
        "body": f"<h3>PIM Sync Alert</h3><p>{message}</p>"
    }

    try:
        response = requests.post(url, json=data, timeout=10)
        if response.status_code not in [200, 201, 202]:
            logging.warning(f'Failed to send alert email: {response.status_code}')
    except Exception as e:
        logging.warning(f'Error sending alert email: {e}')

def write_health_check():
    """Write current timestamp to health check file."""
    try:
        with open('/tmp/healthcheck', 'w') as f:
            f.write(str(int(time.time())))
    except Exception as e:
        logging.debug(f'Failed to write health check file: {e}')

# Global flag for graceful shutdown
shutdown_requested = False

def handle_sigterm(signum, frame):
    """Handle SIGTERM signal for graceful shutdown."""
    global shutdown_requested
    shutdown_requested = True
    logging.info('Shutdown requested, finishing current cycle...')

# Register signal handler
signal.signal(signal.SIGTERM, handle_sigterm)
signal.signal(signal.SIGINT, handle_sigterm)

async def run_pim_syncs(mode: str):
    """
    Run the PIM syncs selected by the given mode.

    :param mode: 'pim-owners', 'pim-teams' or 'pim' (both).
    :return: Combined error log.
    """
    err_log = []
    if mode in ('pim-owners', 'pim'):
        err_log.extend(await sync_pim_owners())
    if mode in ('pim-teams', 'pim'):
        err_log.extend(await sync_pim_teams())
    return err_log


async def main():
    import argparse

    parser = argparse.ArgumentParser(description='GitHub-Entra ID Sync Tool')
    parser.add_argument('--mode', choices=['full', 'pim-owners', 'pim-teams', 'pim'], default='full',
                       help='Sync mode: full (default), pim-owners (fast PIM owner sync), '
                            'pim-teams (fast PIM team membership sync) or pim (both PIM syncs)')
    parser.add_argument('--continuous', action='store_true',
                       help='Run continuously (for PIM mode)')
    parser.add_argument('--interval', type=int, default=30,
                       help='Interval in seconds for continuous mode (default: 30)')

    args = parser.parse_args()

    if args.mode in ('pim-owners', 'pim-teams', 'pim'):
        # PIM sync modes
        if args.continuous:
            logging.info(f'Starting continuous PIM sync ({args.mode}) with {args.interval}s interval')
            while not shutdown_requested:
                err_log = await run_pim_syncs(args.mode)
                if err_log:
                    logging.error(f'PIM sync completed with {len(err_log)} errors')
                    for err in err_log:
                        logging.error(err)
                    send_email(err_log)
                else:
                    logging.info('PIM sync completed successfully')

                # Write health check file
                write_health_check()

                # Wait for next cycle (unless shutdown requested)
                for _ in range(args.interval):
                    if shutdown_requested:
                        break
                    time.sleep(1)

            logging.info('Shutdown complete')
        else:
            # Single run
            err_log = await run_pim_syncs(args.mode)
            if err_log:
                logging.error('Errors:')
                for err in err_log:
                    logging.error(err)
                send_email(err_log)
            else:
                logging.info('PIM sync completed successfully')
    else:
        # Full sync mode (original behavior)
        err_log = await sync()
        if err_log:
            logging.error('Errors:')
            for err in err_log:
                logging.error(err)
            send_email(err_log)
        else:
            logging.info('Sync completed successfully.')

    await close_aad_client()

if __name__ == '__main__':
    asyncio.run(main())
