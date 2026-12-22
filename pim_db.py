"""
State management for PIM sync, stored in SQLite or PostgreSQL.

This module tracks which users we have promoted to organization owner and
which users we have added to GitHub teams, ensuring we only revoke access
that we granted ourselves (stateful approach).

PostgreSQL is used when DATABASE_URL is set, otherwise a SQLite file.
"""

import logging
import os
import sqlite3
from typing import List, Dict, Optional

import psycopg
from psycopg.rows import dict_row

CONNECT_TIMEOUT = 10
STATEMENT_TIMEOUT = '30s'

# Driver message fragment -> what we say instead
CONNECTION_ERRORS = (
    ('password authentication failed', 'password authentication failed'),
    ('timeout', 'connection timed out'),
    ('connection refused', 'connection refused'),
    ('resolve', 'host name could not be resolved'),
    ('translate host name', 'host name could not be resolved'),
    ('ssl', 'SSL negotiation failed'),
    ('does not exist', 'database or role does not exist'),
)


class StateDBError(Exception):
    """A PostgreSQL failure, described without the connection string."""


def _describe_error(error: Exception) -> str:
    """
    Describe a driver error. Its own message may quote the connection string,
    including the password, so only server messages and fixed texts are used.
    """
    if isinstance(error, psycopg.Error) and error.diag.message_primary:
        return error.diag.message_primary
    message = str(error).lower()
    for fragment, description in CONNECTION_ERRORS:
        if fragment in message:
            return description
    return f'{type(error).__name__} (details withheld, check DATABASE_URL and the server log)'


class PIMStateDB:
    """Manages the database for tracking PIM-granted access."""

    def __init__(self, db_path: str):
        """
        Initialize the PIM state database.

        :param db_path: Path to the SQLite database file, unused with DATABASE_URL.
        """
        self.db_path = db_path
        self.database_url = os.getenv('DATABASE_URL') or None
        self.conn = None

    @property
    def description(self) -> str:
        """Where the state lives, safe to log."""
        return 'PostgreSQL (DATABASE_URL)' if self.database_url else self.db_path

    def connect(self):
        """Connect to the database and initialize schema."""
        try:
            if self.database_url:
                self._open_postgres()
            else:
                self.conn = sqlite3.connect(self.db_path)
                self.conn.row_factory = sqlite3.Row
            self._init_schema()
            logging.debug(f'Connected to PIM state database: {self.description}')
        except Exception as e:
            self.close()
            logging.error(f'Failed to connect to PIM state database: {e}')
            raise

    def _open_postgres(self):
        """Open an autocommit connection, so no transaction is ever left open."""
        try:
            conn = psycopg.connect(
                self.database_url, autocommit=True, row_factory=dict_row,
                connect_timeout=CONNECT_TIMEOUT, keepalives_idle=30,
                keepalives_interval=10, keepalives_count=3, tcp_user_timeout=30000)
            conn.execute(f"SET statement_timeout = '{STATEMENT_TIMEOUT}'")
        except Exception as e:
            raise StateDBError(_describe_error(e)) from None
        self.conn = conn

    def _run(self, query: str, params: tuple = ()) -> list:
        """
        Run one statement in its own transaction and return its rows.

        A dropped PostgreSQL connection is reopened and the statement repeated,
        which is safe because every statement here is idempotent.
        """
        if not self.database_url:
            with self.conn:
                return self.conn.execute(query, params).fetchall()

        def execute():
            cursor = self.conn.execute(query.replace('?', '%s'), params)
            return cursor.fetchall() if cursor.description else []

        try:
            try:
                return execute()
            except psycopg.OperationalError:
                if not self.conn.closed:
                    raise
                self._open_postgres()
                return execute()
        except StateDBError:
            raise
        except Exception as e:
            raise StateDBError(_describe_error(e)) from None

    def _timestamp(self, column: str) -> str:
        """Select a timestamp as the UTC string SQLite stores."""
        if not self.database_url:
            return column
        return f"to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS {column}"

    def _init_schema(self):
        """Create the state tables if they don't exist."""
        timestamp = 'TIMESTAMPTZ' if self.database_url else 'TIMESTAMP'
        self._run(f'''
            CREATE TABLE IF NOT EXISTS promoted_owners (
                github_login TEXT PRIMARY KEY,
                entra_id TEXT,
                email TEXT,
                display_name TEXT,
                promoted_at {timestamp} DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        self._run(f'''
            CREATE TABLE IF NOT EXISTS pim_team_members (
                github_login TEXT,
                team_slug TEXT,
                entra_id TEXT,
                email TEXT,
                display_name TEXT,
                added_at {timestamp} DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (github_login, team_slug)
            )
        ''')

    def ping(self):
        """Raise if the database does not answer."""
        self._run('SELECT 1')

    def save_promoted_user(self, github_login: str, entra_id: str,
                          email: str, display_name: str):
        """
        Save a promoted user to the database.

        :param github_login: GitHub username.
        :param entra_id: Entra ID user ID.
        :param email: User's email address.
        :param display_name: User's display name.
        """
        try:
            self._run('''
                INSERT INTO promoted_owners
                (github_login, entra_id, email, display_name, promoted_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (github_login) DO UPDATE SET
                    entra_id = excluded.entra_id, email = excluded.email,
                    display_name = excluded.display_name, promoted_at = excluded.promoted_at
            ''', (github_login, entra_id, email, display_name))
            logging.debug(f'Saved promoted user to DB: {github_login}')
        except Exception as e:
            logging.error(f'Failed to save promoted user {github_login}: {e}')
            raise

    def get_promoted_users(self) -> List[Dict[str, str]]:
        """
        Get all users that we have promoted.

        :return: List of dictionaries with user details.
        """
        try:
            rows = self._run(
                'SELECT github_login, entra_id, email, display_name, '
                f'{self._timestamp("promoted_at")} FROM promoted_owners'
            )
            return [dict(row) for row in rows]
        except Exception as e:
            logging.error(f'Failed to get promoted users: {e}')
            raise

    def remove_promoted_user(self, github_login: str):
        """
        Remove a user from the promoted owners tracking.

        :param github_login: GitHub username to remove.
        """
        try:
            self._run(
                'DELETE FROM promoted_owners WHERE github_login = ?',
                (github_login,)
            )
            logging.debug(f'Removed promoted user from DB: {github_login}')
        except Exception as e:
            logging.error(f'Failed to remove promoted user {github_login}: {e}')
            raise

    def is_user_promoted(self, github_login: str) -> bool:
        """
        Check if a user is in our promoted owners tracking.

        :param github_login: GitHub username to check.
        :return: True if user is tracked as promoted.
        """
        try:
            return bool(self._run(
                'SELECT 1 FROM promoted_owners WHERE github_login = ? LIMIT 1',
                (github_login,)
            ))
        except Exception as e:
            logging.error(f'Failed to check if user {github_login} is promoted: {e}')
            raise

    def get_promoted_count(self) -> int:
        """
        Get the count of promoted users.

        :return: Number of users in the database.
        """
        try:
            return self._run('SELECT COUNT(*) AS total FROM promoted_owners')[0]['total']
        except Exception as e:
            logging.error(f'Failed to get promoted user count: {e}')
            raise

    def save_pim_team_member(self, github_login: str, team_slug: str,
                             entra_id: str, email: str, display_name: str):
        """
        Record that we added a user to a GitHub team via PIM.

        :param github_login: GitHub username.
        :param team_slug: Slug of the GitHub team.
        :param entra_id: Entra ID user ID.
        :param email: User's email address.
        :param display_name: User's display name.
        """
        try:
            self._run('''
                INSERT INTO pim_team_members
                (github_login, team_slug, entra_id, email, display_name, added_at)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (github_login, team_slug) DO UPDATE SET
                    entra_id = excluded.entra_id, email = excluded.email,
                    display_name = excluded.display_name, added_at = excluded.added_at
            ''', (github_login, team_slug.lower(), entra_id, email, display_name))
            logging.debug(f'Saved PIM team member to DB: {github_login} -> {team_slug}')
        except Exception as e:
            logging.error(f'Failed to save PIM team member {github_login} -> {team_slug}: {e}')
            raise

    def get_pim_team_members(self, team_slug: Optional[str] = None) -> List[Dict[str, str]]:
        """
        Get the users we have added to GitHub teams via PIM.

        :param team_slug: Optional team slug to filter by. All teams if omitted.
        :return: List of dictionaries with membership details.
        """
        try:
            query = ('SELECT github_login, team_slug, entra_id, email, display_name, '
                     f'{self._timestamp("added_at")} FROM pim_team_members')
            params: tuple = ()
            if team_slug is not None:
                query += ' WHERE team_slug = ?'
                params = (team_slug.lower(),)
            return [dict(row) for row in self._run(query, params)]
        except Exception as e:
            logging.error(f'Failed to get PIM team members: {e}')
            raise

    def remove_pim_team_member(self, github_login: str, team_slug: str):
        """
        Remove a user from the PIM team membership tracking.

        :param github_login: GitHub username to remove.
        :param team_slug: Slug of the GitHub team.
        """
        try:
            self._run(
                'DELETE FROM pim_team_members WHERE github_login = ? AND team_slug = ?',
                (github_login, team_slug.lower())
            )
            logging.debug(f'Removed PIM team member from DB: {github_login} -> {team_slug}')
        except Exception as e:
            logging.error(f'Failed to remove PIM team member {github_login} -> {team_slug}: {e}')
            raise

    def get_pim_managed_teams(self) -> List[str]:
        """
        Get the team slugs that currently have PIM-granted members tracked.

        :return: List of team slugs.
        """
        try:
            rows = self._run('SELECT DISTINCT team_slug FROM pim_team_members')
            return [row['team_slug'] for row in rows]
        except Exception as e:
            logging.error(f'Failed to get PIM managed teams: {e}')
            raise

    def close(self):
        """Close the database connection."""
        if self.conn:
            self.conn.close()
            self.conn = None
            logging.debug('Closed PIM state database connection')
