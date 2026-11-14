
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

from database import get_connection


# Create one Argon2id password hasher for the application.
password_hasher = PasswordHasher()


def hash_password(password):
    """
    Hash a password using Argon2id.

    Returns the generated password hash.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    return password_hasher.hash(password)


def verify_password(password, stored_hash):
    """
    Verify a password against its stored hash.

    Returns True if the password matches, otherwise False.
    """
    if not password or not stored_hash:
        return False

    if not isinstance(stored_hash, str):
        return False

    try:
        return password_hasher.verify(stored_hash, password)

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        TypeError
    ):
        return False


def get_user_roles(user_id):
    """
    Retrieve all roles assigned to a user.

    Returns a list of role names.
    """
    conn = get_connection()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT Roles.role_name
            FROM UserRoles
            JOIN Roles ON UserRoles.role_id = Roles.role_id
            WHERE UserRoles.user_id = ?
        """, (user_id,))

        return [row[0] for row in cursor.fetchall()]

    finally:
        conn.close()


def authenticate_user(username, password):
    """
    Authenticate a user using their username and password.

    Returns user identity and assigned roles if successful.
    Returns None if authentication fails.
    """
    if not username or not password:
        return None

    username = username.strip()

    if not username:
        return None

    conn = get_connection()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT user_id, username, password_hash
            FROM Users
            WHERE username = ?
        """, (username,))

        user = cursor.fetchone()

        if user is None:
            return None

        user_id, stored_username, stored_hash = user

        # Verify the supplied password.
        if not verify_password(password, stored_hash):
            return None

        # Retrieve roles using the same database connection.
        cursor.execute("""
            SELECT Roles.role_name
            FROM UserRoles
            JOIN Roles ON UserRoles.role_id = Roles.role_id
            WHERE UserRoles.user_id = ?
        """, (user_id,))

        roles = [row[0] for row in cursor.fetchall()]

        return {
            "user_id": user_id,
            "username": stored_username,
            "roles": roles
        }

    finally:
        conn.close()

