"""Secure University Database RBAC, stage 1: role definitions and direct permission lookup.

This is a teaching/project development snapshot, not the final integration.
All database mutations are performed by the application, not this module.
"""

from database import get_connection
ROLE_PERMISSIONS = {
    "Student": {
        "student:read_own",
        "enrollment:read_own",
        "grade:read_own",
        "course:list",
        "course:read_enrolled",
    },
    "Instructor": {
        "course:list",
        "course:read_assigned",
        "roster:read_assigned",
        "student:read_in_assigned_course",
        "grade:read_assigned_course",
        "grade:update_assigned_course",
    },
    "Registrar": {
        "student:list",
        "student:read_all",
        "student:create",
        "student:update",
        "student:delete",
        "course:list",
        "course:read_all",
        "course:create",
        "course:update",
        "course:delete",
        "course:assign_instructor",
        "enrollment:read_all",
        "enrollment:read_one",
        "enrollment:create",
        "enrollment:delete",
        "grade:read_all",
        "grade:read_one",
        "grade:update_all",
    },
    "Security Administrator": {
        "users:list_basic",
        "roles:read",
        "roles:assign",
        "roles:revoke",
    },
}


def _valid_id(value):
    return type(value) is int and value > 0


def _permissions_from_connection(conn, user_id):
    if not _valid_id(user_id):
        return set()
    rows = conn.execute("""
        SELECT r.role_name FROM UserRoles ur
        JOIN Roles r ON r.role_id = ur.role_id
        JOIN Users u ON u.user_id = ur.user_id
        WHERE ur.user_id = ?
    """, (user_id,)).fetchall()
    permissions = set()
    for (role_name,) in rows:
        permissions.update(ROLE_PERMISSIONS.get(role_name, set()))
    return permissions


def get_permissions(user_id, *, connection=None):
    """Return direct permissions from CURRENT UserRoles assignments (no inheritance)."""
    if not _valid_id(user_id):
        return set()
    if connection is not None:
        return _permissions_from_connection(connection, user_id)
    conn = get_connection()
    try:
        return _permissions_from_connection(conn, user_id)
    finally:
        conn.close()


def has_permission(user_id, permission, *, connection=None):
    """Role-only check. NOT sufficient to authorize a target record."""
    return isinstance(permission, str) and permission in get_permissions(
        user_id, connection=connection
    )
