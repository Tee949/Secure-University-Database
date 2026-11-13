"""Secure University Database RBAC, stage 2: read-only resource authorization.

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


def _exists(conn, query, params=()):
    return conn.execute(query, params).fetchone() is not None


def _keys(context, *names):
    """Fail closed if the caller supplies missing or unexpected arguments."""
    return set(context) == set(names)


def _no_resource(conn, user_id, context):
    """For list operations and creations without an existing target ID."""
    return not context


def _student_exists(conn, user_id, context):
    student_id = context.get("student_id")
    return (_keys(context, "student_id") and _valid_id(student_id)
            and _exists(conn, "SELECT 1 FROM Students WHERE student_id = ?", (student_id,)))


def _own_student(conn, user_id, context):
    student_id = context.get("student_id")
    return (_keys(context, "student_id") and _valid_id(student_id)
            and _exists(conn, "SELECT 1 FROM Students WHERE student_id = ? AND user_id = ?",
                        (student_id, user_id)))


def _student_in_assigned_course(conn, user_id, context):
    student_id = context.get("student_id")
    return (_keys(context, "student_id") and _valid_id(student_id)
            and _exists(conn, """
                SELECT 1 FROM Enrollments e
                JOIN Courses c ON c.course_id = e.course_id
                WHERE e.student_id = ? AND c.instructor_user_id = ?
            """, (student_id, user_id)))


def _course_exists(conn, user_id, context):
    course_id = context.get("course_id")
    return (_keys(context, "course_id") and _valid_id(course_id)
            and _exists(conn, "SELECT 1 FROM Courses WHERE course_id = ?", (course_id,)))


def _assigned_course(conn, user_id, context):
    course_id = context.get("course_id")
    return (_keys(context, "course_id") and _valid_id(course_id)
            and _exists(conn, "SELECT 1 FROM Courses WHERE course_id = ? AND instructor_user_id = ?",
                        (course_id, user_id)))


def _enrolled_course(conn, user_id, context):
    course_id = context.get("course_id")
    return (_keys(context, "course_id") and _valid_id(course_id)
            and _exists(conn, """
                SELECT 1 FROM Enrollments e
                JOIN Students s ON s.student_id = e.student_id
                WHERE s.user_id = ? AND e.course_id = ?
            """, (user_id, course_id)))


def _enrollment_exists(conn, user_id, context):
    enrollment_id = context.get("enrollment_id")
    return (_keys(context, "enrollment_id") and _valid_id(enrollment_id)
            and _exists(conn, "SELECT 1 FROM Enrollments WHERE enrollment_id = ?", (enrollment_id,)))


# Only the read operations are enforceable in this stage.
PERMISSION_CHECKS = {
    # Student and registrar: read-only student data
    "student:read_own": _own_student,
    "student:read_in_assigned_course": _student_in_assigned_course,
    "student:list": _no_resource,
    "student:read_all": _student_exists,

    # Course discovery and scoped viewing
    "course:list": _no_resource,
    "course:read_enrolled": _enrolled_course,
    "course:read_assigned": _assigned_course,
    "course:read_all": _course_exists,

    # Enrollment views
    "enrollment:read_own": _own_student,
    "enrollment:read_all": _no_resource,
    "enrollment:read_one": _enrollment_exists,
    "roster:read_assigned": _assigned_course,

    # Grade views
    "grade:read_own": _own_student,
    "grade:read_assigned_course": _assigned_course,
    "grade:read_all": _no_resource,
    "grade:read_one": _enrollment_exists,

    # Administrative metadata only
    "users:list_basic": _no_resource,
    "roles:read": _no_resource,
}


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
    """Return direct permissions from CURRENT UserRoles assignments"""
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
    """Check role permissions only; good for menu visibility, not data writes."""
    return (isinstance(permission, str)
            and permission in PERMISSION_CHECKS
            and permission in get_permissions(user_id, connection=connection))


def check_access(user_id, permission, *, connection=None, **context):
    """Check current role AND resource scope. Fail closed on bad/unknown inputs.

    Sample calls:
        check_access(1, 'grade:read_own', student_id=1)
        check_access(2, 'grade:update_assigned_course', enrollment_id=1)
        check_access(3, 'course:assign_instructor', course_id=1, instructor_user_id=2)
        check_access(3, 'enrollment:create', student_id=1, course_id=1)
    """
    if not _valid_id(user_id) or not isinstance(permission, str):
        return False
    policy = PERMISSION_CHECKS.get(permission)
    if policy is None:
        return False
    own_connection = connection is None
    conn = get_connection() if own_connection else connection
    try:
        if permission not in _permissions_from_connection(conn, user_id):
            return False
        return bool(policy(conn, user_id, context))
    finally:
        if own_connection:
            conn.close()


def require_access(user_id, permission, *, connection=None, **context):
    """Raise PermissionError if role/resource policy denies the operation."""
    if not check_access(user_id, permission, connection=connection, **context):
        raise PermissionError("Access denied")
