"""Authorization for the Secure University Database (No inheritance yet)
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


MENU_ACTIONS = {
    # Student
    "view_my_record": {"label": "View my student record", "permission": "student:read_own"},
    "view_my_enrollments": {"label": "View my enrollments", "permission": "enrollment:read_own"},
    "view_my_grades": {"label": "View my grades", "permission": "grade:read_own"},
    "browse_courses": {"label": "Browse courses", "permission": "course:list"},
    "view_enrolled_course": {"label": "View one of my courses", "permission": "course:read_enrolled"},

    # Instructor
    "view_assigned_course": {"label": "View a course I teach", "permission": "course:read_assigned"},
    "view_course_roster": {"label": "View roster for a course I teach", "permission": "roster:read_assigned"},
    "view_student_in_course": {"label": "View student course details", "permission": "student:read_in_assigned_course"},
    "view_course_grades": {"label": "View grades for a course I teach", "permission": "grade:read_assigned_course"},
    "update_course_grade": {"label": "Update grade in a course I teach", "permission": "grade:update_assigned_course"},

    # Registrar: student records
    "list_student_records": {"label": "List student records", "permission": "student:list"},
    "view_student_records": {"label": "View a student record", "permission": "student:read_all"},
    "create_student_record": {"label": "Create student record", "permission": "student:create"},
    "update_student_record": {"label": "Update student record", "permission": "student:update"},
    "delete_student_record": {"label": "Delete student record", "permission": "student:delete"},

    # Registrar: courses and instructor assignment
    "view_course": {"label": "View course details", "permission": "course:read_all"},
    "create_course": {"label": "Create course", "permission": "course:create"},
    "update_course": {"label": "Update course details", "permission": "course:update"},
    "delete_course": {"label": "Delete course", "permission": "course:delete"},
    "assign_instructor": {"label": "Assign or remove course instructor", "permission": "course:assign_instructor"},

    # Registrar: enrollments and grades
    "view_enrollments": {"label": "List all enrollments", "permission": "enrollment:read_all"},
    "view_enrollment": {"label": "View enrollment details", "permission": "enrollment:read_one"},
    "add_enrollment": {"label": "Enroll student in course", "permission": "enrollment:create"},
    "delete_enrollment": {"label": "Remove student enrollment", "permission": "enrollment:delete"},
    "view_all_grades": {"label": "List all grades", "permission": "grade:read_all"},
    "view_grade": {"label": "View a grade", "permission": "grade:read_one"},
    "update_grade": {"label": "Update or clear a grade", "permission": "grade:update_all"},

    # Security administrator
    "list_users_for_roles": {"label": "List user IDs and usernames", "permission": "users:list_basic"},
    "view_role_assignments": {"label": "View role assignments", "permission": "roles:read"},
    "assign_role": {"label": "Assign user role", "permission": "roles:assign"},
    "revoke_role": {"label": "Revoke user role", "permission": "roles:revoke"},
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


def _assigned_grade(conn, user_id, context):
    enrollment_id = context.get("enrollment_id")
    return (_keys(context, "enrollment_id") and _valid_id(enrollment_id)
            and _exists(conn, """
                SELECT 1 FROM Enrollments e
                JOIN Courses c ON c.course_id = e.course_id
                WHERE e.enrollment_id = ? AND c.instructor_user_id = ?
            """, (enrollment_id, user_id)))


def _new_enrollment(conn, user_id, context):
    student_id = context.get("student_id")
    course_id = context.get("course_id")
    return (_keys(context, "student_id", "course_id")
            and _valid_id(student_id) and _valid_id(course_id)
            and _exists(conn, "SELECT 1 FROM Students WHERE student_id = ?", (student_id,))
            and _exists(conn, "SELECT 1 FROM Courses WHERE course_id = ?", (course_id,))
            and not _exists(conn,
                            "SELECT 1 FROM Enrollments WHERE student_id = ? AND course_id = ?",
                            (student_id, course_id)))


def _instructor_assignment(conn, user_id, context):
    """Validate instructor targets. course_id is optional *only* at course creation.

    On course creation the handler must check BOTH course:create and
    course:assign_instructor before writing a non-NULL instructor_user_id.
    Existing courses must supply course_id. None means unassign instructor.
    """
    has_course = _keys(context, "course_id", "instructor_user_id")
    at_create = _keys(context, "instructor_user_id")
    if not (has_course or at_create):
        return False
    course_id = context.get("course_id")
    instructor_id = context.get("instructor_user_id")
    if has_course and not (_valid_id(course_id) and _exists(conn,
            "SELECT 1 FROM Courses WHERE course_id = ?", (course_id,))):
        return False
    if instructor_id is None:
        return True
    return (_valid_id(instructor_id) and _exists(conn, """
        SELECT 1 FROM Users u
        JOIN UserRoles ur ON ur.user_id = u.user_id
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE u.user_id = ? AND r.role_name = 'Instructor'
    """, (instructor_id,)))


def _role_target(conn, actor_id, context):
    target_id = context.get("target_user_id")
    role_name = context.get("role_name")
    return (_keys(context, "target_user_id", "role_name")
            and _valid_id(target_id) and target_id != actor_id
            and isinstance(role_name, str) and role_name in ROLE_PERMISSIONS
            and _exists(conn, "SELECT 1 FROM Users WHERE user_id = ?", (target_id,))
            and _exists(conn, "SELECT 1 FROM Roles WHERE role_name = ?", (role_name,)))


def _role_to_assign(conn, actor_id, context):
    if not _role_target(conn, actor_id, context):
        return False
    return not _exists(conn, """
        SELECT 1 FROM UserRoles ur JOIN Roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = ? AND r.role_name = ?
    """, (context["target_user_id"], context["role_name"]))


def _role_to_revoke(conn, actor_id, context):
    if not _role_target(conn, actor_id, context):
        return False
    return _exists(conn, """
        SELECT 1 FROM UserRoles ur JOIN Roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = ? AND r.role_name = ?
    """, (context["target_user_id"], context["role_name"]))


PERMISSION_CHECKS = {
    "student:read_own": _own_student,
    "student:read_in_assigned_course": _student_in_assigned_course,
    "student:list": _no_resource,
    "student:read_all": _student_exists,
    "student:create": _no_resource,
    "student:update": _student_exists,
    "student:delete": _student_exists,

    "course:list": _no_resource,
    "course:read_enrolled": _enrolled_course,
    "course:read_assigned": _assigned_course,
    "course:read_all": _course_exists,
    "course:create": _no_resource,
    "course:update": _course_exists,
    "course:delete": _course_exists,
    "course:assign_instructor": _instructor_assignment,

    "enrollment:read_own": _own_student,
    "enrollment:read_all": _no_resource,
    "enrollment:read_one": _enrollment_exists,
    "enrollment:create": _new_enrollment,
    "enrollment:delete": _enrollment_exists,
    "roster:read_assigned": _assigned_course,

    "grade:read_own": _own_student,
    "grade:read_assigned_course": _assigned_course,
    "grade:update_assigned_course": _assigned_grade,
    "grade:read_all": _no_resource,
    "grade:read_one": _enrollment_exists,
    "grade:update_all": _enrollment_exists,

    "users:list_basic": _no_resource,
    "roles:read": _no_resource,
    "roles:assign": _role_to_assign,
    "roles:revoke": _role_to_revoke,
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


def get_menu_options(user_id, *, connection=None):
    """Return allowed menu metadata, not executable handlers.

    Some menu actions still require a target resource to pass check_access.
    """
    permissions = get_permissions(user_id, connection=connection)
    return [
        {"id": action_id, "label": config["label"]}
        for action_id, config in MENU_ACTIONS.items()
        if config["permission"] in permissions
        and config["permission"] in PERMISSION_CHECKS
    ]


def check_menu_action(user_id, action_id, *, connection=None, **context):
    """Check a selected menu action AND its specific resource context."""
    if not isinstance(action_id, str):
        return False
    action = MENU_ACTIONS.get(action_id)
    if action is None:
        return False
    return check_access(user_id, action["permission"], connection=connection, **context)


def require_menu_action(user_id, action_id, *, connection=None, **context):
    """Require authorization before running an application operation."""
    if not check_menu_action(user_id, action_id, connection=connection, **context):
        raise PermissionError("Access denied")
