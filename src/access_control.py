
"""Role permissions, resource checks, and menu authorization."""

from database import get_connection


ROLE_PERMISSIONS = {
    "Student": {
        "student:read_own",
        "enrollment:read_own",
        "grade:read_own",
        "course:list",
        "course:read_enrolled",
    },
    "Teaching Assistant": {
        "course:read_assigned",
        "roster:read_assigned",
        "student:read_in_assigned_course",
        "grade:read_assigned_course",
        "grade:update_assigned_course",
    },
    "Instructor": {
        "course:list",
        "course:read_assigned",
        "roster:read_assigned",
        "student:read_in_assigned_course",
        "grade:read_assigned_course",
        "grade:update_assigned_course",
        "ta:read_course",
        "ta:assign_course",
        "ta:remove_course",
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

ROLE_PARENTS = {
    "Student": None,
    "Teaching Assistant": "Student",
    "Instructor": None,
    "Registrar": None,
    "Security Administrator": None,
}


MENU_ACTIONS = {
    "view_my_record": {"label": "View my student record", "permission": "student:read_own"},
    "view_my_enrollments": {"label": "View my enrollments", "permission": "enrollment:read_own"},
    "view_my_grades": {"label": "View my grades", "permission": "grade:read_own"},
    "browse_courses": {"label": "Browse courses", "permission": "course:list"},
    "view_enrolled_course": {"label": "View one of my courses", "permission": "course:read_enrolled"},
    "view_assigned_course": {"label": "View an assigned course", "permission": "course:read_assigned"},
    "view_course_roster": {"label": "View roster for an assigned course", "permission": "roster:read_assigned"},
    "view_student_in_course": {"label": "View student course details", "permission": "student:read_in_assigned_course"},
    "view_course_grades": {"label": "View grades for an assigned course", "permission": "grade:read_assigned_course"},
    "update_course_grade": {"label": "Update grade in an assigned course", "permission": "grade:update_assigned_course"},
    "view_course_tas": {"label": "View TAs assigned to my course", "permission": "ta:read_course"},
    "assign_course_ta": {"label": "Assign TA to my course", "permission": "ta:assign_course"},
    "remove_course_ta": {"label": "Remove TA from my course", "permission": "ta:remove_course"},
    "list_student_records": {"label": "List student records", "permission": "student:list"},
    "view_student_records": {"label": "View a student record", "permission": "student:read_all"},
    "create_student_record": {"label": "Create student record", "permission": "student:create"},
    "update_student_record": {"label": "Update student record", "permission": "student:update"},
    "delete_student_record": {"label": "Delete student record", "permission": "student:delete"},
    "view_course": {"label": "View course details", "permission": "course:read_all"},
    "create_course": {"label": "Create course", "permission": "course:create"},
    "update_course": {"label": "Update course details", "permission": "course:update"},
    "delete_course": {"label": "Delete course", "permission": "course:delete"},
    "assign_instructor": {"label": "Assign or remove course instructor", "permission": "course:assign_instructor"},
    "view_enrollments": {"label": "List all enrollments", "permission": "enrollment:read_all"},
    "view_enrollment": {"label": "View enrollment details", "permission": "enrollment:read_one"},
    "add_enrollment": {"label": "Enroll student in course", "permission": "enrollment:create"},
    "delete_enrollment": {"label": "Remove student enrollment", "permission": "enrollment:delete"},
    "view_all_grades": {"label": "List all grades", "permission": "grade:read_all"},
    "view_grade": {"label": "View a grade", "permission": "grade:read_one"},
    "update_grade": {"label": "Update or clear a grade", "permission": "grade:update_all"},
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
    return set(context) == set(names)


def _resource_id(context, name):
    if not _keys(context, name):
        return None

    value = context[name]
    return value if _valid_id(value) else None


def _no_resource(conn, user_id, context):
    return not context


def _student_exists(conn, user_id, context):
    student_id = _resource_id(context, "student_id")
    return student_id is not None and _exists(
        conn, "SELECT 1 FROM Students WHERE student_id = ?", (student_id,)
    )


def _own_student(conn, user_id, context):
    student_id = _resource_id(context, "student_id")
    return student_id is not None and _exists(
        conn,
        "SELECT 1 FROM Students WHERE student_id = ? AND user_id = ?",
        (student_id, user_id),
    )


def _teaches_or_assists(conn, user_id, course_id):
    if _exists(
        conn,
        "SELECT 1 FROM Courses WHERE course_id = ? AND instructor_user_id = ?",
        (course_id, user_id),
    ):
        return True

    if not _exists(
        conn,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'TAAssignments'",
    ):
        return False

    return _exists(
        conn,
        """
        SELECT 1 FROM TAAssignments t
        JOIN UserRoles ur ON ur.user_id = t.ta_user_id
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE t.course_id = ? AND t.ta_user_id = ?
          AND r.role_name = 'Teaching Assistant'
        """,
        (course_id, user_id),
    )


def _student_in_assigned_course(conn, user_id, context):
    if not _keys(context, "student_id", "course_id"):
        return False

    student_id = context["student_id"]
    course_id = context["course_id"]
    if not _valid_id(student_id) or not _valid_id(course_id):
        return False

    return (
        _teaches_or_assists(conn, user_id, course_id)
        and _exists(
            conn,
            "SELECT 1 FROM Enrollments WHERE student_id = ? AND course_id = ?",
            (student_id, course_id),
        )
    )


def _course_exists(conn, user_id, context):
    course_id = _resource_id(context, "course_id")
    return course_id is not None and _exists(
        conn,
        "SELECT 1 FROM Courses WHERE course_id = ?",
        (course_id,),
    )


def _assigned_course(conn, user_id, context):
    course_id = _resource_id(context, "course_id")
    return course_id is not None and _teaches_or_assists(conn, user_id, course_id)


def _enrolled_course(conn, user_id, context):
    course_id = _resource_id(context, "course_id")
    return course_id is not None and _exists(
        conn,
        """
        SELECT 1 FROM Enrollments e
        JOIN Students s ON s.student_id = e.student_id
        WHERE s.user_id = ? AND e.course_id = ?
        """,
        (user_id, course_id),
    )


def _enrollment_exists(conn, user_id, context):
    enrollment_id = _resource_id(context, "enrollment_id")
    return enrollment_id is not None and _exists(
        conn,
        "SELECT 1 FROM Enrollments WHERE enrollment_id = ?",
        (enrollment_id,),
    )


def _assigned_grade(conn, user_id, context):
    enrollment_id = _resource_id(context, "enrollment_id")
    if enrollment_id is None:
        return False

    row = conn.execute(
        """
        SELECT e.course_id, s.user_id
        FROM Enrollments e
        JOIN Students s ON s.student_id = e.student_id
        WHERE e.enrollment_id = ?
        """,
        (enrollment_id,),
    ).fetchone()

    return (
        row is not None
        and row[1] != user_id
        and _teaches_or_assists(conn, user_id, row[0])
    )


def _new_enrollment(conn, user_id, context):
    if not _keys(context, "student_id", "course_id"):
        return False

    student_id = context["student_id"]
    course_id = context["course_id"]

    if not _valid_id(student_id) or not _valid_id(course_id):
        return False

    return (
        _exists(conn, "SELECT 1 FROM Students WHERE student_id = ?", (student_id,))
        and _exists(conn, "SELECT 1 FROM Courses WHERE course_id = ?", (course_id,))
        and not _exists(
            conn,
            "SELECT 1 FROM Enrollments WHERE student_id = ? AND course_id = ?",
            (student_id, course_id),
        )
    )


def _instructor_assignment(conn, user_id, context):
    """Check an instructor assignment for an existing or newly created course.

    For a new course with an instructor, check both course:create and
    course:assign_instructor. Pass instructor_user_id=None to unassign.
    """
    existing_course = _keys(context, "course_id", "instructor_user_id")
    new_course = _keys(context, "instructor_user_id")

    if not (existing_course or new_course):
        return False

    if existing_course:
        course_id = context["course_id"]
        if not _valid_id(course_id) or not _exists(
            conn, "SELECT 1 FROM Courses WHERE course_id = ?", (course_id,)
        ):
            return False

    instructor_id = context["instructor_user_id"]

    if instructor_id is None:
        return True

    return _valid_id(instructor_id) and _exists(
        conn,
        """
        SELECT 1 FROM UserRoles ur
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = ? AND r.role_name = 'Instructor'
        """,
        (instructor_id,),
    )


def _has_ta_table(conn):
    return _exists(
        conn,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'TAAssignments'",
    )


def _instructor_course(conn, instructor_id, course_id):
    return _valid_id(course_id) and _exists(
        conn,
        "SELECT 1 FROM Courses WHERE course_id = ? AND instructor_user_id = ?",
        (course_id, instructor_id),
    )


def _ta_course_roster(conn, instructor_id, context):
    course_id = _resource_id(context, "course_id")
    return (
        course_id is not None
        and _instructor_course(conn, instructor_id, course_id)
        and _has_ta_table(conn)
    )


def _ta_course_assignment(conn, instructor_id, context, *, removing=False):
    if not _keys(context, "course_id", "ta_user_id") or not _has_ta_table(conn):
        return False

    course_id = context["course_id"]
    ta_user_id = context["ta_user_id"]

    if not _valid_id(ta_user_id) or ta_user_id == instructor_id:
        return False

    if not _instructor_course(conn, instructor_id, course_id):
        return False

    eligible = _exists(
        conn,
        """
        SELECT 1 FROM Students s
        JOIN UserRoles ur ON ur.user_id = s.user_id
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE s.user_id = ? AND r.role_name = 'Teaching Assistant'
        """,
        (ta_user_id,),
    )
    if not eligible:
        return False

    assigned = _exists(
        conn,
        "SELECT 1 FROM TAAssignments WHERE ta_user_id = ? AND course_id = ?",
        (ta_user_id, course_id),
    )
    return assigned if removing else not assigned


def _ta_to_assign(conn, instructor_id, context):
    return _ta_course_assignment(conn, instructor_id, context)


def _ta_to_remove(conn, instructor_id, context):
    return _ta_course_assignment(conn, instructor_id, context, removing=True)


def _role_target(conn, actor_id, context):
    if not _keys(context, "target_user_id", "role_name"):
        return False

    target_id = context["target_user_id"]
    role_name = context["role_name"]

    if not _valid_id(target_id) or target_id == actor_id:
        return False

    if not isinstance(role_name, str) or role_name not in ROLE_PERMISSIONS:
        return False

    return (
        _exists(conn, "SELECT 1 FROM Users WHERE user_id = ?", (target_id,))
        and _exists(conn, "SELECT 1 FROM Roles WHERE role_name = ?", (role_name,))
    )


def _role_to_assign(conn, actor_id, context):
    if not _role_target(conn, actor_id, context):
        return False

    return not _exists(
        conn,
        """
        SELECT 1 FROM UserRoles ur
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = ? AND r.role_name = ?
        """,
        (context["target_user_id"], context["role_name"]),
    )


def _role_to_revoke(conn, actor_id, context):
    if not _role_target(conn, actor_id, context):
        return False

    return _exists(
        conn,
        """
        SELECT 1 FROM UserRoles ur
        JOIN Roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = ? AND r.role_name = ?
        """,
        (context["target_user_id"], context["role_name"]),
    )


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
    "ta:read_course": _ta_course_roster,
    "ta:assign_course": _ta_to_assign,
    "ta:remove_course": _ta_to_remove,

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

    rows = conn.execute(
        "SELECT role_id, role_name, parent_role_id FROM Roles"
    ).fetchall()
    roles = {role_id: (name, parent_id) for role_id, name, parent_id in rows}

    assignments = conn.execute(
        "SELECT role_id FROM UserRoles WHERE user_id = ?", (user_id,)
    ).fetchall()

    permissions = set()
    for (role_id,) in assignments:
        current_id = role_id
        visited = set()
        while current_id is not None:
            if current_id in visited or current_id not in roles:
                return set()
            visited.add(current_id)

            role_name, parent_id = roles[current_id]
            if role_name not in ROLE_PERMISSIONS or role_name not in ROLE_PARENTS:
                return set()

            expected_parent = ROLE_PARENTS[role_name]
            if expected_parent is None:
                if parent_id is not None:
                    return set()
            elif parent_id not in roles or roles[parent_id][0] != expected_parent:
                return set()

            permissions.update(ROLE_PERMISSIONS[role_name])
            current_id = parent_id

    return permissions


def get_permissions(user_id):
    """Return direct and inherited permissions from current role assignments."""
    if not _valid_id(user_id):
        return set()

    conn = get_connection()

    try:
        return _permissions_from_connection(conn, user_id)
    finally:
        conn.close()


def has_permission(user_id, permission):
    """Check role permissions without checking a particular record."""
    return (
        isinstance(permission, str)
        and permission in PERMISSION_CHECKS
        and permission in get_permissions(user_id)
    )


def check_access(user_id, permission, *, connection=None, **context):
    """Check a role's permission and its access to a specific resource.

    Examples:
        check_access(1, "grade:read_own", student_id=1)
        check_access(2, "grade:update_assigned_course", enrollment_id=1)
        check_access(2, "student:read_in_assigned_course", student_id=1, course_id=1)
        check_access(3, "course:assign_instructor", course_id=1, instructor_user_id=2)
    """
    if not _valid_id(user_id) or not isinstance(permission, str):
        return False

    policy = PERMISSION_CHECKS.get(permission)

    if policy is None:
        return False

    conn = connection if connection is not None else get_connection()

    try:
        permissions = _permissions_from_connection(conn, user_id)
        return permission in permissions and bool(policy(conn, user_id, context))
    finally:
        if connection is None:
            conn.close()


def require_access(user_id, permission, *, connection=None, **context):
    """Raise PermissionError if the operation is not authorized."""
    if not check_access(user_id, permission, connection=connection, **context):
        raise PermissionError("Access denied")


def get_menu_options(user_id):
    """Return the menu actions available to the user."""
    permissions = get_permissions(user_id)

    return [
        {"id": action_id, "label": action["label"]}
        for action_id, action in MENU_ACTIONS.items()
        if action["permission"] in permissions
        and action["permission"] in PERMISSION_CHECKS
    ]


def check_menu_action(user_id, action_id, *, connection=None, **context):
    """Check authorization for a chosen menu action."""
    if not isinstance(action_id, str) or action_id not in MENU_ACTIONS:
        return False

    permission = MENU_ACTIONS[action_id]["permission"]

    return check_access(user_id, permission, connection=connection, **context)


def require_menu_action(user_id, action_id, *, connection=None, **context):
    """Raise PermissionError if a selected menu action is not authorized."""
    if not check_menu_action(user_id, action_id, connection=connection, **context):
        raise PermissionError("Access denied")
