# Authentication and Database Tests

## 1. Purpose

These tests verify the authentication functionality and supporting database constraints implemented for the Secure University Database project.

The authentication component supports the project's access-control objective by verifying user credentials and retrieving the roles assigned to authenticated users.

## 2. Test Environment

- Programming language: Python
- Database: SQLite
- Password hashing library: Argon2 (`argon2-cffi`)
- Database file: `university.db`
- Development environment: Visual Studio Code
- Authentication module: `src/auth.py`
- Database module: `src/database.py`

## 3. Authentication Tests

| Test | Expected Result | Observed Result |
|---|---|---|
| Valid username and password | User is authenticated and user information is returned | Passed |
| Incorrect password | Authentication is rejected | Passed |
| Empty or whitespace-only username | Authentication is rejected | Passed |
| Valid sample accounts | Correct directly assigned role is returned for each account | Passed |

The four sample accounts were also tested to verify that their assigned roles were retrieved correctly:

- `student1` — Student
- `instructor1` — Instructor
- `registrar1` — Registrar
- `secadmin1` — Security Administrator

## 4. Database Constraint Verification

The database was checked to verify that its supporting integrity constraints were enabled.

| Check | Expected Result | Observed Result |
|---|---|---|
| SQLite foreign-key enforcement | Enabled (`1`) | Passed (`1`) |
| Unique student-course enrollment index | Present | Passed |
| Unique user-role assignment index | Present | Passed |

The foreign-key setting ensures that SQLite enforces the declared foreign-key relationships for connections created through the database connection function.

The unique indexes prevent duplicate student-course enrollments and duplicate user-role assignments.

## 5. Summary

The authentication tests passed for valid credentials, invalid credentials, and the sample user accounts. Database verification also confirmed that foreign-key enforcement and the two unique indexes were present.

Further integration and security testing will be required when the role-based access-control and encryption components are completed.