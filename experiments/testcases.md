# Security test cases

## Test setup

Run `python simple_security_tests_refactored.py` from the repository root.
The runner creates a temporary SQLite database and encryption key, seeds the
sample records, and deletes the temporary files when it exits. Each case is
reported as a pass or fail; any failed case makes the process exit unsuccessfully.

## Test cases and expected results

| ID | Area | Test case | Expected result |
|---|---|---|---|
| AUTH-01 | Authentication | Authenticate `student1` with the correct password | Authentication returns the `student1` account |
| AUTH-02 | Authentication | Authenticate `student1` with an incorrect password | Authentication returns no account |
| STUD-01 | Student access | Student reads their own student record | Access is allowed |
| STUD-02 | Student access | Student attempts to delete their own record | Access is denied |
| INST-01 | Instructor access | Instructor reads an assigned course | Access is allowed |
| INST-02 | Instructor access | Instructor reads a course not assigned to them | Access is denied |
| INST-03 | Instructor access | Instructor reads a student enrolled in an assigned course | Access is allowed |
| INST-04 | Instructor access | Instructor reads a student in a course not assigned to them | Access is denied |
| REG-01 | Registrar permissions | Registrar has student, course, enrollment, and grade permissions | All listed permissions are present |
| REG-02 | Registrar access | Registrar reads an existing student and enrollment/grade record | Both access checks are allowed |
| REG-03 | Registrar permissions | Registrar attempts to manage user roles | Role-management permission is absent |
| SEC-01 | Security Administrator | Security Administrator has basic user-list and role read/assign/revoke permissions | All listed permissions are present |
| SEC-02 | Security Administrator | Check Security Administrator permissions against academic permissions | There is no overlap |
| SEC-03 | Security Administrator | Security Administrator authorizes assigning an existing role to another user | Access is allowed |
| SEC-04 | Security Administrator | Security Administrator attempts to revoke a role not assigned to the target | Access is denied |
| SEC-05 | Security Administrator | Security Administrator authorizes revoking a role assigned to the target | Access is allowed |
| SEC-06 | Security Administrator | Security Administrator attempts to change their own role assignment | Access is denied |
| TA-01 | Teaching Assistant | Teaching Assistant inherits Student permissions | Student read-own and course-list permissions are present |
| TA-02 | Teaching Assistant | Teaching Assistant attempts to update an instructor's course grade | Instructor grade-update permission is absent |
| TA-03 | Teaching Assistant | Teaching Assistant reads an assigned course | Access is allowed |
| TA-04 | Teaching Assistant | Teaching Assistant reads an unassigned course | Access is denied |
| ENC-01 | Encryption | Encrypt and decrypt a sample field with its original context | Decryption returns the original plaintext |
| ENC-02 | Encryption at rest | Read the seeded student email directly from SQLite | Stored value differs from plaintext and decrypts with its field context |
| ENC-03 | Encryption at rest | Read the seeded student program directly from SQLite | Stored value differs from plaintext and decrypts with its field context |
| ENC-04 | Encryption at rest | Read the seeded enrollment grade directly from SQLite | Stored value differs from plaintext and decrypts with its field context |
| ENC-05 | Integrity | Modify an encrypted token and attempt decryption | Authentication rejects the tampered token |
| ENC-06 | Context binding | Decrypt a token using a different context | Authentication rejects the token |
| ENC-07 | Key management | Load the encryption key twice | Both loads return the same key and the key file exists |
| DB-01 | Database constraints | Check SQLite foreign-key enforcement on the application connection | Enforcement is enabled (`1`) |
| DB-02 | Database constraints | Insert a duplicate user-role assignment | SQLite rejects the duplicate with an integrity error |

## Expected outcome

All cases above should pass. Authorization cases verify both permitted actions
and denied access to resources outside the actor's role or assignment. Encryption
at-rest cases inspect the actual SQLite values rather than only testing the
encryption helper in isolation.