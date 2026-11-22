# Security test results

## Execution

- Date: 2026-11-21
- Command: `python simple_security_tests_refactored.py`
- Outcome: **30/30 checks passed**
- Exit status: `0`

The test runner used a temporary SQLite database and temporary encryption key.
It printed `[PASS]` for every check and reported `Summary: 30/30 checks passed.`

## Results by case

| ID | Actual result |
|---|---|
| AUTH-01 | Passed — valid credentials authenticated `student1` |
| AUTH-02 | Passed — incorrect credentials returned no account |
| STUD-01 | Passed — student access to their own record was allowed |
| STUD-02 | Passed — student deletion permission was denied |
| INST-01 | Passed — instructor access to the assigned course was allowed |
| INST-02 | Passed — instructor access to an unassigned course was denied |
| INST-03 | Passed — instructor access to an enrolled student in the assigned course was allowed |
| INST-04 | Passed — instructor access to the student through an unassigned course was denied |
| REG-01 | Passed — Registrar had the tested student, course, enrollment, and grade permissions |
| REG-02 | Passed — Registrar access to the existing student and enrollment record was allowed |
| REG-03 | Passed — Registrar did not have role-management permission |
| SEC-01 | Passed — Security Administrator had user-list and role read/assign/revoke permissions |
| SEC-02 | Passed — Security Administrator permissions had no overlap with academic permissions |
| SEC-03 | Passed — Security Administrator could authorize assigning an unassigned role to another user |
| SEC-04 | Passed — revoking a role not assigned to the target was denied |
| SEC-05 | Passed — Security Administrator could authorize revoking an assigned role |
| SEC-06 | Passed — changing the Security Administrator's own role assignment was denied |
| TA-01 | Passed — Teaching Assistant inherited Student read-own and course-list permissions |
| TA-02 | Passed — Teaching Assistant did not receive instructor grade-update permission |
| TA-03 | Passed — Teaching Assistant access to the assigned course was allowed |
| TA-04 | Passed — Teaching Assistant access to an unassigned course was denied |
| ENC-01 | Passed — encryption/decryption returned the original sample plaintext |
| ENC-02 | Passed — raw email differed from plaintext and decrypted correctly with its field context |
| ENC-03 | Passed — raw program differed from plaintext and decrypted correctly with its field context |
| ENC-04 | Passed — raw grade differed from plaintext and decrypted correctly with its field context |
| ENC-05 | Passed — tampered ciphertext was rejected |
| ENC-06 | Passed — ciphertext decrypted with the wrong context was rejected |
| ENC-07 | Passed — repeated key loads returned the same key and the key file existed |
| DB-01 | Passed — SQLite foreign-key enforcement was enabled |
| DB-02 | Passed — duplicate user-role assignment was rejected by SQLite |

These are results from the executable integration runner, not anticipated
outcomes. Re-run the command above after changes to reproduce them.