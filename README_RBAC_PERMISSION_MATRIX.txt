SIMS — Advanced RBAC with Editable Permission Matrix
====================================================

Open index.html in a browser.

Demo login:
- Administrator: admin@school.edu / admin123 / MFA 123456
- Security Officer: security@school.edu / security123 / MFA 123456
- Registrar: registrar@school.edu / registrar123
- Teacher: teacher@school.edu / teacher123
- Student: student.racky@school.edu / student123

New RBAC features in this version:
1. Editable permission matrix
   - Go to Users & Roles as Administrator.
   - In the RBAC Permission Matrix, check/uncheck permissions for each role.
   - Menus and buttons change based on the updated role permissions.

2. Protected Administrator permissions
   - Critical Administrator permissions are locked so the system owner cannot accidentally lose access to RBAC controls.

3. User permission overrides
   - Select a user in the User Permission Overrides section.
   - Grant extra permissions to that specific user.
   - Deny permissions from that specific user even if their role has the permission.
   - Deny wins over Grant.

4. User enable/disable controls
   - Administrator can enable or disable user accounts from Users & Roles.

5. Role changes separated from permission changes
   - users.manage controls account status, lock reset, MFA, and user creation.
   - roles.manage controls changing a user's assigned role.
   - permissions.manage controls the permission matrix and user overrides.

Important security note:
This project is still frontend-only HTML/CSS/JS. It is good for demonstration, UI, and school project purposes. In a real system, permission checks must be enforced by the server/API and database, not only by JavaScript.
