# Phase 1: Connect a real MySQL database (test only, doesn't touch your working app)

This adds a new `api/` folder with PHP files that talk to real MySQL. Nothing
in your existing `index.html` / `sims-*.js` app changes yet — this is purely
additive, so if anything goes wrong here, your current working demo is
completely unaffected.

## What you're proving in this phase
That your PHP + MySQL setup can register a real login, checking a real
password hash against a real database table, with real lockout after 3
failed attempts — completely independent of the browser.

## Steps

**1. Copy files into place**
Put the whole `api/` folder inside `sims_rbac_full_advanced`, so you have:
```
C:\xampp\htdocs\sims_rbac_full_advanced\api\db_connect.php
C:\xampp\htdocs\sims_rbac_full_advanced\api\generate_hashes.php
C:\xampp\htdocs\sims_rbac_full_advanced\api\login.php
C:\xampp\htdocs\sims_rbac_full_advanced\api\logout.php
C:\xampp\htdocs\sims_rbac_full_advanced\api\session_check.php
C:\xampp\htdocs\sims_rbac_full_advanced\api\test_login.html
```

**2. Start both Apache *and* MySQL**
Open XAMPP Control Panel → click **Start** next to both **Apache** and
**MySQL**. (Last time we only needed Apache — PHP talking to a database
needs MySQL running too.)

**3. Import the schema**
Go to `http://localhost/phpmyadmin`. Click the **SQL** tab at the top,
paste in the entire contents of `sims_database.sql`, and click **Go**.
This is safe to run even if you already have a `sims_db` database or
something different — the very first line is
`DROP DATABASE IF EXISTS sims_db`, so it always starts fresh.

Afterward, click on the `sims_db` database in the left sidebar and confirm
you see tables like `users`, `students`, `roles`, `permissions`, etc., and
that `users` has 7 rows.

**4. Generate real password hashes**
Visit this in your browser:
```
http://localhost/sims_rbac_full_advanced/api/generate_hashes.php
```
It will print several `UPDATE users SET password_hash = '...' WHERE email = '...';`
lines. Copy all of them, go back to phpMyAdmin's **SQL** tab, paste, and
click **Go**.

**5. Clean up the hash generator**
Delete (or rename) `api/generate_hashes.php` now that you've used it — a
script that prints working password hashes for known emails shouldn't stay
on a live server.

**6. Test it**
Visit:
```
http://localhost/sims_rbac_full_advanced/api/test_login.html
```
It's pre-filled with `admin@school.edu` / `admin123`. Click **Test login** —
you should see `"success": true` and the admin's info in JSON.

Then try things that should fail, to confirm the security logic works for
real, not just in the browser:
- Wrong password → `"Incorrect email or password."`
- Wrong password **3 times in a row** → account locks for 15 minutes. Check
  phpMyAdmin's `users` table — you'll see `failed_attempts` and
  `locked_until` actually change in the database.
- `disabled@school.edu` / `disabled123` → `"This account has been disabled."`

## If something fails
- **"Database connection failed"** → MySQL isn't running, or the database
  isn't named `sims_db`. Check XAMPP Control Panel, and check the database
  name in phpMyAdmin's sidebar.
- **Blank page instead of JSON** → usually a PHP syntax error. Check XAMPP's
  Apache error log (XAMPP Control Panel → Apache → Logs → `php_error_log`)
  for the exact line.
- **"Request failed" in the test page** → you probably opened the file
  directly (`file://...`) instead of through `http://localhost/...`. PHP
  only runs through the server.

## What's next (Phase 2, once this works)
Once you've confirmed login.php works against real data, the next step is
wiring this into the actual app: changing `completeLogin()` in
`sims-auth.js` to call `fetch('api/login.php', ...)` instead of checking
the local `SEED_USERS` array, and doing the same pattern for students,
attendance, grades, and the rest — one module at a time, testing each
before moving to the next. Let me know once Phase 1 works for you and
we'll move on to that.
