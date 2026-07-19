<?php
/* ============================================================
   api/login.php
   Real authentication against MySQL, replacing the front end's
   current "check a JS array in the browser" login.

   POST fields:  email, password
   Success JSON: { "success": true, "user": { id, name, email, role, mfa, studentId } }
   Failure JSON: { "success": false, "error": "..." }

   Mirrors the lockout rules already documented in the front end
   (sims-data.js): MAX_FAILED_ATTEMPTS = 3, LOCK_MINUTES = 15.
   Here they're enforced for real, in the database, instead of
   just in a JS variable the browser could ignore.
   ============================================================ */

session_start();
header('Content-Type: application/json');
require __DIR__ . '/db_connect.php';

const MAX_FAILED_ATTEMPTS = 3;
const LOCK_MINUTES = 15;

$email = trim($_POST['email'] ?? '');
$password = (string)($_POST['password'] ?? '');

if ($email === '' || $password === '') {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Email and password are required.']);
    exit;
}

$stmt = $pdo->prepare('
    SELECT u.user_id, u.full_name, u.email, u.password_hash, u.account_status,
           u.mfa_required, u.failed_attempts, u.locked_until, u.student_id,
           r.role_name
    FROM users u
    JOIN roles r ON r.role_id = u.role_id
    WHERE u.email = :email
    LIMIT 1
');
$stmt->execute(['email' => $email]);
$user = $stmt->fetch();

// Same error message whether the email doesn't exist or the password is
// wrong, so a caller can't use this endpoint to guess valid emails.
$invalidCredentials = ['success' => false, 'error' => 'Incorrect email or password.'];

if (!$user) {
    echo json_encode($invalidCredentials);
    exit;
}

if ($user['account_status'] !== 'Active') {
    echo json_encode(['success' => false, 'error' => 'This account has been disabled.']);
    exit;
}

if ($user['locked_until'] && strtotime($user['locked_until']) > time()) {
    $minutesLeft = (int)ceil((strtotime($user['locked_until']) - time()) / 60);
    echo json_encode([
        'success'        => false,
        'error'          => "Account locked. Try again in $minutesLeft minute(s).",
        'failedAttempts' => (int)$user['failed_attempts'],
        'lockedUntil'    => date('c', strtotime($user['locked_until'])),
    ]);
    exit;
}

if (!password_verify($password, $user['password_hash'])) {
    $attempts = $user['failed_attempts'] + 1;
    if ($attempts >= MAX_FAILED_ATTEMPTS) {
        $lockUntilSql = date('Y-m-d H:i:s', time() + LOCK_MINUTES * 60);
        $upd = $pdo->prepare('UPDATE users SET failed_attempts = :a, locked_until = :l WHERE user_id = :id');
        $upd->execute(['a' => $attempts, 'l' => $lockUntilSql, 'id' => $user['user_id']]);
        echo json_encode([
            'success'        => false,
            'error'          => 'Too many failed attempts. Account locked for ' . LOCK_MINUTES . ' minutes.',
            'failedAttempts' => $attempts,
            'lockedUntil'    => date('c', strtotime($lockUntilSql)), // ISO 8601, matches JS toISOString()
        ]);
    } else {
        $upd = $pdo->prepare('UPDATE users SET failed_attempts = :a WHERE user_id = :id');
        $upd->execute(['a' => $attempts, 'id' => $user['user_id']]);
        echo json_encode([
            'success'        => false,
            'error'          => 'Incorrect email or password. Attempt ' . $attempts . '/' . MAX_FAILED_ATTEMPTS . '.',
            'failedAttempts' => $attempts,
            'lockedUntil'    => null,
        ]);
    }
    exit;
}

// Success: reset lockout counters, record the login, start the real session.
$upd = $pdo->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = NOW() WHERE user_id = :id');
$upd->execute(['id' => $user['user_id']]);

$_SESSION['user_id']   = (int)$user['user_id'];
$_SESSION['role_name'] = $user['role_name'];
$_SESSION['full_name'] = $user['full_name'];

echo json_encode([
    'success' => true,
    'user' => [
        'id'        => (int)$user['user_id'],
        'name'      => $user['full_name'],
        'email'     => $user['email'],
        'role'      => $user['role_name'],
        'mfa'       => (bool)$user['mfa_required'],
        'studentId' => $user['student_id'] !== null ? (int)$user['student_id'] : null,
    ],
]);