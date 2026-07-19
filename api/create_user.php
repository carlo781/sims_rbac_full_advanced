<?php
/* ============================================================
   api/create_user.php
   Creates a real account in MySQL, so it can actually log in
   through login.php afterward — fixes the bug where "Create Demo
   User" only wrote to the browser and produced accounts that could
   never sign in for real.

   Requires a real, currently-logged-in Administrator SESSION,
   checked here on the server — not just trusted because the browser
   said so. This is the first endpoint in this project to enforce
   that server-side, made possible by the real sessions wired up in
   Phase 3 (see api/session_check.php).

   POST fields: name, email, password, role, student_number (optional), mfa ("true"/"false", optional)
   Success JSON: { success: true, user: { id, name, email, role } }
   Failure JSON: { success: false, error: "..." }
   ============================================================ */

session_start();
header('Content-Type: application/json');
require __DIR__ . '/db_connect.php';

if (!isset($_SESSION['role_name']) || $_SESSION['role_name'] !== 'Administrator') {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'Only a signed-in Administrator can create user accounts.']);
    exit;
}

$name = trim($_POST['name'] ?? '');
$email = trim($_POST['email'] ?? '');
$password = (string)($_POST['password'] ?? '');
$role = trim($_POST['role'] ?? '');
$studentNumber = trim($_POST['student_number'] ?? '');
$mfa = (($_POST['mfa'] ?? 'false') === 'true') ? 1 : 0;

if ($name === '' || $email === '' || $password === '' || $role === '') {
    echo json_encode(['success' => false, 'error' => 'Name, email, password, and role are required.']);
    exit;
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    echo json_encode(['success' => false, 'error' => 'Enter a valid email address.']);
    exit;
}
if (strlen($password) < 8) {
    echo json_encode(['success' => false, 'error' => 'Temporary password must be at least 8 characters.']);
    exit;
}

$roleStmt = $pdo->prepare('SELECT role_id FROM roles WHERE role_name = :role');
$roleStmt->execute(['role' => $role]);
$roleRow = $roleStmt->fetch();
if (!$roleRow) {
    echo json_encode(['success' => false, 'error' => "Unknown role: $role"]);
    exit;
}

// Optional link to a student record. Only the originally-seeded students
// exist in MySQL right now (Enrollment is still browser-only, same
// limitation documented everywhere else in this project) — so this can
// correctly fail for a student created after the demo data was seeded.
$studentId = null;
if ($studentNumber !== '') {
    $stuStmt = $pdo->prepare('SELECT student_id FROM students WHERE student_number = :num');
    $stuStmt->execute(['num' => $studentNumber]);
    $stuRow = $stuStmt->fetch();
    if (!$stuRow) {
        echo json_encode([
            'success' => false,
            'error' => "No MySQL student record found for $studentNumber. Only the original demo students exist in the database — students enrolled afterward via the Enrollment page only exist in the browser, not MySQL, yet.",
        ]);
        exit;
    }
    $studentId = $stuRow['student_id'];
}

if (strtolower($role) === 'student' && !$studentId) {
    echo json_encode(['success' => false, 'error' => 'Student role must be linked to an existing MySQL student record.']);
    exit;
}

$dupStmt = $pdo->prepare('SELECT user_id FROM users WHERE email = :email');
$dupStmt->execute(['email' => $email]);
if ($dupStmt->fetch()) {
    echo json_encode(['success' => false, 'error' => 'That email is already registered.']);
    exit;
}

$hash = password_hash($password, PASSWORD_BCRYPT);
$insert = $pdo->prepare('
    INSERT INTO users (full_name, email, password_hash, role_id, student_id, mfa_required)
    VALUES (:name, :email, :hash, :role_id, :student_id, :mfa)
');
$insert->execute([
    'name' => $name,
    'email' => $email,
    'hash' => $hash,
    'role_id' => $roleRow['role_id'],
    'student_id' => $studentId,
    'mfa' => $mfa,
]);

echo json_encode([
    'success' => true,
    'user' => [
        'id' => (int)$pdo->lastInsertId(),
        'name' => $name,
        'email' => $email,
        'role' => $role,
    ],
]);
