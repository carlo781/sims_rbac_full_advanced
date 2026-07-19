<?php
/* ============================================================
   api/session_check.php
   Lets the front end ask "is anyone logged in right now, and who?"
   — needed because PHP sessions live on the server, not in the
   JavaScript state, so a page reload needs to re-ask this.
   ============================================================ */

session_start();
header('Content-Type: application/json');

if (isset($_SESSION['user_id'])) {
    echo json_encode([
        'loggedIn' => true,
        'user' => [
            'id'   => $_SESSION['user_id'],
            'name' => $_SESSION['full_name'],
            'role' => $_SESSION['role_name'],
        ],
    ]);
} else {
    echo json_encode(['loggedIn' => false]);
}
