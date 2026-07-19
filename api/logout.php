<?php
/* ============================================================
   api/logout.php
   Destroys the real server-side session (not just clearing a JS
   variable, which is all the current front end does).
   ============================================================ */

session_start();
header('Content-Type: application/json');

$_SESSION = [];
session_destroy();

echo json_encode(['success' => true]);
