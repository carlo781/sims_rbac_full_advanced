<?php
/* ============================================================
   api/db_connect.php
   Opens ONE shared database connection (using PDO) to sims_db.
   Every other file in /api starts with:  require __DIR__ . '/db_connect.php';
   After that line runs, those files can just use $pdo.

   XAMPP defaults are host=localhost, user=root, password=''.
   If you ever set a MySQL root password yourself, update $DB_PASS.
   ============================================================ */

$DB_HOST = 'localhost';
$DB_NAME = 'sims_db';
$DB_USER = 'root';
$DB_PASS = ''; // change this only if your MySQL root user has a password

try {
    $pdo = new PDO(
        "mysql:host=$DB_HOST;dbname=$DB_NAME;charset=utf8mb4",
        $DB_USER,
        $DB_PASS,
        [
            // Throw real exceptions on DB errors instead of failing silently.
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            // Rows come back as ['column_name' => value], which is easier to
            // turn into JSON than PDO's default mixed numeric+string keys.
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            // Real prepared statements sent to MySQL (not PHP-side emulation)
            // — this is what actually protects against SQL injection.
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
} catch (PDOException $e) {
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode([
        'error'  => 'Database connection failed. Is MySQL running in XAMPP, and does the "sims_db" database exist?',
        'detail' => $e->getMessage(),
    ]);
    exit;
}
