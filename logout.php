<?php
require_once __DIR__ . '/includes/app.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: login.php' . ($studentSessionTimedOut ? '?session_expired=1' : ''));
    exit;
}

verify_csrf_token();
$userId = filter_var($_SESSION['user']['id'] ?? null, FILTER_VALIDATE_INT);
$timeoutInput = $_POST['session_timeout'] ?? '0';
$studentSessionTimedOut = ($_SESSION['user']['role'] ?? '') === 'student'
    && is_string($timeoutInput)
    && $timeoutInput === '1'
    && (int) ($_SESSION['student_session_expires_at'] ?? 0) <= time();
$logFailure = false;
if ($userId) {
    try {
        audit_log(
            db(),
            $userId,
            $studentSessionTimedOut ? 'session_timeout' : 'logout',
            $studentSessionTimedOut ? 'Student session expired after one hour.' : 'Account signed out.',
            'auth',
            $userId
        );
    } catch (PDOException $exception) {
        error_log('Book Store logout audit failed: ' . $exception->getMessage());
        $logFailure = true;
    }
}
$_SESSION = [];
session_destroy();
if ($logFailure) {
    http_response_code(503);
    exit('You have been signed out, but the activity could not be saved.');
}
header('Location: login.php');
exit;
