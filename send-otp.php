<?php
require_once __DIR__ . '/includes/otp.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: login.php');
    exit;
}
verify_csrf_token();

$purposeInput = $_POST['purpose'] ?? '';
$purpose = is_string($purposeInput) ? $purposeInput : '';
if (!in_array($purpose, ['register', 'reset_password'], true)) {
    header('Location: login.php');
    exit;
}
$email = $purpose === 'register'
    ? ($_SESSION['pending_registration_email'] ?? '')
    : ($_SESSION['password_reset_email'] ?? '');
if (!is_string($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    header('Location: ' . ($purpose === 'register' ? 'register.php' : 'forgot-password.php'));
    exit;
}

try {
    create_and_send_otp(db(), $email, $purpose, null, null, true);
    header('Location: verify-otp.php?purpose=' . rawurlencode($purpose) . '&resent=1');
    exit;
} catch (DomainException $exception) {
    $_SESSION['otp_resend_message'] = $exception->getMessage();
    header('Location: verify-otp.php?purpose=' . rawurlencode($purpose));
    exit;
} catch (Throwable $exception) {
    error_log('Book Store OTP resend failed: ' . $exception->getMessage());
    $_SESSION['otp_resend_message'] = 'We could not resend the code. Please check the email configuration and try again.';
    header('Location: verify-otp.php?purpose=' . rawurlencode($purpose));
    exit;
}
