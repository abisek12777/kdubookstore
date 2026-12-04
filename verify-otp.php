<?php
require_once __DIR__ . '/includes/otp.php';

$purpose = $_GET['purpose'] ?? $_POST['purpose'] ?? '';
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

$error = isset($_SESSION['otp_resend_message']) && is_string($_SESSION['otp_resend_message'])
    ? $_SESSION['otp_resend_message'] : '';
unset($_SESSION['otp_resend_message']);
$success = false;
if (isset($_GET['resent']) && $_GET['resent'] === '1') {
    $success = true;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_token();
    $codeInput = $_POST['otp'] ?? '';
    $code = is_string($codeInput) ? trim($codeInput) : '';
    if (!preg_match('/^\d{6}$/', $code)) {
        $error = 'Enter the 6-digit code sent to your email.';
    } else {
        try {
            $pdo = db();
            $pdo->beginTransaction();
            $query = $pdo->prepare(
                'SELECT * FROM otp_verifications
                 WHERE email = :email AND purpose = :purpose
                   AND expires_at > UTC_TIMESTAMP()
                 LIMIT 1 FOR UPDATE'
            );
            $query->execute(['email' => $email, 'purpose' => $purpose]);
            $record = $query->fetch();

            if (!$record) {
                $pdo->rollBack();
                $error = 'This code has expired or is no longer valid. Request a new code.';
            } elseif ((int) $record['attempts'] >= 5) {
                $pdo->commit();
                $error = 'Too many incorrect attempts. Resend a new code to continue.';
            } elseif (!password_verify($code, $record['otp_hash'])) {
                $attempts = (int) $record['attempts'] + 1;
                $update = $pdo->prepare('UPDATE otp_verifications SET attempts = :attempts WHERE id = :id');
                $update->execute(['attempts' => $attempts, 'id' => $record['id']]);
                $pdo->commit();
                $error = $attempts >= 5
                    ? 'Too many incorrect attempts. Request a new code.'
                    : 'That code is incorrect. Please try again.';
            } else {
                if ($purpose === 'register') {
                    $pending = json_decode((string) $record['payload_json'], true);
                    if (!is_array($pending) || empty($pending['student_id']) || empty($pending['password_hash'])
                        || !isset($pending['full_name'], $pending['email'], $pending['date_of_birth'], $pending['phone'], $pending['department'])) {
                        throw new RuntimeException('Pending registration data is incomplete.');
                    }
                    $exists = $pdo->prepare('SELECT id FROM users WHERE student_id = :student_id OR email = :email LIMIT 1');
                    $exists->execute([
                        'student_id' => $pending['student_id'],
                        'email' => $pending['email'],
                    ]);
                    if ($exists->fetch()) {
                        $pdo->rollBack();
                        $error = 'That KDU ID or email address is already registered. Please sign in.';
                    } else {
                        $insert = $pdo->prepare(
                            'INSERT INTO users
                             (student_id, full_name, email, date_of_birth, phone, department, password_hash, role)
                             VALUES (:student_id, :full_name, :email, :date_of_birth, :phone, :department, :password_hash, \'student\')'
                        );
                        $insert->execute([
                            'student_id' => $pending['student_id'],
                            'full_name' => $pending['full_name'],
                            'email' => $pending['email'],
                            'date_of_birth' => $pending['date_of_birth'],
                            'phone' => $pending['phone'],
                            'department' => $pending['department'],
                            'password_hash' => $pending['password_hash'],
                        ]);
                        $userId = (int) $pdo->lastInsertId();
                        audit_log($pdo, $userId, 'registration', 'Student account registered after email verification.', 'user', $userId);
                        $delete = $pdo->prepare('DELETE FROM otp_verifications WHERE id = :id');
                        $delete->execute(['id' => $record['id']]);
                        $pdo->commit();
                        unset($_SESSION['pending_registration_email']);
                        header('Location: login.php?registered=1');
                        exit;
                    }
                } else {
                    $userId = (int) $record['user_id'];
                    if ($userId < 1) {
                        throw new RuntimeException('Password reset OTP has no associated account.');
                    }
                    $delete = $pdo->prepare('DELETE FROM otp_verifications WHERE id = :id');
                    $delete->execute(['id' => $record['id']]);
                    $pdo->commit();
                    $_SESSION['password_reset_user_id'] = $userId;
                    $_SESSION['password_reset_expires_at'] = time() + 600;
                    unset($_SESSION['password_reset_email']);
                    header('Location: reset-password.php');
                    exit;
                }
            }
        } catch (Throwable $exception) {
            if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            error_log('Book Store OTP verification failed: ' . $exception->getMessage());
            $error = 'Verification is temporarily unavailable. Please try again.';
        }
    }
}

$secondsUntilResend = 0;
try {
    $secondsUntilResend = otp_seconds_until_resend(db(), $email, $purpose);
} catch (Throwable $exception) {
    error_log('Book Store OTP resend timer lookup failed: ' . $exception->getMessage());
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#102744">
    <title>Verify email | KDU Global Book Store</title>
    <link rel="stylesheet" href="assets/css/site.css?v=20261121">
  <link rel="icon" type="image/png" href="assets/images/kdu.png">
</head>
<body class="auth-page">
    <header class="auth-header">
        <a class="wordmark" href="index.php" aria-label="KDU Global Book Store home">
            <img class="brand-logo" src="assets/images/kdu-logo.png" alt="Kyungdong University">
        </a>
        <a class="auth-back" href="<?php echo $purpose === 'register' ? 'register.php' : 'forgot-password.php'; ?>"><span aria-hidden="true">←</span> Back</a>
    </header>
    <main class="auth-layout">
        <section class="auth-visual auth-visual-register">
            <div class="auth-visual-overlay"></div>
            <div class="auth-visual-copy">
                <p class="eyebrow eyebrow-light"><span></span> EMAIL VERIFICATION</p>
                <h1>One more<br><em>step to go.</em></h1>
                <p>Enter the 6-digit code we sent to your email address.</p>
            </div>
            <span class="auth-visual-note">KDU GLOBAL · LEARN WITHOUT LIMITS</span>
        </section>
        <section class="auth-form-side">
            <div class="auth-form-wrap">
                <p class="eyebrow"><span></span> VERIFY YOUR EMAIL</p>
                <h2>Enter your OTP</h2>
                <p class="auth-subtitle">We sent a 6-digit code to <strong><?php echo e($email); ?></strong>. It expires in 5 minutes.</p>
                <?php if ($success): ?><div class="form-success" role="status">A new verification code has been sent to your email.</div><?php endif; ?>
                <?php if ($error !== ''): ?><div class="form-alert" role="alert"><?php echo e($error); ?></div><?php endif; ?>
                <form class="account-form" method="post" action="verify-otp.php">
                    <?php echo csrf_field(); ?>
                    <input type="hidden" name="purpose" value="<?php echo e($purpose); ?>">
                    <label for="otp">6-digit verification code</label>
                    <input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code"
                           pattern="[0-9]{6}" minlength="6" maxlength="6" required autofocus
                           placeholder="Enter 6-digit code">
                    <button class="button button-navy button-full" type="submit">Verify code <span aria-hidden="true">→</span></button>
                </form>
                <form class="account-form" method="post" action="send-otp.php" style="margin-top:14px">
                    <?php echo csrf_field(); ?>
                    <input type="hidden" name="purpose" value="<?php echo e($purpose); ?>">
                    <button id="resend-button" class="button button-full" type="submit"
                            data-remaining="<?php echo (int) $secondsUntilResend; ?>"
                            <?php echo $secondsUntilResend > 0 ? 'disabled' : ''; ?>>
                        <?php echo $secondsUntilResend > 0 ? 'Resend code (' . (int) $secondsUntilResend . 's)' : 'Resend code'; ?>
                    </button>
                </form>
                <p class="auth-switch">Check your spam or junk folder if the email is not in your inbox.</p>
            </div>
        </section>
    </main>
    <footer class="auth-footer"><span>&copy; <?php echo date('Y'); ?> KDU Global Book Store</span><a href="index.php">Return to home</a></footer>
    <script>
    (() => {
        const button = document.getElementById('resend-button');
        if (!button) return;
        let remaining = Number(button.dataset.remaining || 0);
        if (remaining <= 0) return;
        const tick = () => {
            remaining -= 1;
            if (remaining <= 0) {
                button.disabled = false;
                button.textContent = 'Resend code';
                return;
            }
            button.textContent = `Resend code (${remaining}s)`;
            window.setTimeout(tick, 1000);
        };
        window.setTimeout(tick, 1000);
    })();
    </script>
</body>
</html>
