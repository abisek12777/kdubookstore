<?php
require_once __DIR__ . '/includes/otp.php';

$error = '';
$studentId = '';
$email = '';
$dateOfBirth = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_token();
    $studentIdInput = $_POST['student_id'] ?? '';
    $emailInput = $_POST['email'] ?? '';
    $dateOfBirthInput = $_POST['date_of_birth'] ?? '';
    $studentId = is_string($studentIdInput) ? trim($studentIdInput) : '';
    $email = is_string($emailInput) ? strtolower(trim($emailInput)) : '';
    $dateOfBirth = is_string($dateOfBirthInput) ? trim($dateOfBirthInput) : '';

    if ($studentId === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || !valid_date_of_birth($dateOfBirth)) {
        $error = 'Enter your student ID, a valid email address and date of birth.';
    } else {
        try {
            $pdo = db();
            $statement = $pdo->prepare(
                'SELECT id FROM users
                 WHERE student_id = :student_id AND email = :email
                   AND date_of_birth = :date_of_birth AND account_status = \'active\'
                 LIMIT 1'
            );
            $statement->execute([
                'student_id' => $studentId,
                'email' => $email,
                'date_of_birth' => $dateOfBirth,
            ]);
            $user = $statement->fetch();
            if (!$user) {
                $error = 'The account details did not match our records.';
            } else {
                create_and_send_otp($pdo, $email, 'reset_password', (int) $user['id']);
                $_SESSION['password_reset_email'] = $email;
                header('Location: verify-otp.php?purpose=reset_password');
                exit;
            }
        } catch (DomainException $exception) {
            $error = $exception->getMessage();
        } catch (Throwable $exception) {
            error_log('Book Store password reset OTP failed: ' . $exception->getMessage());
            $error = 'We could not send the verification email. Check the Gmail SMTP setup and try again.';
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#102744">
    <title>Reset password | KDU Global Book Store</title>
    <link rel="stylesheet" href="assets/css/site.css?v=20261121">
    <link rel="icon" type="image/png" href="assets/images/kdu.png">
</head>
<body class="auth-page">
    <header class="auth-header">
        <a class="wordmark" href="index.php" aria-label="KDU Global Book Store home">
            <img class="brand-logo" src="assets/images/kdu-logo.png" alt="Kyungdong University">
        </a>
        <a class="auth-back" href="login.php"><span aria-hidden="true">←</span> Sign in</a>
    </header>
    <main class="auth-layout">
        <section class="auth-visual">
            <div class="auth-visual-overlay"></div>
            <div class="auth-visual-copy">
                <p class="eyebrow eyebrow-light"><span></span> A FRESH START</p>
                <h1>Your next<br><em>chapter awaits.</em></h1>
                <p>We’ll help you get back to your KDU Global Book Store account.</p>
            </div>
            <span class="auth-visual-note">KDU GLOBAL · LEARN WITHOUT LIMITS</span>
        </section>
        <section class="auth-form-side">
            <div class="auth-form-wrap">
                <p class="eyebrow"><span></span> ACCOUNT RECOVERY</p>
                <h2>Forgot your password?</h2>
                <p class="auth-subtitle">Enter your student ID, email and date of birth. We will email you a one-time verification code.</p>
                <?php if ($error !== ''): ?><div class="form-alert" role="alert"><?php echo e($error); ?></div><?php endif; ?>
                <form class="account-form" method="post" action="forgot-password.php">
                    <?php echo csrf_field(); ?>
                    <label for="student_id">Student ID</label>
                    <input id="student_id" name="student_id" type="text" autocomplete="username" required value="<?php echo e($studentId); ?>" placeholder="Your KDU student ID">
                    <label for="email">Email address</label>
                    <input id="email" name="email" type="email" autocomplete="email" required value="<?php echo e($email); ?>" placeholder="you@example.com">
                    <label for="date_of_birth">Date of birth</label>
                    <input id="date_of_birth" name="date_of_birth" type="date" autocomplete="bday" required max="<?php echo date('Y-m-d'); ?>" value="<?php echo e($dateOfBirth); ?>">
                    <button class="button button-navy button-full" type="submit">Send verification code <span aria-hidden="true">→</span></button>
                </form>
                <p class="auth-switch"><a href="login.php">Return to sign in</a></p>
            </div>
        </section>
    </main>
    <footer class="auth-footer"><span>&copy; <?php echo date('Y'); ?> KDU Global Book Store</span><a href="index.php">Return to home</a></footer>
</body>
</html>
