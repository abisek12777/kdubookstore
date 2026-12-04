
<?php
require_once __DIR__ . '/includes/app.php';

$userId = $_SESSION['password_reset_user_id'] ?? 0;
$resetExpires = $_SESSION['password_reset_expires_at'] ?? 0;

$error = '';
$isValid = false;
$success = false;

// Validate password reset session
if (
    is_numeric($userId) &&
    (int) $userId > 0 &&
    is_numeric($resetExpires) &&
    (int) $resetExpires >= time()
) {
    try {
        $check = db()->prepare(
            "SELECT id FROM users
             WHERE id = :user_id
             AND account_status = 'active'
             LIMIT 1"
        );

        $check->execute([
            'user_id' => (int) $userId
        ]);

        $isValid = (bool) $check->fetch();

    } catch (Throwable $exception) {

        error_log(
            'Book Store reset authorization lookup failed: ' .
            $exception->getMessage()
        );

        $error = 'Password reset is temporarily unavailable. Please try again later.';
    }
}

// Process password reset
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $error === '') {

    verify_csrf_token();

    $passwordInput = $_POST['password'] ?? '';
    $confirmPasswordInput = $_POST['confirm_password'] ?? '';

    $password = is_string($passwordInput) ? $passwordInput : '';
    $confirmPassword = is_string($confirmPasswordInput)
        ? $confirmPasswordInput
        : '';

    if (!$isValid) {

        $error = 'Your password reset session is invalid or has expired. Request a new code.';

    } elseif (
        strlen($password) < 6 ||
        !preg_match('/[A-Z]/', $password) ||
        !preg_match('/[a-z]/', $password) ||
        !preg_match('/[0-9]/', $password) ||
        !preg_match('/[^a-zA-Z0-9]/', $password)
    ) {

        $error = 'Password must contain at least 6 characters, including uppercase, lowercase, number, and special character.';

    } elseif ($password !== $confirmPassword) {

        $error = 'The passwords do not match.';

    } else {

        $pdo = null;

        try {

            $pdo = db();
            $pdo->beginTransaction();

            // Lock account and retrieve existing password hash
            $checkAgain = $pdo->prepare(
                "SELECT id, password_hash
                 FROM users
                 WHERE id = :user_id
                 AND account_status = 'active'
                 FOR UPDATE"
            );

            $checkAgain->execute([
                'user_id' => (int) $userId
            ]);

            $account = $checkAgain->fetch(PDO::FETCH_ASSOC);

            if (!$account) {

                $pdo->rollBack();

                $error = 'This account is unavailable. Please contact the administrator.';

            } elseif (
                password_verify(
                    $password,
                    (string) ($account['password_hash'] ?? '')
                )
            ) {

                // Reject the existing password
                $pdo->rollBack();

                $error = 'You cannot reuse your current password. Please choose a different password.';

            } else {

                // Save the new password securely
                $update = $pdo->prepare(
                    'UPDATE users
                     SET password_hash = :password_hash
                     WHERE id = :user_id'
                );

                $update->execute([
                    'password_hash' => password_hash(
                        $password,
                        PASSWORD_DEFAULT
                    ),
                    'user_id' => (int) $userId,
                ]);

                // Record password reset activity
                audit_log(
                    $pdo,
                    (int) $userId,
                    'password_reset_completed',
                    'Account password was reset using email OTP.',
                    'auth',
                    (int) $userId
                );

                $pdo->commit();

                // Clear password reset session
                unset(
                    $_SESSION['password_reset_user_id'],
                    $_SESSION['password_reset_expires_at'],
                    $_SESSION['password_reset_email']
                );

                $success = true;
            }

        } catch (Throwable $exception) {

            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }

            error_log(
                'Book Store password reset failed: ' .
                $exception->getMessage()
            );

            $error = 'Password could not be updated. Please try again.';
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

    <title>Choose a new password | KDU Global Book Store</title>

    <link rel="stylesheet" href="assets/css/site.css?v=20261121">
   <link rel="icon" type="image/png" href="assets/images/kdu.png">

</head>

<body class="auth-page">

    <header class="auth-header">

        <a class="wordmark" href="index.php"
           aria-label="KDU Global Book Store home">

            <img
                class="brand-logo"
                src="assets/images/kdu-logo.png"
                alt="Kyungdong University"
            >

        </a>

        <a class="auth-back" href="login.php">
            <span aria-hidden="true">←</span> Sign in
        </a>

    </header>

    <main class="auth-layout">

        <section class="auth-visual auth-visual-register">

            <div class="auth-visual-overlay"></div>

            <div class="auth-visual-copy">

                <p class="eyebrow eyebrow-light">
                    <span></span> ACCOUNT RECOVERY
                </p>

                <h1>Turn the<br><em>page anew.</em></h1>

                <p>
                    Choose a new password to return to the Book Store.
                </p>

            </div>

            <span class="auth-visual-note">
                KDU GLOBAL · LEARN WITHOUT LIMITS
            </span>

        </section>

        <section class="auth-form-side">

            <div class="auth-form-wrap">

                <p class="eyebrow">
                    <span></span> NEW PASSWORD
                </p>

                <h2>Set a new password</h2>

                <?php if ($success): ?>

                    <div class="form-success" role="status">
                        Your password has been updated. You can now sign in.
                    </div>

                    <a class="button button-navy button-full"
                       href="login.php">

                        Go to sign in
                        <span aria-hidden="true">→</span>

                    </a>

                <?php elseif (!$isValid && $error === ''): ?>

                    <div class="form-alert" role="alert">
                        Your password reset session is invalid or has expired.
                        Request a new code.
                    </div>

                    <a class="button button-navy button-full"
                       href="forgot-password.php">

                        Request another code
                        <span aria-hidden="true">→</span>

                    </a>

                <?php else: ?>

                    <p class="auth-subtitle">
                        Your password must contain at least 6 characters,
                        including uppercase, lowercase, number and special character.
                    </p>

                    <?php if ($error !== ''): ?>

                        <div class="form-alert" role="alert">
                            <?php echo e($error); ?>
                        </div>

                    <?php endif; ?>

                    <form
                        class="account-form"
                        method="post"
                        action="reset-password.php"
                    >

                        <?php echo csrf_field(); ?>

                        <label for="password">
                            New password
                        </label>

                        <div class="password-field">

                            <input
                                id="password"
                                name="password"
                                type="password"
                                autocomplete="new-password"
                                minlength="6"
                                required
                                placeholder="Enter a strong password"
                            >

                            <button
                                class="password-toggle"
                                type="button"
                                data-password-toggle="password"
                                aria-label="Show password"
                                aria-pressed="false"
                            >
                                Show
                            </button>

                        </div>

                        <label for="confirm_password">
                            Confirm new password
                        </label>

                        <input
                            id="confirm_password"
                            name="confirm_password"
                            type="password"
                            autocomplete="new-password"
                            minlength="6"
                            required
                            placeholder="Confirm your password"
                        >

                        <button
                            class="button button-navy button-full"
                            type="submit"
                        >

                            Update password
                            <span aria-hidden="true">→</span>

                        </button>

                    </form>

                <?php endif; ?>

            </div>

        </section>

    </main>

    <footer class="auth-footer">

        <span>
            &copy; <?php echo date('Y'); ?> KDU Global Book Store
        </span>

        <a href="index.php">Return to home</a>

    </footer>

    <!-- PASSWORD SHOW / HIDE -->

    <script>
    (function () {

        function initializePasswordToggle() {

            const buttons = document.querySelectorAll(
                '[data-password-toggle]'
            );

            buttons.forEach(function (button) {

                if (button.dataset.toggleInitialized === 'true') {
                    return;
                }

                button.dataset.toggleInitialized = 'true';

                button.addEventListener('click', function (event) {

                    event.preventDefault();

                    const inputId = button.getAttribute(
                        'data-password-toggle'
                    );

                    const passwordInput =
                        document.getElementById(inputId);

                    if (!passwordInput) {
                        return;
                    }

                    const isHidden =
                        passwordInput.type === 'password';

                    passwordInput.type = isHidden ? 'text' : 'password';

                    button.textContent = isHidden ? 'Hide' : 'Show';

                    button.setAttribute(
                        'aria-label',
                        isHidden ? 'Hide password' : 'Show password'
                    );

                    button.setAttribute(
                        'aria-pressed',
                        isHidden ? 'true' : 'false'
                    );

                });

            });
        }

        if (document.readyState === 'loading') {

            document.addEventListener(
                'DOMContentLoaded',
                initializePasswordToggle
            );

        } else {

            initializePasswordToggle();

        }

    })();
    </script>

</body>
</html>
