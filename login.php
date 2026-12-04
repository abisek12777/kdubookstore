
<?php
require_once __DIR__ . '/includes/app.php';

$error = isset($_GET['session_expired']) && $_GET['session_expired'] === '1'
    ? 'Your student session expired after one hour. Please sign in again.'
    : (isset($_GET['login_suspended']) && $_GET['login_suspended'] === '1'
        ? 'Your account sign-in is temporarily suspended due to an administrator-applied penalty.'
        : '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    verify_csrf_token();

    $studentIdInput = $_POST['student_id'] ?? '';
    $passwordInput = $_POST['password'] ?? '';

    $studentId = is_string($studentIdInput)
        ? trim($studentIdInput)
        : '';

    $password = is_string($passwordInput)
        ? $passwordInput
        : '';

    if ($studentId === '' || $password === '') {

        $error = 'Enter your student or staff ID and password.';

    } elseif (!preg_match('/^[0-9]+$/', $studentId)) {

        $error = 'Student ID must contain numbers only.';

    } else {

        try {

            $pdo = db();

            $statement = $pdo->prepare(
                'SELECT id, student_id, full_name, password_hash,
                        role, account_status
                 FROM users
                 WHERE student_id = :student_id
                 LIMIT 1'
            );

            $statement->execute([
                'student_id' => $studentId
            ]);

            $user = $statement->fetch();

            if (
                $user &&
                password_verify($password, $user['password_hash']) &&
                $user['account_status'] === 'active'
            ) {

                $loginPenaltyUntil = null;

                if ($user['role'] === 'student') {

                    $penaltyQuery = $pdo->prepare(
                        "SELECT MAX(ends_at)
                         FROM student_penalties
                         WHERE user_id = :user_id
                         AND penalty_type = 'login'
                         AND starts_at <= NOW()
                         AND ends_at > NOW()
                         AND revoked_at IS NULL"
                    );

                    $penaltyQuery->execute([
                        'user_id' => (int) $user['id']
                    ]);

                    $penaltyUntil = $penaltyQuery->fetchColumn();

                    $loginPenaltyUntil =
                        is_string($penaltyUntil) && $penaltyUntil !== ''
                        ? $penaltyUntil
                        : null;
                }

                if ($loginPenaltyUntil === null) {

                    audit_log(
                        $pdo,
                        (int) $user['id'],
                        'login_success',
                        'Account signed in successfully.',
                        'auth',
                        (int) $user['id']
                    );

                    session_regenerate_id(true);

                    $_SESSION['user'] = [
                        'id' => (int) $user['id'],
                        'student_id' => $user['student_id'],
                        'full_name' => $user['full_name'],
                        'role' => $user['role'],
                    ];

                    unset($_SESSION['student_session_expires_at']);

                    if ($user['role'] === 'student') {
                        $_SESSION['student_session_expires_at'] =
                            time() + 3600;
                    }

                    header('Location: dashboard.php');
                    exit;

                }

                audit_log(
                    $pdo,
                    (int) $user['id'],
                    'login_blocked',
                    'Sign-in was blocked by an active administrator penalty.',
                    'auth',
                    (int) $user['id']
                );

                $error = 'Sign-in is suspended until ' .
                    date('M j, Y g:i a', strtotime($loginPenaltyUntil)) . '.';

            } else {

                audit_log(
                    $pdo,
                    $user ? (int) $user['id'] : null,
                    'login_failure',
                    'Sign-in attempt was rejected.',
                    'auth',
                    $user ? (int) $user['id'] : null
                );

                $error = 'That ID and password combination was not recognized.';
            }

        } catch (Throwable $exception) {

            error_log(
                'Book Store login failed: ' .
                $exception->getMessage()
            );

            $error = 'Sign-in could not connect to the bookstore database. Check the database settings and imported schema, then try again.';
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

    <title>Sign in | KDU Global Book Store</title>

    <link rel="stylesheet" href="assets/css/site.css?v=20261121">
    <link rel="icon" type="image/png" href="assets/images/kdu.png">

    <script src="assets/js/site.js" defer></script>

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

        <a class="auth-back" href="index.php">
            <span aria-hidden="true">←</span>
            Back to the store
        </a>

    </header>

    <main class="auth-layout">

        <section class="auth-visual">

            <div class="auth-visual-overlay"></div>

            <div class="auth-visual-copy">

                <p class="eyebrow eyebrow-light">
                    <span></span> YOUR KDU COMMUNITY
                </p>

                <h1>A world of<br><em>knowledge awaits.</em></h1>

                <p>
                    Sign in to continue your journey with the
                    KDU Global Book Store.
                </p>

            </div>

            <span class="auth-visual-note">
                KDU GLOBAL · LEARN WITHOUT LIMITS
            </span>

        </section>

        <section class="auth-form-side">

            <div class="auth-form-wrap">

                <p class="eyebrow">
                    <span></span> WELCOME BACK
                </p>

                <h2>Sign in to your account</h2>

                <p class="auth-subtitle">
                    Use your student ID to continue.
                </p>

                <?php if (
                    isset($_GET['registered']) &&
                    $_GET['registered'] === '1'
                ): ?>

                    <div class="form-success" role="status">
                        Your account is ready. Sign in with your KDU ID
                        and password.
                    </div>

                <?php endif; ?>

                <?php if ($error !== ''): ?>

                    <div class="form-alert" role="alert">
                        <?php echo e($error); ?>
                    </div>

                <?php endif; ?>

                <form
                    class="account-form"
                    method="post"
                    action="login.php"
                >

                    <?php echo csrf_field(); ?>

                    <label for="student_id">
                        Student ID
                    </label>

                    <input
                        id="student_id"
                        name="student_id"
                        type="text"
                        inputmode="numeric"
                        pattern="[0-9]+"
                        autocomplete="username"
                        required
                        value="<?php
                            echo e(
                                isset($_POST['student_id']) &&
                                is_string($_POST['student_id'])
                                    ? $_POST['student_id']
                                    : ''
                            );
                        ?>"
                        placeholder="Enter your  KDU ID"
                        oninput="this.value = this.value.replace(/[^0-9]/g, '')"
                    >

                    <div class="field-label-row">

                        <label for="password">
                            Password
                        </label>

                        <a class="field-link"
                           href="forgot-password.php">
                            Forgot password?
                        </a>

                    </div>

                    <div class="password-field">

                        <input
                            id="password"
                            name="password"
                            type="password"
                            autocomplete="current-password"
                            required
                            placeholder="Enter your password"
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

                    <button
                        class="button button-navy button-full"
                        type="submit"
                    >
                        Sign in
                        <span aria-hidden="true">→</span>
                    </button>

                </form>

                <p class="auth-switch">
                    New to the book store?
                    <a href="register.php">
                        Create a student account
                    </a>
                </p>

            </div>

        </section>

    </main>

    <footer class="auth-footer">

        <span>
            &copy; <?php echo date('Y'); ?> KDU Global Book Store
        </span>

        <a href="index.php">Return to home</a>

    </footer>

</body>
</html>
