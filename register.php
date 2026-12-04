<?php
require_once __DIR__ . '/includes/otp.php';

$error = '';
$fullName = '';
$studentId = '';
$email = '';
$dateOfBirth = '';
$phoneCountryCode = '+82';
$phoneNumber = '';
$department = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_token();

    $fullNameInput = $_POST['full_name'] ?? '';
    $studentIdInput = $_POST['student_id'] ?? '';
    $emailInput = $_POST['email'] ?? '';
    $dateOfBirthInput = $_POST['date_of_birth'] ?? '';
    $phoneCountryCodeInput = $_POST['phone_country_code'] ?? '+82';
    $phoneNumberInput = $_POST['phone_number'] ?? '';
    $departmentInput = $_POST['department'] ?? '';
    $passwordInput = $_POST['password'] ?? '';
    $confirmPasswordInput = $_POST['confirm_password'] ?? '';

    $fullName = is_string($fullNameInput) ? trim($fullNameInput) : '';
    $studentId = is_string($studentIdInput) ? trim($studentIdInput) : '';
    $email = is_string($emailInput) ? strtolower(trim($emailInput)) : '';
    $dateOfBirth = is_string($dateOfBirthInput) ? trim($dateOfBirthInput) : '';
    $phoneCountryCode = is_string($phoneCountryCodeInput) ? $phoneCountryCodeInput : '';
    $phoneNumber = is_string($phoneNumberInput) ? trim($phoneNumberInput) : '';
    $phone = normalize_phone_number($phoneCountryCode, $phoneNumber);
    $department = is_string($departmentInput) ? trim($departmentInput) : '';
    $password = is_string($passwordInput) ? $passwordInput : '';
    $confirmPassword = is_string($confirmPasswordInput) ? $confirmPasswordInput : '';

    if (
        $fullName === '' ||
        strlen($fullName) > 160 ||
        $studentId === '' ||
        strlen($studentId) > 80 ||
        !filter_var($email, FILTER_VALIDATE_EMAIL) ||
        !valid_date_of_birth($dateOfBirth) ||
        $phoneNumber === '' ||
        $phone === null ||
        strlen($phone) > 40 ||
        $department === '' ||
        strlen($department) > 120
    ) {
        $error = 'Please complete all required fields with valid information.';
    } elseif (
        strlen($password) < 6 ||
        !preg_match('/[A-Z]/', $password) ||
        !preg_match('/[a-z]/', $password) ||
        !preg_match('/[0-9]/', $password) ||
        !preg_match('/[^A-Za-z0-9]/u', $password)
    ) {
        $error = 'Password must contain at least 6 characters, including uppercase, lowercase, a number and a special character.';
    } elseif ($password !== $confirmPassword) {
        $error = 'The passwords do not match.';
    } else {
        try {
            $pdo = db();

            $exists = $pdo->prepare(
                'SELECT id FROM users
                 WHERE student_id = :student_id OR email = :email
                 LIMIT 1'
            );

            $exists->execute([
                'student_id' => $studentId,
                'email' => $email
            ]);

            if ($exists->fetch()) {
                $error = 'That KDU ID or email address is already registered.';
            } else {
                $pending = [
                    'student_id' => $studentId,
                    'full_name' => $fullName,
                    'email' => $email,
                    'date_of_birth' => $dateOfBirth,
                    'phone' => $phone,
                    'department' => $department,
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                ];

                create_and_send_otp($pdo, $email, 'register', null, $pending);

                $_SESSION['pending_registration_email'] = $email;

                header('Location: verify-otp.php?purpose=register');
                exit;
            }

        } catch (DomainException $exception) {
            $error = $exception->getMessage();

        } catch (Throwable $exception) {
            error_log('Book Store registration OTP failed: ' . $exception->getMessage());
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

    <title>Create an account | KDU Global Book Store</title>

    <link rel="stylesheet" href="assets/css/site.css?v=20261120-phone">
    <script src="assets/js/site.js" defer></script>
    <link rel="icon" type="image/png" href="assets/images/kdu.png">
</head>

<body class="auth-page">

<header class="auth-header">
    <a class="wordmark" href="index.php" aria-label="KDU Global Book Store home">
        <img class="brand-logo" src="assets/images/kdu-logo.png" alt="Kyungdong University">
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
                <span></span> FIND YOUR NEXT READ
            </p>

            <h1>Make room<br><em>for new ideas.</em></h1>

            <p>Create your KDU Global Book Store account to get started.</p>
        </div>

        <span class="auth-visual-note">
            KDU GLOBAL · LEARN WITHOUT LIMITS
        </span>
    </section>

    <section class="auth-form-side">
        <div class="auth-form-wrap">

            <p class="eyebrow">
                <span></span> JOIN THE COMMUNITY
            </p>

            <h2>Create a student account</h2>

            <p class="auth-subtitle">
                Register with your KDU details.
            </p>

            <?php if ($error !== ''): ?>
                <div class="form-alert" role="alert">
                    <?php echo e($error); ?>
                </div>
            <?php endif; ?>

            <form class="account-form" method="post" action="register.php">

                <?php echo csrf_field(); ?>

                <label for="full_name">Full name</label>
                <input
                    id="full_name"
                    name="full_name"
                    type="text"
                    autocomplete="name"
                    required
                    value="<?php echo e($fullName); ?>"
                    placeholder="Your full name"
                >

                <label for="student_id">Student ID</label>
                <input
                    id="student_id"
                    name="student_id"
                    type="text"
                    autocomplete="username"
                    required
                    value="<?php echo e($studentId); ?>"
                    placeholder="Your KDU student ID"
                >

                <label for="email">Email address</label>
                <input
                    id="email"
                    name="email"
                    type="email"
                    autocomplete="email"
                    required
                    value="<?php echo e($email); ?>"
                    placeholder="you@example.com"
                >

                <label for="date_of_birth">Date of birth</label>
                <input
                    id="date_of_birth"
                    name="date_of_birth"
                    type="date"
                    autocomplete="bday"
                    required
                    max="<?php echo date('Y-m-d'); ?>"
                    value="<?php echo e($dateOfBirth); ?>"
                >

                <label for="phone_number">Phone number</label>

                <div class="phone-input-row">

                    <select
                        id="phone_country_code"
                        name="phone_country_code"
                        aria-label="Phone country code"
                        required
                    >
                        <?php foreach (phone_country_codes() as $code => $country): ?>
                            <option
                                value="<?php echo e($code); ?>"
                                <?php echo $phoneCountryCode === $code ? 'selected' : ''; ?>
                            >
                                <?php echo e($country); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>

                    <input
                        id="phone_number"
                        name="phone_number"
                        type="tel"
                        autocomplete="tel-national"
                        maxlength="20"
                        required
                        value="<?php echo e($phoneNumber); ?>"
                        placeholder="Phone number"
                    >

                </div>

                <label for="department">Department</label>
                <select id="department" name="department" required>
                    <option value="" disabled <?php echo $department === '' ? 'selected' : ''; ?>>
                        Choose your degree and department
                    </option>
                    <optgroup label="BACHELOR">
                        <?php foreach (['SMART COMPUTING', 'BUSINESS ADMINISTRATION', 'HOTEL MANAGEMENT', 'AI'] as $course): ?>
                            <?php $optionValue = 'BACHELOR - ' . $course; ?>
                            <option value="<?php echo e($optionValue); ?>" <?php echo $department === $optionValue ? 'selected' : ''; ?>>
                                <?php echo e($course); ?>
                            </option>
                        <?php endforeach; ?>
                    </optgroup>
                    <optgroup label="MASTER">
                        <?php foreach (['SMART COMPUTING', 'BUSINESS ADMINISTRATION', 'HOTEL MANAGEMENT', 'AI'] as $course): ?>
                            <?php $optionValue = 'MASTER - ' . $course; ?>
                            <option value="<?php echo e($optionValue); ?>" <?php echo $department === $optionValue ? 'selected' : ''; ?>>
                                <?php echo e($course); ?>
                            </option>
                        <?php endforeach; ?>
                    </optgroup>
                    <optgroup label="PHD">
                        <?php foreach (['SMART COMPUTING', 'BUSINESS ADMINISTRATION', 'HOTEL MANAGEMENT', 'AI'] as $course): ?>
                            <?php $optionValue = 'PHD - ' . $course; ?>
                            <option value="<?php echo e($optionValue); ?>" <?php echo $department === $optionValue ? 'selected' : ''; ?>>
                                <?php echo e($course); ?>
                            </option>
                        <?php endforeach; ?>
                    </optgroup>
                </select>

                <label for="password">Password</label>

                <div class="password-field">
                    <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="new-password"
                        minlength="6"
                        required
                        pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{6,}"
                        title="At least 6 characters with uppercase, lowercase, number and special character."
                        placeholder="Create a password"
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

                <p class="label-hint">
                    Minimum 6 characters: uppercase, lowercase, number and special character.
                </p>

                <label for="confirm_password">Confirm password</label>

                <input
                    id="confirm_password"
                    name="confirm_password"
                    type="password"
                    autocomplete="new-password"
                    minlength="6"
                    required
                    placeholder="Enter it again"
                >

                <button class="button button-navy button-full" type="submit">
                    Create account <span aria-hidden="true">→</span>
                </button>

            </form>

            <p class="auth-switch">
                Already registered? <a href="login.php">Sign in</a>
            </p>

        </div>
    </section>

</main>

<footer class="auth-footer">
    <span>&copy; <?php echo date('Y'); ?> KDU Global Book Store</span>
    <a href="index.php">Return to home</a>
</footer>

</body>
</html>

