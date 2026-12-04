<?php
require_once __DIR__ . '/includes/app.php';

if (empty($_SESSION['user']['id'])) {
    header('Location: login.php');
    exit;
}

$pdo = null;
$user = null;
$loginPenaltyUntil = null;
$studentSessionExpiresAt = null;
try {
    $pdo = db();
    $currentUserQuery = $pdo->prepare('SELECT id, student_id, full_name, email, role, account_status, profile_image, profile_image_name FROM users WHERE id = :id LIMIT 1');
    $currentUserQuery->execute(['id' => (int) $_SESSION['user']['id']]);
    $user = $currentUserQuery->fetch();
    if ($user && $user['role'] === 'student') {
        $loginPenaltyUntil = dashboard_active_penalty_until($pdo, (int) $user['id'], 'login');
        $studentSessionExpiresAt = filter_var($_SESSION['student_session_expires_at'] ?? null, FILTER_VALIDATE_INT);
        if ($studentSessionExpiresAt === false || $studentSessionExpiresAt === null) {
            $lastLoginQuery = $pdo->prepare(
                "SELECT created_at FROM activity_logs
                 WHERE user_id = :user_id AND action = 'login_success'
                 ORDER BY created_at DESC LIMIT 1"
            );
            $lastLoginQuery->execute(['user_id' => (int) $user['id']]);
            $lastLoginAt = $lastLoginQuery->fetchColumn();
            $lastLoginTimestamp = is_string($lastLoginAt) ? strtotime($lastLoginAt) : false;
            $studentSessionExpiresAt = $lastLoginTimestamp === false ? time() + 3600 : $lastLoginTimestamp + 3600;
            $_SESSION['student_session_expires_at'] = $studentSessionExpiresAt;
        }
    }
} catch (Throwable $exception) {
    error_log('Book Store dashboard account lookup failed: ' . $exception->getMessage());
    http_response_code(503);
    exit('Dashboard could not load your account. Verify the database host, name, username, password, and import the current schema.sql in phpMyAdmin. Then check the PHP error log if the problem continues.');
}

if (!$user || !in_array($user['role'], ['student', 'admin'], true) || $user['account_status'] !== 'active') {
    unset($_SESSION['user']);
    header('Location: login.php');
    exit;
}

if ($loginPenaltyUntil !== null) {
    unset($_SESSION['user']);
    header('Location: login.php?login_suspended=1');
    exit;
}

if ($user['role'] === 'student' && $studentSessionExpiresAt <= time()) {
    try {
        audit_log($pdo, (int) $user['id'], 'session_timeout', 'Student session expired after one hour.', 'auth', (int) $user['id']);
    } catch (PDOException $exception) {
        error_log('Book Store student session timeout audit failed: ' . $exception->getMessage());
    }
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?session_expired=1');
    exit;
}

$_SESSION['user'] = [
    'id' => (int) $user['id'],
    'student_id' => $user['student_id'],
    'full_name' => $user['full_name'],
    'role' => $user['role'],
];

$isAdmin = $user['role'] === 'admin';
$userId = (int) $user['id'];

// Retain activity, notifications and inventory history for 30 days.
// This runs at most once per day when an administrator opens the dashboard.
if ($isAdmin) {
    try {
        $lastCleanup = $pdo->query("SELECT setting_value FROM app_settings WHERE setting_key = 'last_retention_cleanup' LIMIT 1")->fetchColumn();
        if (!is_string($lastCleanup) || strtotime($lastCleanup) < time() - 86400) {
            $pdo->beginTransaction();
            $pdo->exec('DELETE FROM activity_logs WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)');
            $pdo->exec('DELETE FROM notifications WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)');
            $pdo->exec('DELETE FROM inventory_history WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)');
            $cleanupSetting = $pdo->prepare("INSERT INTO app_settings (setting_key, setting_value, updated_by) VALUES ('last_retention_cleanup', NOW(), :admin_id) ON DUPLICATE KEY UPDATE setting_value = NOW(), updated_by = VALUES(updated_by)");
            $cleanupSetting->execute(['admin_id' => $userId]);
            $pdo->commit();
        }
    } catch (Throwable $cleanupException) {
        if ($pdo->inTransaction()) { $pdo->rollBack(); }
        error_log('Book Store 30-day retention cleanup failed: ' . $cleanupException->getMessage());
    }
}

$borrowPenaltyUntil = $isAdmin ? null : dashboard_active_penalty_until($pdo, $userId, 'borrowing');
$page = is_string($_GET['page'] ?? null) ? trim($_GET['page']) : 'dashboard';
$query = is_string($_GET['q'] ?? null) ? trim($_GET['q']) : '';
$categoryFilter = filter_var($_GET['category'] ?? null, FILTER_VALIDATE_INT);
$studentPages = [
    'dashboard' => 'Dashboard',
    'catalog' => 'Book Catalog',
    'search' => 'Search Books',
    'categories' => 'Categories',
    'borrowed' => 'My Borrowed Books',
    'requests' => 'Borrow Requests',
    'returns' => 'Return Books',
    'history' => 'Borrowing History',
    'notifications' => 'Notifications',
    'favorites' => 'Favorite Books',
    'profile' => 'My Profile',
    'contact' => 'Contact',
];
$adminPages = [
    'dashboard' => 'Dashboard',
    'books' => 'Manage Books',
    'add-book' => 'Add New Book',
    'categories' => 'Categories',
    'students' => 'Manage Students',
    'requests' => 'Borrowing Requests',
    'records' => 'Borrowing Records',
    'returns' => 'Return Management',
    'overdue' => 'Overdue Books',
    'inventory' => 'Inventory',
    'reports' => 'Reports & Analytics',
    'activity' => 'Activity Logs',
    'settings' => 'Settings',
    'notifications' => 'Notifications',
    'profile' => 'My Profile',
    'backup' => 'Database Backup',
    'contact' => 'Contact',
];
$pages = $isAdmin ? $adminPages : $studentPages;
if (!isset($pages[$page])) {
    $page = 'dashboard';
}

$notice = $_SESSION['dashboard_notice'] ?? '';
unset($_SESSION['dashboard_notice']);
$error = '';

function dashboard_notify(PDO $pdo, int $userId, string $message, ?int $relatedUserId = null): void
{
    $statement = $pdo->prepare('INSERT INTO notifications (user_id, related_user_id, title, message, notification_type, is_read) VALUES (:user_id, :related_user_id, :title, :message, :notification_type, 0)');
    $statement->execute([
        'user_id' => $userId,
        'related_user_id' => $relatedUserId,
        'title' => 'Book Store update',
        'message' => $message,
        'notification_type' => 'borrowing',
    ]);
}

function dashboard_log(PDO $pdo, int $actorId, string $action, string $entity, ?int $entityId, string $details): void
{
    audit_log($pdo, $actorId, $action, $details, $entity, $entityId);
}

function dashboard_inventory_log(
    PDO $pdo,
    int $bookId,
    ?int $actorId,
    string $changeType,
    int $previousTotal,
    int $newTotal,
    int $previousAvailable,
    int $newAvailable,
    string $details
): void {
    $statement = $pdo->prepare(
        'INSERT INTO inventory_history
            (book_id, changed_by, change_type, previous_total, new_total, previous_available, new_available, details)
         VALUES
            (:book_id, :changed_by, :change_type, :previous_total, :new_total, :previous_available, :new_available, :details)'
    );
    $statement->execute([
        'book_id' => $bookId,
        'changed_by' => $actorId,
        'change_type' => $changeType,
        'previous_total' => $previousTotal,
        'new_total' => $newTotal,
        'previous_available' => $previousAvailable,
        'new_available' => $newAvailable,
        'details' => $details,
    ]);
}

function dashboard_store_image_upload(?array $file, string $directory): array
{
    if ($file === null || ($file['error'] ?? null) === UPLOAD_ERR_NO_FILE) {
        return ['path' => null, 'error' => null];
    }

    if (!in_array($directory, ['profiles', 'books'], true)) {
        error_log('Book Store image upload requested an unsupported destination.');
        return ['path' => null, 'error' => 'Image uploads are unavailable for this request.'];
    }

    $imageLabel = $directory === 'profiles' ? 'photo' : 'cover image';
    $uploadError = $file['error'] ?? null;
    if (!is_int($uploadError) || $uploadError !== UPLOAD_ERR_OK) {
        if ($uploadError === UPLOAD_ERR_INI_SIZE || $uploadError === UPLOAD_ERR_FORM_SIZE) {
            return ['path' => null, 'error' => 'The ' . $imageLabel . ' must be no larger than 10 MB.'];
        }
        if ($uploadError === UPLOAD_ERR_PARTIAL) {
            return ['path' => null, 'error' => 'The ' . $imageLabel . ' upload was incomplete. Please try again.'];
        }
        return ['path' => null, 'error' => 'The ' . $imageLabel . ' could not be uploaded. Please try again.'];
    }

    $temporaryPath = $file['tmp_name'] ?? null;
    $size = $file['size'] ?? null;
    $actualSize = is_string($temporaryPath) && is_uploaded_file($temporaryPath) ? filesize($temporaryPath) : false;
    if (!is_int($size) || $actualSize === false || $size !== $actualSize || $actualSize < 1 || $actualSize > 10 * 1024 * 1024) {
        return ['path' => null, 'error' => 'Choose a valid ' . $imageLabel . ' no larger than 10 MB.'];
    }

    if (!class_exists('finfo')) {
        error_log('Book Store image upload requires the PHP Fileinfo extension.');
        return ['path' => null, 'error' => 'Image uploads are unavailable on this server.'];
    }

    $fileInfo = new finfo(FILEINFO_MIME_TYPE);
    $mimeType = $fileInfo->file($temporaryPath);
    $imageInfo = @getimagesize($temporaryPath);
    $extensions = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
    if (!is_string($mimeType) || !isset($extensions[$mimeType]) || !is_array($imageInfo) || ($imageInfo['mime'] ?? '') !== $mimeType) {
        return ['path' => null, 'error' => 'Use a valid JPG, PNG or WebP image.'];
    }

    $uploadDirectory = __DIR__ . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . $directory;
    if (!is_dir($uploadDirectory) && !mkdir($uploadDirectory, 0755, true) && !is_dir($uploadDirectory)) {
        error_log('Book Store image upload directory could not be created.');
        return ['path' => null, 'error' => 'The image could not be saved. Please try again later.'];
    }

    $filename = bin2hex(random_bytes(16)) . '.' . $extensions[$mimeType];
    $destination = $uploadDirectory . DIRECTORY_SEPARATOR . $filename;
    if (!move_uploaded_file($temporaryPath, $destination)) {
        error_log('Book Store could not move an uploaded image into storage.');
        return ['path' => null, 'error' => 'The image could not be saved. Please try again later.'];
    }

    return ['path' => 'uploads/' . $directory . '/' . $filename, 'error' => null];
}

function dashboard_store_profile_upload(?array $file): array
{
    return dashboard_store_image_upload($file, 'profiles');
}

function dashboard_store_book_cover_upload(?array $file): array
{
    return dashboard_store_image_upload($file, 'books');
}

function dashboard_delete_uploaded_book_cover(?string $path): void
{
    if ($path === null || preg_match('~\Auploads/books/[a-f0-9]{32}\.(?:jpg|png|webp)\z~', $path) !== 1) {
        return;
    }

    $absolutePath = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $path);
    if (is_file($absolutePath) && !unlink($absolutePath)) {
        error_log('Book Store could not remove an unused book cover upload.');
    }
}

function dashboard_post_string(string $key): string
{
    $value = $_POST[$key] ?? '';
    return is_string($value) ? trim($value) : '';
}

function dashboard_setting(PDO $pdo, string $key, int $default): int
{
    $statement = $pdo->prepare('SELECT setting_value FROM app_settings WHERE setting_key = :setting_key LIMIT 1');
    $statement->execute(['setting_key' => $key]);
    $value = $statement->fetchColumn();
    return $value === false ? $default : (int) $value;
}

function dashboard_active_penalty_until(PDO $pdo, int $studentId, string $penaltyType): ?string
{
    $statement = $pdo->prepare(
        'SELECT MAX(ends_at)
         FROM student_penalties
         WHERE user_id = :user_id
           AND penalty_type = :penalty_type
           AND starts_at <= NOW()
           AND ends_at > NOW()
           AND revoked_at IS NULL'
    );
    $statement->execute(['user_id' => $studentId, 'penalty_type' => $penaltyType]);
    $endsAt = $statement->fetchColumn();
    return is_string($endsAt) && $endsAt !== '' ? $endsAt : null;
}

function dashboard_approve_borrow_request(
    PDO $pdo,
    int $requestId,
    ?int $approverId,
    int $loanDays,
    int $maxLoans,
    bool $automatic = false
): ?string
{
    $requestQuery = $pdo->prepare('SELECT id, user_id, book_id, status FROM borrow_requests WHERE id = :id FOR UPDATE');
    $requestQuery->execute(['id' => $requestId]);
    $request = $requestQuery->fetch();
    if (!$request || $request['status'] !== 'pending') {
        return 'That request has already been processed.';
    }

    $studentQuery = $pdo->prepare("SELECT id FROM users WHERE id = :id AND role = 'student' FOR UPDATE");
    $studentQuery->execute(['id' => $request['user_id']]);
    if (!$studentQuery->fetchColumn()) {
        return 'The student account could not be found.';
    }

    $penaltyQuery = $pdo->prepare(
        "SELECT ends_at
         FROM student_penalties
         WHERE user_id = :user_id
           AND penalty_type = 'borrowing'
           AND starts_at <= NOW()
           AND ends_at > NOW()
           AND revoked_at IS NULL
         FOR UPDATE"
    );
    $penaltyQuery->execute(['user_id' => $request['user_id']]);
    $penaltyUntil = null;
    foreach ($penaltyQuery->fetchAll(PDO::FETCH_COLUMN) as $endsAt) {
        if ($penaltyUntil === null || strtotime((string) $endsAt) > strtotime($penaltyUntil)) {
            $penaltyUntil = (string) $endsAt;
        }
    }
    if ($penaltyUntil !== null) {
        return 'The student has a borrowing suspension until ' . date('M j, Y g:i a', strtotime($penaltyUntil)) . '.';
    }

    $activeQuery = $pdo->prepare('SELECT book_id FROM borrow_records WHERE user_id = :user_id AND returned_at IS NULL FOR UPDATE');
    $activeQuery->execute(['user_id' => $request['user_id']]);
    $activeLoans = $activeQuery->fetchAll(PDO::FETCH_COLUMN);
    $alreadyBorrowed = false;
    foreach ($activeLoans as $activeBookId) {
        if ((int) $activeBookId === (int) $request['book_id']) {
            $alreadyBorrowed = true;
            break;
        }
    }
    if ($alreadyBorrowed) {
        return 'The student already has an active loan for this book.';
    }
    if (count($activeLoans) >= $maxLoans) {
        return 'The student has reached the maximum number of active loans.';
    }

    $bookQuery = $pdo->prepare('SELECT title, available_copies, total_copies, is_active FROM books WHERE id = :id FOR UPDATE');
    $bookQuery->execute(['id' => $request['book_id']]);
    $book = $bookQuery->fetch();
    if (!$book || (int) $book['is_active'] !== 1 || (int) $book['available_copies'] < 1) {
        return 'This book is no longer available.';
    }

    $pdo->prepare('UPDATE books SET available_copies = available_copies - 1 WHERE id = :id')
        ->execute(['id' => $request['book_id']]);
    dashboard_inventory_log(
        $pdo,
        (int) $request['book_id'],
        $automatic ? null : $approverId,
        'borrowed',
        (int) $book['total_copies'],
        (int) $book['total_copies'],
        (int) $book['available_copies'],
        (int) $book['available_copies'] - 1,
        $automatic
            ? 'Stock decreased after an automatically approved borrowing.'
            : 'Stock decreased after an approved borrowing.'
    );
    $pdo->prepare("UPDATE borrow_requests SET status = 'approved', processed_at = NOW(), processed_by = :admin_id WHERE id = :id")
        ->execute(['admin_id' => $automatic ? null : $approverId, 'id' => $requestId]);
    $pdo->prepare(
        'INSERT INTO borrow_records (request_id, user_id, book_id, borrowed_at, due_at)
         VALUES (:request_id, :user_id, :book_id, NOW(), DATE_ADD(NOW(), INTERVAL ' . $loanDays . ' DAY))'
    )->execute([
        'request_id' => $requestId,
        'user_id' => $request['user_id'],
        'book_id' => $request['book_id'],
    ]);
    $pdo->prepare(
        "UPDATE borrowing_records
         SET status = 'borrowed', approval_date = NOW(), borrowing_date = NOW(),
             due_date = DATE_ADD(NOW(), INTERVAL " . $loanDays . " DAY), approved_by = :admin_id
         WHERE legacy_request_id = :request_id AND status IN ('pending', 'approved')"
    )->execute(['admin_id' => $automatic ? null : $approverId, 'request_id' => $requestId]);
    $approvalActorId = $approverId ?? (int) $request['user_id'];
    dashboard_notify(
        $pdo,
        (int) $request['user_id'],
        'Your request for "' . $book['title'] . '" was ' . ($automatic ? 'automatically ' : '') . 'approved.'
    );
    dashboard_log(
        $pdo,
        $approvalActorId,
        $automatic ? 'Automatically approved a borrow request' : 'Approved a borrow request',
        'borrow_request',
        $requestId,
        $book['title']
    );
    return null;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_token();
    $action = $_POST['action'] ?? '';
    $actionNotice = '';
    $newProfileImagePath = null;
    $newBookCoverPath = null;

    try {
        if ($action === 'request_book' && !$isAdmin) {
            $bookId = filter_var($_POST['book_id'] ?? null, FILTER_VALIDATE_INT);
            if (!$bookId || $bookId < 1) {
                $error = 'Choose a valid book.';
            } elseif (($borrowPenaltyUntil = dashboard_active_penalty_until($pdo, $userId, 'borrowing')) !== null) {
                $error = 'Your borrowing privileges are suspended until ' . date('M j, Y g:i a', strtotime($borrowPenaltyUntil)) . '.';
            } else {
                $pdo->beginTransaction();
                $studentLock = $pdo->prepare("SELECT id FROM users WHERE id = :id AND role = 'student' FOR UPDATE");
                $studentLock->execute(['id' => $userId]);
                if (!$studentLock->fetchColumn()) {
                    $pdo->rollBack();
                    $error = 'The student account could not be found.';
                } elseif (($borrowPenaltyUntil = dashboard_active_penalty_until($pdo, $userId, 'borrowing')) !== null) {
                    $pdo->rollBack();
                    $error = 'Your borrowing privileges are suspended until ' . date('M j, Y g:i a', strtotime($borrowPenaltyUntil)) . '.';
                } else {
                    $openQuery = $pdo->prepare("SELECT COUNT(*) FROM borrowing_records WHERE user_id = :user_id AND book_id = :book_id AND status IN ('pending', 'approved', 'borrowed', 'return_requested')");
                    $openQuery->execute(['user_id' => $userId, 'book_id' => $bookId]);
                    $openRequestCount = (int) $openQuery->fetchColumn();
                    $activeLoans = $pdo->prepare('SELECT book_id FROM borrow_records WHERE user_id = :user_id AND returned_at IS NULL FOR UPDATE');
                    $activeLoans->execute(['user_id' => $userId]);
                    $activeBookIds = array_map('intval', $activeLoans->fetchAll(PDO::FETCH_COLUMN));
                    $bookQuery = $pdo->prepare('SELECT id, title, available_copies FROM books WHERE id = :id AND is_active = 1 FOR UPDATE');
                    $bookQuery->execute(['id' => $bookId]);
                    $book = $bookQuery->fetch();
                    if (!$book || (int) $book['available_copies'] < 1) {
                        $pdo->rollBack();
                        $error = 'This book is not currently available.';
                    } elseif ($openRequestCount > 0 || in_array((int) $bookId, $activeBookIds, true)) {
                        $pdo->rollBack();
                        $error = 'You already have a pending request or active loan for this book.';
                    } else {
                        $maxLoans = dashboard_setting($pdo, 'max_active_loans', 5);
                        if (count($activeBookIds) >= $maxLoans) {
                            $pdo->rollBack();
                            $error = 'You have reached the maximum number of active loans.';
                        } else {
                            $insert = $pdo->prepare('INSERT INTO borrow_requests (user_id, book_id) VALUES (:user_id, :book_id)');
                            $insert->execute(['user_id' => $userId, 'book_id' => $bookId]);
                            $requestId = (int) $pdo->lastInsertId();
                            $pdo->prepare("INSERT INTO borrowing_records (legacy_request_id, user_id, book_id, request_date, status) VALUES (:request_id, :user_id, :book_id, NOW(), 'pending')")
                                ->execute(['request_id' => $requestId, 'user_id' => $userId, 'book_id' => $bookId]);
                            dashboard_log($pdo, $userId, 'Requested a book', 'borrow_request', $requestId, $book['title']);
                            $autoApprovalEnabled = dashboard_setting($pdo, 'auto_approve_requests', 0) === 1;
                            if ($autoApprovalEnabled) {
                                $loanDays = max(1, min(60, dashboard_setting($pdo, 'loan_period_days', 14)));
                                $approvalError = dashboard_approve_borrow_request(
                                    $pdo,
                                    $requestId,
                                    null,
                                    $loanDays,
                                    $maxLoans,
                                    true
                                );
                                if ($approvalError !== null) {
                                    $pdo->rollBack();
                                    $error = 'Automatic approval could not be completed: ' . $approvalError;
                                }
                            }
                            if ($error === '') {
                                $admins = $pdo->query("SELECT id FROM users WHERE role = 'admin'")->fetchAll();
                                foreach ($admins as $admin) {
                                    dashboard_notify(
                                        $pdo,
                                        (int) $admin['id'],
                                        'Student ID ' . $user['student_id'] . ' '
                                            . ($autoApprovalEnabled ? 'had a borrowing request automatically approved for "' : 'submitted a borrowing request for "')
                                            . $book['title'] . '".',
                                        $userId
                                    );
                                }
                                $pdo->commit();
                                $actionNotice = $autoApprovalEnabled
                                    ? 'Your borrowing request was automatically approved.'
                                    : 'Your borrowing request was sent.';
                                $page = 'requests';
                            }
                        }
                    }
                }
            }
        } elseif ($action === 'cancel_request' && !$isAdmin) {
            $requestId = filter_var($_POST['request_id'] ?? null, FILTER_VALIDATE_INT);
            $pdo->beginTransaction();
            $statement = $pdo->prepare("UPDATE borrow_requests SET status = 'cancelled' WHERE id = :id AND user_id = :user_id AND status = 'pending'");
            $statement->execute(['id' => $requestId ?: 0, 'user_id' => $userId]);
            if ($statement->rowCount() > 0) {
                $pdo->prepare("UPDATE borrowing_records SET status = 'cancelled' WHERE legacy_request_id = :request_id AND user_id = :user_id AND status = 'pending'")
                    ->execute(['request_id' => $requestId, 'user_id' => $userId]);
                dashboard_log($pdo, $userId, 'Cancelled a request', 'borrow_request', (int) $requestId, '');
                $pdo->commit();
                $actionNotice = 'Your pending request was cancelled.';
            } else {
                $pdo->rollBack();
                $error = 'That request can no longer be cancelled.';
            }
            $page = 'requests';
        } elseif ($action === 'request_return' && !$isAdmin) {
            $recordId = filter_var($_POST['record_id'] ?? null, FILTER_VALIDATE_INT);
            $scheduledReturnInput = dashboard_post_string('scheduled_return_at');
            $scheduledReturn = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $scheduledReturnInput);
            $dateErrors = DateTimeImmutable::getLastErrors();
            if (
                !$recordId
                || !$scheduledReturn
                || $scheduledReturn->format('Y-m-d\TH:i') !== $scheduledReturnInput
                || ($dateErrors !== false && ($dateErrors['warning_count'] > 0 || $dateErrors['error_count'] > 0))
                || $scheduledReturn <= new DateTimeImmutable('now')
                || $scheduledReturn > (new DateTimeImmutable('now'))->modify('+30 days')
            ) {
                $error = 'Choose a valid future date and time within the next 30 days.';
            } else {
                $pdo->beginTransaction();
                $recordQuery = $pdo->prepare('SELECT id, request_id, user_id, book_id FROM borrow_records WHERE id = :id AND user_id = :user_id AND returned_at IS NULL AND return_requested_at IS NULL FOR UPDATE');
                $recordQuery->execute(['id' => $recordId, 'user_id' => $userId]);
                $record = $recordQuery->fetch();
                if ($record) {
                    $borrowingQuery = $pdo->prepare("SELECT borrowing_id FROM borrowing_records WHERE legacy_request_id = :request_id AND status = 'borrowed' FOR UPDATE");
                    $borrowingQuery->execute(['request_id' => $record['request_id']]);
                    $borrowingId = $borrowingQuery->fetchColumn();
                    if ($borrowingId === false) {
                        $pdo->rollBack();
                        $error = 'The matching borrowing record is missing. Contact the Book Store administrator.';
                    } else {
                        $scheduledReturnAt = $scheduledReturn->format('Y-m-d H:i:s');
                        $pdo->prepare('UPDATE borrow_records SET return_requested_at = NOW() WHERE id = :id')
                            ->execute(['id' => $recordId]);
                        $pdo->prepare("UPDATE borrowing_records SET status = 'return_requested' WHERE borrowing_id = :borrowing_id")
                            ->execute(['borrowing_id' => $borrowingId]);
                        $pdo->prepare("INSERT INTO return_records (borrowing_id, user_id, book_id, request_date, scheduled_return_at, status) VALUES (:borrowing_id, :user_id, :book_id, NOW(), :scheduled_return_at, 'requested')")
                            ->execute([
                                'borrowing_id' => $borrowingId,
                                'user_id' => $userId,
                                'book_id' => $record['book_id'],
                                'scheduled_return_at' => $scheduledReturnAt,
                            ]);
                        $bookTitleQuery = $pdo->prepare('SELECT title FROM books WHERE id = :id');
                        $bookTitleQuery->execute(['id' => $record['book_id']]);
                        $bookTitle = (string) $bookTitleQuery->fetchColumn();
                        $admins = $pdo->query("SELECT id FROM users WHERE role = 'admin'")->fetchAll();
                        foreach ($admins as $admin) {
                            dashboard_notify(
                                $pdo,
                                (int) $admin['id'],
                                'Student ID ' . $user['student_id'] . ' scheduled return of "' . $bookTitle . '" for ' . $scheduledReturnAt . '.',
                                $userId
                            );
                        }
                        dashboard_log($pdo, $userId, 'Requested a return', 'borrow_record', (int) $recordId, 'Scheduled for ' . $scheduledReturnAt);
                        $pdo->commit();
                        $actionNotice = 'Your return time was sent to the Book Store for confirmation.';
                    }
                } else {
                    $pdo->rollBack();
                    $error = 'That book cannot be returned right now.';
                }
            }
            $page = 'returns';
        } elseif ($action === 'delete_profile_photo') {
            $currentPhotoQuery = $pdo->prepare('SELECT profile_image, profile_image_name FROM users WHERE id = :id LIMIT 1');
            $currentPhotoQuery->execute(['id' => $userId]);
            $currentPhotoRow = $currentPhotoQuery->fetch();
            $currentPhoto = (string) ($currentPhotoRow['profile_image'] ?? '');
            if ($currentPhoto === '') {
                $actionNotice = 'There is no profile photo to delete.';
            } else {
                $pdo->beginTransaction();
                $pdo->prepare('UPDATE users SET profile_image = NULL, profile_image_name = NULL WHERE id = :id')->execute(['id' => $userId]);
                $pdo->prepare('INSERT INTO profile_updates (user_id, field_changed, old_value, new_value) VALUES (:user_id, :field_changed, :old_value, :new_value)')->execute([
                    'user_id' => $userId, 'field_changed' => 'profile_image', 'old_value' => $currentPhoto, 'new_value' => ''
                ]);
                dashboard_log($pdo, $userId, 'Deleted profile photo', 'user', $userId, 'Profile photo removed.');
                $pdo->commit();
                $user['profile_image'] = null;
                $user['profile_image_name'] = null;
                $actionNotice = 'Your profile photo was deleted.';
                if (preg_match('~\Auploads/profiles/[a-f0-9]{32}\.(?:jpg|png|webp)\z~', $currentPhoto) === 1) {
                    $oldPhotoPath = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $currentPhoto);
                    if (is_file($oldPhotoPath) && !unlink($oldPhotoPath)) {
                        error_log('Book Store could not remove a deleted profile photo file.');
                    }
                }
            }
            $page = 'profile';
        } elseif ($action === 'update_profile') {
            $fullName = dashboard_post_string('full_name');
            $phoneCountryCode = dashboard_post_string('phone_country_code');
            $phoneNumber = dashboard_post_string('phone_number');
            $phone = normalize_phone_number($phoneCountryCode, $phoneNumber);
            $uploadedFile = $_FILES['profile_photo'] ?? null;
            if ($uploadedFile !== null && !is_array($uploadedFile)) {
                $error = 'The photo upload is invalid.';
            } elseif ($fullName === '' || strlen($fullName) > 160 || $phone === null || strlen($phone) > 40) {
                $error = 'Enter a valid name and phone number.';
            } else {
                $uploadResult = dashboard_store_profile_upload($uploadedFile);
                $newProfileImagePath = $uploadResult['path'];
                if ($uploadResult['error'] !== null) {
                    $error = $uploadResult['error'];
                } else {
                    $pdo->beginTransaction();
                    $currentProfileQuery = $pdo->prepare('SELECT full_name, email, phone, department, profile_image, profile_image_name FROM users WHERE id = :id FOR UPDATE');
                    $currentProfileQuery->execute(['id' => $userId]);
                    $currentProfile = $currentProfileQuery->fetch();
                    if (!$currentProfile) {
                        $pdo->rollBack();
                        $error = 'Your account could not be found.';
                        if ($newProfileImagePath !== null) {
                            $newPhotoPath = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $newProfileImagePath);
                            if (is_file($newPhotoPath) && !unlink($newPhotoPath)) {
                                error_log('Book Store could not remove a profile photo for a missing account.');
                            }
                            $newProfileImagePath = null;
                        }
                    } else {
                        $email = (string) $currentProfile['email'];
                        $profileImage = $newProfileImagePath ?? (string) $currentProfile['profile_image'];
                        $profileImageName = $newProfileImagePath !== null ? basename((string) ($uploadedFile['name'] ?? '')) : (string) ($currentProfile['profile_image_name'] ?? '');
                        $updatedProfile = [
                            'full_name' => $fullName,
                            'phone' => $phone,
                            'profile_image' => $profileImage,
                            'profile_image_name' => $profileImageName,
                        ];
                        $profileUpdate = $pdo->prepare('INSERT INTO profile_updates (user_id, field_changed, old_value, new_value) VALUES (:user_id, :field_changed, :old_value, :new_value)');
                        foreach ($updatedProfile as $field => $newValue) {
                            if ((string) $currentProfile[$field] !== $newValue) {
                                $profileUpdate->execute([
                                    'user_id' => $userId,
                                    'field_changed' => $field,
                                    'old_value' => $currentProfile[$field],
                                    'new_value' => $newValue,
                                ]);
                            }
                        }
                        $statement = $pdo->prepare('UPDATE users SET full_name = :full_name, phone = :phone, profile_image = :profile_image, profile_image_name = :profile_image_name WHERE id = :id');
                        $statement->execute($updatedProfile + ['id' => $userId]);
                        dashboard_log($pdo, $userId, 'Updated profile', 'user', $userId, 'Profile fields updated.');
                        $pdo->commit();
                        $_SESSION['user']['full_name'] = $fullName;
                        $user['full_name'] = $fullName;
                        $user['email'] = $email;
                        $user['profile_image'] = $profileImage;
                        $user['profile_image_name'] = $profileImageName;
                        $actionNotice = 'Your profile was updated.';

                        if ($newProfileImagePath !== null && preg_match('~\Auploads/profiles/[a-f0-9]{32}\.(?:jpg|png|webp)\z~', (string) $currentProfile['profile_image']) === 1) {
                            $oldPhotoPath = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $currentProfile['profile_image']);
                            if (is_file($oldPhotoPath) && !unlink($oldPhotoPath)) {
                                error_log('Book Store could not remove a replaced profile photo.');
                            }
                        }
                    }
                }
                $page = 'profile';
            }
        } elseif ($action === 'mark_all_notifications_read') {
            $pdo->beginTransaction();
            $statement = $pdo->prepare(
                'UPDATE notifications
                 SET is_read = 1, read_at = NOW()
                 WHERE user_id = :user_id AND is_read = 0'
            );
            $statement->execute(['user_id' => $userId]);
            $markedCount = $statement->rowCount();

            if ($markedCount > 0) {
                dashboard_log(
                    $pdo,
                    $userId,
                    'Marked all notifications as read',
                    'notification',
                    null,
                    $markedCount . ' notification(s) marked as read.'
                );
                $actionNotice = 'All notifications marked as read.';
            } else {
                $actionNotice = 'All notifications are already read.';
            }

            $pdo->commit();
            $page = 'notifications';
        } elseif ($action === 'toggle_notification') {
            $notificationId = filter_var($_POST['notification_id'] ?? null, FILTER_VALIDATE_INT);
            $isRead = filter_var($_POST['is_read'] ?? null, FILTER_VALIDATE_INT);
            if ($isRead !== 0 && $isRead !== 1) {
                $error = 'Choose a valid notification state.';
                $page = 'notifications';
            } else {
                $pdo->beginTransaction();
                $statement = $pdo->prepare('UPDATE notifications SET is_read = :is_read, read_at = :read_at WHERE id = :id AND user_id = :user_id');
                $statement->execute([
                    'is_read' => $isRead,
                    'read_at' => $isRead === 1 ? date('Y-m-d H:i:s') : null,
                    'id' => $notificationId ?: 0,
                    'user_id' => $userId,
                ]);
                if ($statement->rowCount() > 0) {
                    dashboard_log($pdo, $userId, $isRead === 1 ? 'Read notification' : 'Marked notification unread', 'notification', $notificationId ?: null, '');
                    $pdo->commit();
                    $actionNotice = $isRead === 1 ? 'Notification marked as read.' : 'Notification marked as unread.';
                } else {
                    $pdo->rollBack();
                    $error = 'That notification is no longer available or already has that state.';
                }
                $page = 'notifications';
            }
        } elseif ($action === 'toggle_favorite' && !$isAdmin) {
            $bookId = filter_var($_POST['book_id'] ?? null, FILTER_VALIDATE_INT);
            $bookCheck = $pdo->prepare('SELECT id FROM books WHERE id = :id AND is_active = 1');
            $bookCheck->execute(['id' => $bookId ?: 0]);
            if (!$bookCheck->fetchColumn()) {
                $error = 'That book is no longer available in the catalog.';
            } else {
                $pdo->beginTransaction();
                $favoriteQuery = $pdo->prepare('SELECT favorite_id FROM favorites WHERE user_id = :user_id AND book_id = :book_id');
                $favoriteQuery->execute(['user_id' => $userId, 'book_id' => $bookId]);
                $favoriteId = $favoriteQuery->fetchColumn();
                if ($favoriteId === false) {
                    $pdo->prepare('INSERT INTO favorites (user_id, book_id) VALUES (:user_id, :book_id)')
                        ->execute(['user_id' => $userId, 'book_id' => $bookId]);
                    dashboard_log($pdo, $userId, 'Added favorite book', 'book', $bookId, '');
                    $actionNotice = 'Book added to your favorites.';
                } else {
                    $pdo->prepare('DELETE FROM favorites WHERE favorite_id = :favorite_id AND user_id = :user_id')
                        ->execute(['favorite_id' => $favoriteId, 'user_id' => $userId]);
                    dashboard_log($pdo, $userId, 'Removed favorite book', 'book', $bookId, '');
                    $actionNotice = 'Book removed from your favorites.';
                }
                $pdo->commit();
            }
            $page = is_string($_POST['return_page'] ?? null) && $_POST['return_page'] === 'favorites' ? 'favorites' : 'catalog';
        } elseif ($action === 'set_student_status' && $isAdmin) {
            $targetUserId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
            $status = $_POST['account_status'] ?? '';
            if (!$targetUserId || !in_array($status, ['active', 'suspended'], true) || $targetUserId === $userId) {
                $error = 'Choose a valid student account and status.';
            } else {
                $pdo->beginTransaction();
                $statement = $pdo->prepare("UPDATE users SET account_status = :account_status WHERE id = :id AND role = 'student'");
                $statement->execute(['account_status' => $status, 'id' => $targetUserId]);
                if ($statement->rowCount() > 0) {
                    dashboard_log($pdo, $userId, 'Changed student account status', 'user', $targetUserId, $status);
                    $pdo->commit();
                    $actionNotice = 'Student account status updated.';
                } else {
                    $pdo->rollBack();
                    $error = 'Student account was not found or already has that status.';
                }
            }
            $page = 'students';
        } elseif ($action === 'apply_student_penalty' && $isAdmin) {
            $targetUserId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
            $penaltyType = dashboard_post_string('penalty_type');
            $durationInput = filter_var($_POST['duration_days'] ?? null, FILTER_VALIDATE_INT);
            $reason = dashboard_post_string('reason');
            $durationDays = $penaltyType === 'login' ? 7 : $durationInput;
            if (
                !$targetUserId
                || !in_array($penaltyType, ['borrowing', 'login'], true)
                || $durationDays === false
                || $durationDays < 1
                || $durationDays > 36500
                || $reason === ''
                || strlen($reason) > 500
            ) {
                $error = 'Choose a valid penalty, a duration of 1–36,500 days, and a reason under 500 characters.';
            } else {
                $pdo->beginTransaction();
                $studentQuery = $pdo->prepare("SELECT id, student_id FROM users WHERE id = :id AND role = 'student' FOR UPDATE");
                $studentQuery->execute(['id' => $targetUserId]);
                $student = $studentQuery->fetch();
                $overdueQuery = $pdo->prepare('SELECT COUNT(*) FROM borrow_records WHERE user_id = :user_id AND returned_at IS NULL AND due_at < NOW()');
                $overdueQuery->execute(['user_id' => $targetUserId]);
                if (!$student) {
                    $pdo->rollBack();
                    $error = 'That student account could not be found.';
                } elseif ((int) $overdueQuery->fetchColumn() < 1) {
                    $pdo->rollBack();
                    $error = 'A penalty can only be applied while the student has an overdue book.';
                } else {
                    $latestPenaltyQuery = $pdo->prepare(
                        'SELECT MAX(ends_at)
                         FROM student_penalties
                         WHERE user_id = :user_id AND penalty_type = :penalty_type
                           AND revoked_at IS NULL AND ends_at > NOW()'
                    );
                    $latestPenaltyQuery->execute(['user_id' => $targetUserId, 'penalty_type' => $penaltyType]);
                    $latestEnd = $latestPenaltyQuery->fetchColumn();
                    $penaltyStartsAt = $latestEnd === false || $latestEnd === null
                        ? new DateTimeImmutable('now')
                        : new DateTimeImmutable((string) $latestEnd);
                    $penaltyEndsAt = $penaltyStartsAt->add(new DateInterval('P' . $durationDays . 'D'));
                    $insertPenalty = $pdo->prepare(
                        'INSERT INTO student_penalties
                            (user_id, penalty_type, starts_at, ends_at, reason, issued_by)
                         VALUES (:user_id, :penalty_type, :starts_at, :ends_at, :reason, :issued_by)'
                    );
                    $insertPenalty->execute([
                        'user_id' => $targetUserId,
                        'penalty_type' => $penaltyType,
                        'starts_at' => $penaltyStartsAt->format('Y-m-d H:i:s'),
                        'ends_at' => $penaltyEndsAt->format('Y-m-d H:i:s'),
                        'reason' => $reason,
                        'issued_by' => $userId,
                    ]);
                    $penaltyId = (int) $pdo->lastInsertId();
                    $durationLabel = $penaltyType === 'login' ? '7-day login suspension' : $durationDays . '-day borrowing suspension';
                    dashboard_notify(
                        $pdo,
                        $targetUserId,
                        'An administrator applied a ' . $durationLabel . ' due to an overdue book. Reason: ' . $reason
                    );
                    dashboard_log(
                        $pdo,
                        $userId,
                        'Applied student penalty',
                        'student_penalty',
                        $penaltyId,
                        $student['student_id'] . ' · ' . $durationLabel . ' · ' . $reason
                    );
                    $pdo->commit();
                    $actionNotice = 'The ' . $durationLabel . ' was applied.';
                }
            }
            $requestedReturnPage = dashboard_post_string('return_page');
            $page = $requestedReturnPage === 'overdue' ? 'overdue' : 'students';
        } elseif ($action === 'revoke_student_penalty' && $isAdmin) {
            $penaltyId = filter_var($_POST['penalty_id'] ?? null, FILTER_VALIDATE_INT);
            $targetUserId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
            if (!$penaltyId || !$targetUserId) {
                $error = 'Choose a valid student penalty.';
            } else {
                $pdo->beginTransaction();
                $penaltyQuery = $pdo->prepare(
                    'SELECT penalty_type, reason FROM student_penalties
                     WHERE penalty_id = :penalty_id AND user_id = :user_id
                       AND revoked_at IS NULL AND ends_at > NOW() FOR UPDATE'
                );
                $penaltyQuery->execute(['penalty_id' => $penaltyId, 'user_id' => $targetUserId]);
                $penalty = $penaltyQuery->fetch();
                if (!$penalty) {
                    $pdo->rollBack();
                    $error = 'That penalty is no longer active.';
                } else {
                    $pdo->prepare(
                        'UPDATE student_penalties SET revoked_at = NOW(), revoked_by = :admin_id
                         WHERE penalty_id = :penalty_id AND revoked_at IS NULL'
                    )->execute(['admin_id' => $userId, 'penalty_id' => $penaltyId]);
                    dashboard_log($pdo, $userId, 'Revoked student penalty', 'student_penalty', $penaltyId, $penalty['penalty_type'] . ' · ' . $penalty['reason']);
                    $pdo->commit();
                    $actionNotice = 'The student penalty was lifted.';
                }
            }
            $page = dashboard_post_string('return_page') === 'overdue' ? 'overdue' : 'students';
        } elseif ($action === 'add_category' && $isAdmin) {
            $name = dashboard_post_string('name');
            $description = dashboard_post_string('description');
            if ($name === '' || strlen($name) > 120 || strlen($description) > 500) {
                $error = 'Enter a category name and keep its description under 500 characters.';
            } else {
                $pdo->beginTransaction();
                $statement = $pdo->prepare('INSERT INTO categories (name, description, created_by) VALUES (:name, :description, :created_by)');
                $statement->execute(['name' => $name, 'description' => $description, 'created_by' => $userId]);
                $categoryId = (int) $pdo->lastInsertId();
                dashboard_log($pdo, $userId, 'Added a category', 'category', $categoryId, $name);
                $pdo->commit();
                $actionNotice = 'The category was added.';
                $page = 'categories';
            }
        } elseif ($action === 'update_category' && $isAdmin) {
            $categoryId = filter_var($_POST['category_id'] ?? null, FILTER_VALIDATE_INT);
            $name = dashboard_post_string('name');
            $description = dashboard_post_string('description');
            if (!$categoryId || $name === '' || strlen($name) > 120 || strlen($description) > 500) {
                $error = 'Enter a valid category name and description.';
            } else {
                $pdo->beginTransaction();
                $statement = $pdo->prepare('UPDATE categories SET name = :name, description = :description WHERE id = :id');
                $statement->execute(['name' => $name, 'description' => $description, 'id' => $categoryId]);
                if ($statement->rowCount() > 0) {
                    dashboard_log($pdo, $userId, 'Updated a category', 'category', $categoryId, $name);
                    $pdo->commit();
                    $actionNotice = 'The category was updated.';
                } else {
                    $pdo->rollBack();
                    $error = 'Category was not found or no details changed.';
                }
                $page = 'categories';
            }
        } elseif ($action === 'delete_category' && $isAdmin) {
            $categoryId = filter_var($_POST['category_id'] ?? null, FILTER_VALIDATE_INT);
            if (!$categoryId || $categoryId < 1) {
                $error = 'Choose a valid category.';
            } else {
                $pdo->beginTransaction();
                $categoryQuery = $pdo->prepare('SELECT id, name FROM categories WHERE id = :id FOR UPDATE');
                $categoryQuery->execute(['id' => $categoryId]);
                $category = $categoryQuery->fetch();
                if (!$category) {
                    $pdo->rollBack();
                    $error = 'That category could not be found.';
                } else {
                    $pdo->prepare('UPDATE books SET category_id = NULL WHERE category_id = :id')->execute(['id' => $categoryId]);
                    $pdo->prepare('DELETE FROM categories WHERE id = :id')->execute(['id' => $categoryId]);
                    dashboard_log($pdo, $userId, 'Deleted a category', 'category', $categoryId, $category['name']);
                    $pdo->commit();
                    $actionNotice = 'Category deleted. Books in that category were kept and marked uncategorized.';
                }
            }
            $page = 'categories';
        } elseif ($action === 'reset_activity' && $isAdmin) {
            $deleted = $pdo->exec('DELETE FROM activity_logs');
            $actionNotice = 'Activity logs have been reset (' . (int) $deleted . ' entries cleared).';
            $page = 'activity';
        } elseif ($action === 'add_book' && $isAdmin) {
            $title = dashboard_post_string('title');
            $author = dashboard_post_string('author');
            $isbn = dashboard_post_string('isbn');
            $publisher = dashboard_post_string('publisher');
            $description = dashboard_post_string('description');
            $department = dashboard_post_string('department');
            $publicationYearInput = dashboard_post_string('publication_year');
            $publicationYear = $publicationYearInput === '' ? null : filter_var($publicationYearInput, FILTER_VALIDATE_INT);
            $uploadedCover = $_FILES['cover_image'] ?? null;
            $categoryId = filter_var($_POST['category_id'] ?? null, FILTER_VALIDATE_INT);
            $availableCopies = filter_var($_POST['available_copies'] ?? null, FILTER_VALIDATE_INT);
            if (
                $title === '' || $author === '' || strlen($title) > 240 || strlen($author) > 180
                || strlen($isbn) > 32 || strlen($publisher) > 180 || strlen($department) > 120
                || $availableCopies === false || $availableCopies < 0 || $availableCopies > 100000
                || ($publicationYear !== null && ($publicationYear === false || $publicationYear < 1450 || $publicationYear > (int) date('Y')))
                || ($uploadedCover !== null && !is_array($uploadedCover))
                || ($categoryId === false && ($_POST['category_id'] ?? '') !== '')
            ) {
                $error = 'Enter valid book information, year, category and available copy quantity.';
            } else {
                $uploadResult = dashboard_store_book_cover_upload($uploadedCover);
                $newBookCoverPath = $uploadResult['path'];
                if ($uploadResult['error'] !== null) {
                    $error = $uploadResult['error'];
                } else {
                    $pdo->beginTransaction();
                    $statement = $pdo->prepare('INSERT INTO books (title, author, isbn, publisher, category_id, department, publication_year, description, cover_image, total_copies, available_copies, added_by) VALUES (:title, :author, :isbn, :publisher, :category_id, :department, :publication_year, :description, :cover_image, :total_copies, :available_copies, :added_by)');
                    $statement->execute([
                        'title' => $title,
                        'author' => $author,
                        'isbn' => $isbn === '' ? null : $isbn,
                        'publisher' => $publisher,
                        'category_id' => $categoryId ?: null,
                        'department' => $department,
                        'publication_year' => $publicationYear ?: null,
                        'description' => $description,
                        'cover_image' => $newBookCoverPath ?? '',
                        'total_copies' => $availableCopies,
                        'available_copies' => $availableCopies,
                        'added_by' => $userId,
                    ]);
                    $bookId = (int) $pdo->lastInsertId();
                    dashboard_inventory_log($pdo, $bookId, $userId, 'initial_stock', 0, $availableCopies, 0, $availableCopies, 'Book added to inventory.');
                    dashboard_log($pdo, $userId, 'Added a book', 'book', $bookId, $title);
                    $pdo->commit();
                    $newBookCoverPath = null;
                    $actionNotice = 'The book was added to the catalog.';
                    $page = 'books';
                }
            }
        } elseif ($action === 'update_book' && $isAdmin) {
            $bookId = filter_var($_POST['book_id'] ?? null, FILTER_VALIDATE_INT);
            $title = dashboard_post_string('title');
            $author = dashboard_post_string('author');
            $isbn = dashboard_post_string('isbn');
            $publisher = dashboard_post_string('publisher');
            $description = dashboard_post_string('description');
            $department = dashboard_post_string('department');
            $publicationYearInput = dashboard_post_string('publication_year');
            $publicationYear = $publicationYearInput === '' ? null : filter_var($publicationYearInput, FILTER_VALIDATE_INT);
            $uploadedCover = $_FILES['cover_image'] ?? null;
            $categoryId = filter_var($_POST['category_id'] ?? null, FILTER_VALIDATE_INT);
            $availableCopies = filter_var($_POST['available_copies'] ?? null, FILTER_VALIDATE_INT);
            $isActive = isset($_POST['is_active']) ? 1 : 0;
            if (
                !$bookId || $title === '' || $author === '' || strlen($title) > 240 || strlen($author) > 180
                || strlen($isbn) > 32 || strlen($publisher) > 180 || strlen($department) > 120
                || $availableCopies === false || $availableCopies < 0 || $availableCopies > 100000
                || ($publicationYear !== null && ($publicationYear === false || $publicationYear < 1450 || $publicationYear > (int) date('Y')))
                || ($uploadedCover !== null && !is_array($uploadedCover))
                || ($categoryId === false && ($_POST['category_id'] ?? '') !== '')
            ) {
                $error = 'Enter valid book information.';
            } else {
                $uploadResult = dashboard_store_book_cover_upload($uploadedCover);
                $newBookCoverPath = $uploadResult['path'];
                if ($uploadResult['error'] !== null) {
                    $error = $uploadResult['error'];
                } else {
                    $pdo->beginTransaction();
                    $current = $pdo->prepare('SELECT available_copies, total_copies, is_active, cover_image FROM books WHERE id = :id FOR UPDATE');
                    $current->execute(['id' => $bookId]);
                    $existing = $current->fetch();
                    if (!$existing) {
                        $pdo->rollBack();
                        $error = 'That book could not be found.';
                    } else {
                        $borrowedCopies = (int) $existing['total_copies'] - (int) $existing['available_copies'];
                        $newTotalCopies = $borrowedCopies + $availableCopies;
                        if ($borrowedCopies < 0) {
                            $pdo->rollBack();
                            $error = 'The saved inventory counts are inconsistent. No changes were made.';
                        } elseif ($newTotalCopies > 100000) {
                            $pdo->rollBack();
                            $error = 'Available copies plus active loans cannot exceed 100,000.';
                        } else {
                            $coverImage = $newBookCoverPath ?? (string) $existing['cover_image'];
                            $statement = $pdo->prepare('UPDATE books SET title = :title, author = :author, isbn = :isbn, publisher = :publisher, category_id = :category_id, department = :department, publication_year = :publication_year, description = :description, cover_image = :cover_image, total_copies = :total_copies, available_copies = :available_copies, is_active = :is_active WHERE id = :id');
                            $statement->execute([
                                'title' => $title,
                                'author' => $author,
                                'isbn' => $isbn === '' ? null : $isbn,
                                'publisher' => $publisher,
                                'category_id' => $categoryId ?: null,
                                'department' => $department,
                                'publication_year' => $publicationYear ?: null,
                                'description' => $description,
                                'cover_image' => $coverImage,
                                'total_copies' => $newTotalCopies,
                                'available_copies' => $availableCopies,
                                'is_active' => $isActive,
                                'id' => $bookId,
                            ]);
                            if (
                                $newTotalCopies !== (int) $existing['total_copies']
                                || $availableCopies !== (int) $existing['available_copies']
                                || $isActive !== (int) $existing['is_active']
                            ) {
                                dashboard_inventory_log(
                                    $pdo,
                                    $bookId,
                                    $userId,
                                    $isActive !== (int) $existing['is_active']
                                        ? ($isActive === 1 ? 'activated' : 'deactivated')
                                        : 'adjustment',
                                    (int) $existing['total_copies'],
                                    $newTotalCopies,
                                    (int) $existing['available_copies'],
                                    $availableCopies,
                                    'Available inventory updated by an administrator.'
                                );
                            }
                            dashboard_log($pdo, $userId, 'Updated a book', 'book', $bookId, $title . ' · available copies: ' . $availableCopies . ' · total copies: ' . $newTotalCopies);
                            $pdo->commit();
                            if ($newBookCoverPath !== null) {
                                dashboard_delete_uploaded_book_cover((string) $existing['cover_image']);
                                $newBookCoverPath = null;
                            }
                            $actionNotice = 'Book details and available inventory were updated.';
                            $page = 'books';
                        }
                    }
                }
            }
        } elseif ($action === 'delete_book' && $isAdmin) {
            $bookId = filter_var($_POST['book_id'] ?? null, FILTER_VALIDATE_INT);
            if (!$bookId || $bookId < 1) {
                $error = 'Choose a valid book.';
            } else {
                $pdo->beginTransaction();
                $bookQuery = $pdo->prepare('SELECT title, is_active, total_copies, available_copies FROM books WHERE id = :id FOR UPDATE');
                $bookQuery->execute(['id' => $bookId]);
                $book = $bookQuery->fetch();
                if (!$book || (int) $book['is_active'] !== 1) {
                    $pdo->rollBack();
                    $error = 'That book is already removed or could not be found.';
                } else {
                    $pdo->prepare('UPDATE books SET is_active = 0 WHERE id = :id')->execute(['id' => $bookId]);
                    dashboard_inventory_log(
                        $pdo,
                        $bookId,
                        $userId,
                        'deactivated',
                        (int) $book['total_copies'],
                        (int) $book['total_copies'],
                        (int) $book['available_copies'],
                        (int) $book['available_copies'],
                        'Book removed from the student catalog; borrowing history retained.'
                    );
                    dashboard_log($pdo, $userId, 'Removed a book from the catalog', 'book', $bookId, $book['title'] . ' (borrowing history retained)');
                    $pdo->commit();
                    $actionNotice = 'The book was removed from the student catalog. Its borrowing history was retained.';
                    $page = 'books';
                }
            }
        } elseif (($action === 'approve_request' || $action === 'reject_request') && $isAdmin) {
            $requestId = filter_var($_POST['request_id'] ?? null, FILTER_VALIDATE_INT);
            if (!$requestId) {
                $error = 'Choose a valid borrowing request.';
            } else {
                $pdo->beginTransaction();
                if ($action === 'approve_request') {
                    $maxLoans = dashboard_setting($pdo, 'max_active_loans', 5);
                    $loanDays = max(1, min(60, dashboard_setting($pdo, 'loan_period_days', 14)));
                    $approvalError = dashboard_approve_borrow_request($pdo, (int) $requestId, $userId, $loanDays, $maxLoans);
                    if ($approvalError !== null) {
                        $pdo->rollBack();
                        $error = $approvalError;
                    } else {
                        $pdo->commit();
                        $actionNotice = 'The request was approved and the loan was recorded.';
                        $page = 'requests';
                    }
                } else {
                    $requestQuery = $pdo->prepare('SELECT id, user_id, book_id, status FROM borrow_requests WHERE id = :id FOR UPDATE');
                    $requestQuery->execute(['id' => $requestId]);
                    $request = $requestQuery->fetch();
                    if (!$request || $request['status'] !== 'pending') {
                        $pdo->rollBack();
                        $error = 'That request has already been processed.';
                    } else {
                        $update = $pdo->prepare("UPDATE borrow_requests SET status = 'rejected', processed_at = NOW(), processed_by = :admin_id WHERE id = :id");
                        $update->execute(['admin_id' => $userId, 'id' => $requestId]);
                        $pdo->prepare("UPDATE borrowing_records SET status = 'rejected', approval_date = NOW(), approved_by = :admin_id WHERE legacy_request_id = :request_id AND status = 'pending'")
                            ->execute(['admin_id' => $userId, 'request_id' => $requestId]);
                        $bookTitle = $pdo->prepare('SELECT title FROM books WHERE id = :id');
                        $bookTitle->execute(['id' => $request['book_id']]);
                        $title = (string) $bookTitle->fetchColumn();
                        dashboard_notify($pdo, (int) $request['user_id'], 'Your request for "' . $title . '" was declined.');
                        dashboard_log($pdo, $userId, 'Declined a borrow request', 'borrow_request', $requestId, $title);
                        $pdo->commit();
                        $actionNotice = 'The borrowing request was declined.';
                        $page = 'requests';
                    }
                }
            }
        } elseif ($action === 'approve_all_eligible_requests' && $isAdmin) {
            $pdo->beginTransaction();
            $pendingRequestIds = $pdo->query(
                "SELECT id FROM borrow_requests WHERE status = 'pending' ORDER BY requested_at ASC, id ASC"
            )->fetchAll(PDO::FETCH_COLUMN);
            $maxLoans = dashboard_setting($pdo, 'max_active_loans', 5);
            $loanDays = max(1, min(60, dashboard_setting($pdo, 'loan_period_days', 14)));
            $approvedCount = 0;
            foreach ($pendingRequestIds as $pendingRequestId) {
                $approvalError = dashboard_approve_borrow_request(
                    $pdo,
                    (int) $pendingRequestId,
                    $userId,
                    $loanDays,
                    $maxLoans
                );
                if ($approvalError === null) {
                    $approvedCount++;
                }
            }
            $skippedCount = count($pendingRequestIds) - $approvedCount;
            if ($approvedCount === 0) {
                $pdo->rollBack();
                $actionNotice = $pendingRequestIds
                    ? 'No requests were approved by this batch. No changes were made.'
                    : 'There are no pending borrowing requests.';
            } else {
                dashboard_log(
                    $pdo,
                    $userId,
                    'Bulk approved eligible borrowing requests',
                    'borrow_request',
                    null,
                    $approvedCount . ' approved; ' . $skippedCount . ' were not approved by this batch.'
                );
                $pdo->commit();
                $actionNotice = $approvedCount . ' request' . ($approvedCount === 1 ? ' was' : 's were')
                    . ' approved; ' . $skippedCount . ' other request' . ($skippedCount === 1 ? ' was' : 's were')
                    . ' skipped or processed separately.';
            }
            $page = 'requests';
        } elseif ($action === 'toggle_auto_approval' && $isAdmin) {
            $enabled = filter_var($_POST['enabled'] ?? null, FILTER_VALIDATE_INT);
            if (!in_array($enabled, [0, 1], true)) {
                $error = 'Choose a valid automatic approval state.';
                $page = 'requests';
            } else {
                $pdo->beginTransaction();
                $setting = $pdo->prepare(
                    'INSERT INTO app_settings (setting_key, setting_value, updated_by)
                     VALUES (:setting_key, :setting_value, :updated_by)
                     ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)'
                );
                $setting->execute([
                    'setting_key' => 'auto_approve_requests',
                    'setting_value' => (string) $enabled,
                    'updated_by' => $userId,
                ]);
                dashboard_log(
                    $pdo,
                    $userId,
                    $enabled === 1 ? 'Enabled automatic borrowing approval' : 'Disabled automatic borrowing approval',
                    'settings',
                    null,
                    $enabled === 1
                        ? 'Automatic approval is enabled for eligible new requests only.'
                        : 'Automatic approval is disabled for new requests.'
                );
                $pdo->commit();
                $actionNotice = $enabled === 1
                    ? 'Automatic approval is on for eligible new requests. Existing pending requests were not changed.'
                    : 'Automatic approval is off. New requests will require administrator review.';
                $page = 'requests';
            }
        } elseif ($action === 'complete_return' && $isAdmin) {
            $recordId = filter_var($_POST['record_id'] ?? null, FILTER_VALIDATE_INT);
            $returnCondition = dashboard_post_string('return_condition');
            $returnRemarks = dashboard_post_string('remarks');
            if (!in_array($returnCondition, ['good', 'damaged', 'other'], true) || strlen($returnRemarks) > 1000) {
                $error = 'Choose a return condition and keep remarks under 1000 characters.';
                $page = 'returns';
            } elseif (!$recordId) {
                $error = 'Choose a valid return request.';
            } else {
                $pdo->beginTransaction();
                $recordQuery = $pdo->prepare('SELECT id, request_id, user_id, book_id FROM borrow_records WHERE id = :id AND returned_at IS NULL AND return_requested_at IS NOT NULL FOR UPDATE');
                $recordQuery->execute(['id' => $recordId]);
                $record = $recordQuery->fetch();
                if (!$record) {
                    $pdo->rollBack();
                    $error = 'That return request could not be found.';
                } else {
                    $borrowingQuery = $pdo->prepare("SELECT borrowing_id FROM borrowing_records WHERE legacy_request_id = :request_id AND status = 'return_requested' FOR UPDATE");
                    $borrowingQuery->execute(['request_id' => $record['request_id']]);
                    $borrowingId = $borrowingQuery->fetchColumn();
                    $returnQuery = $pdo->prepare("SELECT return_id FROM return_records WHERE borrowing_id = :borrowing_id AND status = 'requested' FOR UPDATE");
                    $returnQuery->execute(['borrowing_id' => $borrowingId === false ? 0 : $borrowingId]);
                    $returnId = $returnQuery->fetchColumn();
                    $bookQuery = $pdo->prepare('SELECT title, total_copies, available_copies FROM books WHERE id = :id FOR UPDATE');
                    $bookQuery->execute(['id' => $record['book_id']]);
                    $book = $bookQuery->fetch();
                    if ($borrowingId === false || $returnId === false || !$book || (int) $book['available_copies'] >= (int) $book['total_copies']) {
                        $pdo->rollBack();
                        $error = 'Return data or inventory is inconsistent; no changes were saved.';
                    } else {
                        $pdo->prepare('UPDATE borrow_records SET returned_at = NOW(), returned_by = :admin_id WHERE id = :id')
                            ->execute(['admin_id' => $userId, 'id' => $recordId]);
                        $pdo->prepare("UPDATE borrowing_records SET status = 'returned', return_date = NOW() WHERE borrowing_id = :borrowing_id")
                            ->execute(['borrowing_id' => $borrowingId]);
                        $pdo->prepare("UPDATE return_records SET status = 'confirmed', confirmed_date = NOW(), confirmed_by = :admin_id, return_condition = :return_condition, remarks = :remarks WHERE return_id = :return_id AND status = 'requested'")
                            ->execute([
                                'admin_id' => $userId,
                                'return_condition' => $returnCondition,
                                'remarks' => $returnRemarks,
                                'return_id' => $returnId,
                            ]);
                        if ($returnCondition === 'damaged') {
                            $newTotal = max(0, (int) $book['total_copies'] - 1);
                            $pdo->prepare('UPDATE books SET total_copies = :total_copies WHERE id = :id')
                                ->execute(['total_copies' => $newTotal, 'id' => $record['book_id']]);
                            dashboard_inventory_log(
                                $pdo,
                                (int) $record['book_id'],
                                $userId,
                                'damaged_return',
                                (int) $book['total_copies'],
                                $newTotal,
                                (int) $book['available_copies'],
                                (int) $book['available_copies'],
                                'Damaged returned copy removed from usable inventory.'
                            );
                        } else {
                            $newAvailable = (int) $book['available_copies'] + 1;
                            $pdo->prepare('UPDATE books SET available_copies = :available_copies WHERE id = :id')
                                ->execute(['available_copies' => $newAvailable, 'id' => $record['book_id']]);
                            dashboard_inventory_log(
                                $pdo,
                                (int) $record['book_id'],
                                $userId,
                                'returned',
                                (int) $book['total_copies'],
                                (int) $book['total_copies'],
                                (int) $book['available_copies'],
                                $newAvailable,
                                'Usable copy returned and made available after administrator confirmation.'
                            );
                        }
                        dashboard_notify($pdo, (int) $record['user_id'], 'Your return of "' . $book['title'] . '" was recorded.');
                        dashboard_log($pdo, $userId, 'Recorded a book return', 'borrow_record', $recordId, $returnCondition . ($returnRemarks === '' ? '' : ': ' . $returnRemarks));
                        $pdo->commit();
                        $actionNotice = 'The book return was recorded and inventory updated.';
                    }
                }
                $page = 'returns';
            }
        } elseif ($action === 'update_contact' && $isAdmin) {
            $contactEmail = dashboard_post_string('contact_email');
            $contactMessage = dashboard_post_string('contact_message');
            if (!filter_var($contactEmail, FILTER_VALIDATE_EMAIL)) {
                $error = 'Please enter a valid support email address.';
            } elseif ($contactMessage === '' || strlen($contactMessage) > 2000) {
                $error = 'Please enter a contact message (maximum 2,000 characters).';
            } else {
                $pdo->beginTransaction();
                $contactSetting = $pdo->prepare('INSERT INTO app_settings (setting_key, setting_value, updated_by) VALUES (:setting_key, :setting_value, :updated_by) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)');
                $contactSetting->execute(['setting_key' => 'contact_email', 'setting_value' => $contactEmail, 'updated_by' => $userId]);
                $contactSetting->execute(['setting_key' => 'contact_message', 'setting_value' => $contactMessage, 'updated_by' => $userId]);
                dashboard_log($pdo, $userId, 'Updated contact information', 'settings', null, '');
                $pdo->commit();
                $actionNotice = 'Contact information was saved.';
            }
            $page = 'contact';
        } elseif ($action === 'update_settings' && $isAdmin) {
            $loanDays = filter_var($_POST['loan_period_days'] ?? null, FILTER_VALIDATE_INT);
            $maxLoans = filter_var($_POST['max_active_loans'] ?? null, FILTER_VALIDATE_INT);
            if ($loanDays === false || $loanDays < 1 || $loanDays > 60 || $maxLoans === false || $maxLoans < 1 || $maxLoans > 20) {
                $error = 'Loan days must be 1–60 and maximum active loans must be 1–20.';
            } else {
                $pdo->beginTransaction();
                $setting = $pdo->prepare('INSERT INTO app_settings (setting_key, setting_value, updated_by) VALUES (:setting_key, :setting_value, :updated_by) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)');
                $setting->execute(['setting_key' => 'loan_period_days', 'setting_value' => (string) $loanDays, 'updated_by' => $userId]);
                $setting->execute(['setting_key' => 'max_active_loans', 'setting_value' => (string) $maxLoans, 'updated_by' => $userId]);
                dashboard_log($pdo, $userId, 'Updated store settings', 'settings', null, '');
                $pdo->commit();
                $actionNotice = 'Store settings were saved.';
                $page = 'settings';
            }
        } else {
            $error = 'You do not have permission to perform that action.';
        }
    } catch (PDOException $exception) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        if ($newProfileImagePath !== null) {
            $newPhotoPath = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $newProfileImagePath);
            if (is_file($newPhotoPath) && !unlink($newPhotoPath)) {
                error_log('Book Store could not remove a profile photo after its database update failed.');
            }
        }
        if ($newBookCoverPath !== null) {
            dashboard_delete_uploaded_book_cover($newBookCoverPath);
            $newBookCoverPath = null;
        }
        error_log('Book Store dashboard action failed: ' . $exception->getMessage());
        $error = 'That change could not be saved. Check the submitted information and database setup.';
    }

    if ($error !== '' && $newBookCoverPath !== null) {
        dashboard_delete_uploaded_book_cover($newBookCoverPath);
        $newBookCoverPath = null;
    }

    if ($actionNotice !== '') {
        $_SESSION['dashboard_notice'] = $actionNotice;
        $redirect = 'dashboard.php?page=' . rawurlencode($page);
        if ($query !== '') {
            $redirect .= '&q=' . rawurlencode($query);
        }
        if ($page === 'students') {
            $redirectStudentId = filter_var($_POST['user_id'] ?? $_GET['student'] ?? null, FILTER_VALIDATE_INT);
            if ($redirectStudentId && $redirectStudentId > 0) {
                $redirect .= '&student=' . $redirectStudentId;
            }
        }
        header('Location: ' . $redirect);
        exit;
    }
}

try {
$notificationCountQuery = $pdo->prepare('SELECT COUNT(*) FROM notifications WHERE user_id = :user_id AND is_read = 0');
$notificationCountQuery->execute(['user_id' => $userId]);
$unreadNotifications = (int) $notificationCountQuery->fetchColumn();
$categories = $pdo->query('SELECT id, name FROM categories ORDER BY name')->fetchAll();
$fetchAll = static function (string $sql, array $params = []) use ($pdo): array {
    $statement = $pdo->prepare($sql);
    $statement->execute($params);
    return $statement->fetchAll();
};
$fetchOne = static function (string $sql, array $params = []) use ($pdo): array {
    $statement = $pdo->prepare($sql);
    $statement->execute($params);
    $row = $statement->fetch();
    return $row ?: [];
};
$count = static function (string $sql, array $params = []) use ($pdo): int {
    $statement = $pdo->prepare($sql);
    $statement->execute($params);
    return (int) $statement->fetchColumn();
};

$stats = [];
$recommendations = [];
$recentRecords = [];
$recentReturns = [];
$monthlyStats = [];
$tableRows = [];
$pendingRequestCount = 0;
$autoApprovalEnabled = false;
$reportTotals = [];
$mostBorrowedBooks = [];
$mostActiveStudents = [];
$dailyStats = [];
$inventoryHistory = [];

if ($page === 'dashboard') {
    if ($isAdmin) {
        $stats = [
            ['Registered students', $count("SELECT COUNT(*) FROM users WHERE role = 'student'"), '♙'],
            ['Book titles', $count('SELECT COUNT(*) FROM books WHERE is_active = 1'), '▤'],
            ['Available books', $count('SELECT COALESCE(SUM(available_copies), 0) FROM books WHERE is_active = 1'), '✓'],
            ['Borrowed books', $count('SELECT COUNT(*) FROM borrow_records WHERE returned_at IS NULL'), '↗'],
            ['Pending requests', $count("SELECT COUNT(*) FROM borrow_requests WHERE status = 'pending'"), '◷'],
            ['Overdue books', $count('SELECT COUNT(*) FROM borrow_records WHERE returned_at IS NULL AND due_at < NOW()'), '!'],
        ];
        $recentRecords = $fetchAll('SELECT r.borrowed_at, r.due_at, u.full_name, b.title FROM borrow_records r JOIN users u ON u.id = r.user_id JOIN books b ON b.id = r.book_id ORDER BY r.borrowed_at DESC LIMIT 6');
        $recentReturns = $fetchAll('SELECT r.returned_at, u.full_name, b.title FROM borrow_records r JOIN users u ON u.id = r.user_id JOIN books b ON b.id = r.book_id WHERE r.returned_at IS NOT NULL ORDER BY r.returned_at DESC LIMIT 6');
        $monthlyStats = $fetchAll("SELECT DATE_FORMAT(borrowed_at, '%Y-%m') AS month, COUNT(*) AS total FROM borrow_records WHERE borrowed_at >= DATE_SUB(CURDATE(), INTERVAL 6 MONTH) GROUP BY DATE_FORMAT(borrowed_at, '%Y-%m') ORDER BY month");
    } else {
        $stats = [
            ['Available books', $count('SELECT COALESCE(SUM(available_copies), 0) FROM books WHERE is_active = 1'), '▤'],
            ['Currently borrowed', $count('SELECT COUNT(*) FROM borrow_records WHERE user_id = :user_id AND returned_at IS NULL', ['user_id' => $userId]), '↗'],
            ['Pending requests', $count("SELECT COUNT(*) FROM borrow_requests WHERE user_id = :user_id AND status = 'pending'", ['user_id' => $userId]), '◷'],
            ['Overdue books', $count('SELECT COUNT(*) FROM borrow_records WHERE user_id = :user_id AND returned_at IS NULL AND due_at < NOW()', ['user_id' => $userId]), '!'],
        ];
        $recommendations = $fetchAll('SELECT b.id, b.title, b.author, b.available_copies, c.name AS category, COUNT(r.id) AS borrow_count FROM books b LEFT JOIN categories c ON c.id = b.category_id LEFT JOIN borrow_records r ON r.book_id = b.id WHERE b.is_active = 1 GROUP BY b.id, b.title, b.author, b.available_copies, c.name ORDER BY borrow_count DESC, b.created_at DESC LIMIT 4');
        $recentRecords = $fetchAll('SELECT r.borrowed_at, r.due_at, r.returned_at, b.title FROM borrow_records r JOIN books b ON b.id = r.book_id WHERE r.user_id = :user_id ORDER BY r.borrowed_at DESC LIMIT 5', ['user_id' => $userId]);
    }
}

if (in_array($page, ['catalog', 'search', 'books', 'add-book', 'favorites'], true)) {
    $where = $isAdmin ? '' : ' WHERE b.is_active = 1';
    $params = [];
    if ($page === 'favorites' && !$isAdmin) {
        $where .= ($where === '' ? ' WHERE ' : ' AND ') . 'f.user_id = :favorite_user_id';
        $params['favorite_user_id'] = $userId;
    }
    if ($categoryFilter !== false && $categoryFilter !== null && $categoryFilter > 0) {
        $where .= ($where === '' ? ' WHERE ' : ' AND ') . 'b.category_id = :category_id';
        $params['category_id'] = $categoryFilter;
    }
    if ($query !== '') {
        $where .= ($where === '' ? ' WHERE ' : ' AND ') . '(b.title LIKE :title OR b.author LIKE :author OR b.isbn LIKE :isbn)';
        $term = '%' . $query . '%';
        $params['title'] = $term;
        $params['author'] = $term;
        $params['isbn'] = $term;
    }
    $favoriteJoin = !$isAdmin ? ' LEFT JOIN favorites f ON f.book_id = b.id AND f.user_id = ' . (int) $userId : '';
    $tableRows = $fetchAll('SELECT b.*, c.name AS category' . (!$isAdmin ? ', f.favorite_id' : '') . ' FROM books b LEFT JOIN categories c ON c.id = b.category_id' . $favoriteJoin . $where . ' ORDER BY b.title LIMIT 100', $params);
}
if ($page === 'categories') {
    $tableRows = $fetchAll('SELECT c.id, c.name, c.description, COUNT(b.id) AS book_count FROM categories c LEFT JOIN books b ON b.category_id = c.id AND b.is_active = 1 GROUP BY c.id, c.name, c.description ORDER BY c.name');
}
if ($page === 'requests') {
    if ($isAdmin) {
        $tableRows = $fetchAll('SELECT r.id, r.status, r.requested_at, u.full_name, u.student_id, b.title FROM borrow_requests r JOIN users u ON u.id = r.user_id JOIN books b ON b.id = r.book_id ORDER BY (r.status = \'pending\') DESC, r.requested_at DESC LIMIT 100');
        $pendingRequestCount = $count("SELECT COUNT(*) FROM borrow_requests WHERE status = 'pending'");
        $autoApprovalEnabled = dashboard_setting($pdo, 'auto_approve_requests', 0) === 1;
    } else {
        $tableRows = $fetchAll('SELECT r.id, r.status, r.requested_at, b.title, b.author FROM borrow_requests r JOIN books b ON b.id = r.book_id WHERE r.user_id = :user_id ORDER BY r.requested_at DESC LIMIT 100', ['user_id' => $userId]);
    }
}
if (in_array($page, ['borrowed', 'records', 'returns', 'overdue', 'history'], true)) {
    $conditions = [];
    $params = [];
    if (!$isAdmin) {
        $conditions[] = 'r.user_id = :user_id';
        $params['user_id'] = $userId;
    }
    if ($page === 'borrowed') {
        $conditions[] = 'r.returned_at IS NULL';
    }
    if ($page === 'overdue') {
        $conditions[] = "r.returned_at IS NULL AND COALESCE(rr.scheduled_return_at, r.due_at) < NOW()";
    }
    if ($page === 'history') {
        $conditions[] = 'r.returned_at IS NOT NULL';
    }
    if ($page === 'returns' && $isAdmin) {
        $conditions[] = '(r.return_requested_at IS NOT NULL OR r.returned_at IS NOT NULL)';
    }
    $where = $conditions ? 'WHERE ' . implode(' AND ', $conditions) : '';
    $returnOrder = $page === 'returns' && $isAdmin ? 'COALESCE(r.returned_at, rr.scheduled_return_at, r.due_at) DESC' : ($page === 'overdue' ? 'COALESCE(rr.scheduled_return_at, r.due_at) ASC' : 'r.due_at DESC');
    $tableRows = $fetchAll("SELECT r.id, r.request_id, r.borrowed_at, r.due_at, r.return_requested_at, r.returned_at, rr.scheduled_return_at, rr.return_condition, rr.remarks AS admin_remarks, rr.confirmed_date, confirmer.full_name AS confirmed_by_name, u.id AS student_user_id, u.full_name, u.student_id, b.title, (SELECT MAX(p.ends_at) FROM student_penalties p WHERE p.user_id = u.id AND p.penalty_type = 'borrowing' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS borrowing_penalty_until, (SELECT MAX(p.penalty_id) FROM student_penalties p WHERE p.user_id = u.id AND p.penalty_type = 'borrowing' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS active_borrowing_penalty_id FROM borrow_records r JOIN users u ON u.id = r.user_id JOIN books b ON b.id = r.book_id LEFT JOIN borrowing_records br ON br.legacy_request_id = r.request_id LEFT JOIN return_records rr ON rr.borrowing_id = br.borrowing_id LEFT JOIN users confirmer ON confirmer.id = rr.confirmed_by " . $where . ' ORDER BY ' . $returnOrder . ' LIMIT 100', $params);
}
if ($page === 'students') {
    $tableRows = $fetchAll("SELECT u.id, u.student_id, u.full_name, u.email, u.phone, u.department, u.account_status, u.created_at,
        (SELECT COUNT(*) FROM borrow_records r WHERE r.user_id = u.id AND r.returned_at IS NULL) AS active_loans,
        (SELECT COUNT(*) FROM borrow_records r WHERE r.user_id = u.id AND r.returned_at IS NULL AND r.due_at < NOW()) AS overdue_loans,
        (SELECT MAX(p.ends_at) FROM student_penalties p WHERE p.user_id = u.id AND p.penalty_type = 'borrowing' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS borrowing_penalty_until,
        (SELECT MAX(p.ends_at) FROM student_penalties p WHERE p.user_id = u.id AND p.penalty_type = 'login' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS login_penalty_until
        FROM users u WHERE u.role = 'student' ORDER BY u.full_name LIMIT 100");
    $selectedStudentId = filter_var($_GET['student'] ?? null, FILTER_VALIDATE_INT);
    $selectedStudent = $selectedStudentId && $selectedStudentId > 0
        ? $fetchOne("SELECT id, student_id, full_name, email, phone, department, account_status, created_at,
            (SELECT COUNT(*) FROM borrow_records r WHERE r.user_id = users.id AND r.returned_at IS NULL AND r.due_at < NOW()) AS overdue_loans,
            (SELECT MAX(p.ends_at) FROM student_penalties p WHERE p.user_id = users.id AND p.penalty_type = 'borrowing' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS borrowing_penalty_until,
            (SELECT MAX(p.ends_at) FROM student_penalties p WHERE p.user_id = users.id AND p.penalty_type = 'login' AND p.starts_at <= NOW() AND p.ends_at > NOW() AND p.revoked_at IS NULL) AS login_penalty_until
            FROM users WHERE id = :id AND role = 'student'", ['id' => $selectedStudentId])
        : [];
    $selectedStudentPenalties = $selectedStudent
        ? $fetchAll(
            'SELECT p.penalty_id, p.penalty_type, p.starts_at, p.ends_at, p.reason, p.revoked_at, issuer.full_name AS issued_by_name, revoker.full_name AS revoked_by_name
             FROM student_penalties p
             LEFT JOIN users issuer ON issuer.id = p.issued_by
             LEFT JOIN users revoker ON revoker.id = p.revoked_by
             WHERE p.user_id = :user_id
             ORDER BY p.created_at DESC, p.penalty_id DESC LIMIT 50',
            ['user_id' => (int) $selectedStudent['id']]
        )
        : [];
}
if ($page === 'notifications') {
    $tableRows = $fetchAll('SELECT n.id, n.related_user_id, n.title, n.message, n.notification_type, n.is_read, n.read_at, n.created_at, related_user.student_id AS related_student_id FROM notifications n LEFT JOIN users related_user ON related_user.id = n.related_user_id WHERE n.user_id = :user_id ORDER BY n.created_at DESC LIMIT 100', ['user_id' => $userId]);
    $unreadNotificationCount = count(array_filter($tableRows, static function ($row) {
        return (int) $row['is_read'] === 0;
    }));
}
if ($page === 'profile') {
    $profile = $fetchOne('SELECT full_name, email, student_id, role, phone, department, profile_image, profile_image_name, created_at FROM users WHERE id = :id', ['id' => $userId]);
    [$profilePhoneCountryCode, $profilePhoneNumber] = split_phone_number($profile['phone']);
}
if ($page === 'activity') {
    $tableRows = $fetchAll('SELECT a.action, a.entity_type, a.description, a.ip_address, a.created_at, u.full_name FROM activity_logs a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.created_at DESC LIMIT 100');
}
if ($page === 'inventory') {
    $tableRows = $fetchAll('SELECT b.id, b.title, b.author, b.total_copies, b.available_copies, b.is_active, c.name AS category FROM books b LEFT JOIN categories c ON c.id = b.category_id ORDER BY b.title LIMIT 100');
    $inventoryHistory = $fetchAll('SELECT h.change_type, h.previous_total, h.new_total, h.previous_available, h.new_available, h.details, h.created_at, b.title, u.full_name FROM inventory_history h JOIN books b ON b.id = h.book_id LEFT JOIN users u ON u.id = h.changed_by ORDER BY h.created_at DESC LIMIT 50');
}
if ($page === 'reports') {
    $monthlyStats = $fetchAll("SELECT DATE_FORMAT(borrowed_at, '%Y-%m') AS month, COUNT(*) AS total FROM borrow_records WHERE borrowed_at >= DATE_SUB(CURDATE(), INTERVAL 6 MONTH) GROUP BY DATE_FORMAT(borrowed_at, '%Y-%m') ORDER BY month");
    $reportTotals = [
        ['Registered students', $count("SELECT COUNT(*) FROM users WHERE role = 'student'")],
        ['Book titles', $count('SELECT COUNT(*) FROM books WHERE is_active = 1')],
        ['Available copies', $count('SELECT COALESCE(SUM(available_copies), 0) FROM books WHERE is_active = 1')],
        ['Currently borrowed', $count("SELECT COUNT(*) FROM borrowing_records WHERE status IN ('borrowed', 'return_requested')")],
        ['Overdue', $count("SELECT COUNT(*) FROM borrowing_records WHERE status IN ('borrowed', 'return_requested') AND due_date < NOW()")],
        ['Pending requests', $count("SELECT COUNT(*) FROM borrowing_records WHERE status = 'pending'")],
        ['Returned books', $count("SELECT COUNT(*) FROM borrowing_records WHERE status = 'returned'")],
    ];
    $mostBorrowedBooks = $fetchAll("SELECT b.title, b.author, COUNT(*) AS borrow_count FROM borrowing_records r JOIN books b ON b.id = r.book_id WHERE r.borrowing_date IS NOT NULL GROUP BY b.id, b.title, b.author ORDER BY borrow_count DESC, b.title LIMIT 10");
    $mostActiveStudents = $fetchAll("SELECT u.full_name, u.student_id, COUNT(*) AS borrow_count FROM borrowing_records r JOIN users u ON u.id = r.user_id WHERE r.borrowing_date IS NOT NULL GROUP BY u.id, u.full_name, u.student_id ORDER BY borrow_count DESC, u.full_name LIMIT 10");
    $dailyStats = $fetchAll("SELECT DATE(borrowing_date) AS activity_date, COUNT(*) AS total FROM borrowing_records WHERE borrowing_date >= DATE_SUB(CURDATE(), INTERVAL 30 DAY) GROUP BY DATE(borrowing_date) ORDER BY activity_date DESC LIMIT 30");
    $inventoryHistory = $fetchAll('SELECT h.change_type, h.previous_total, h.new_total, h.previous_available, h.new_available, h.details, h.created_at, b.title, u.full_name FROM inventory_history h JOIN books b ON b.id = h.book_id LEFT JOIN users u ON u.id = h.changed_by ORDER BY h.created_at DESC LIMIT 50');
    dashboard_log($pdo, $userId, 'Viewed reports', 'report', null, 'Opened reports and analytics.');
}
if ($page === 'contact') {
    $contactSettingsStatement = $pdo->prepare("SELECT setting_key, setting_value FROM app_settings WHERE setting_key IN ('contact_email', 'contact_message')");
    $contactSettingsStatement->execute();
    $contactSettings = [];
    foreach ($contactSettingsStatement->fetchAll(PDO::FETCH_ASSOC) as $contactSettingRow) {
        $contactSettings[$contactSettingRow['setting_key']] = $contactSettingRow['setting_value'];
    }
    $contactEmail = $contactSettings['contact_email'] ?? 'kdubookstore@gmail.com';
    $contactMessage = $contactSettings['contact_message'] ?? 'For account, borrowing, return, or catalog assistance, contact the KDU Book Store support team. Include your student ID and a short description of the issue. Do not send your password.';
}
if ($page === 'settings') {
    $settings = [
        'loan_period_days' => dashboard_setting($pdo, 'loan_period_days', 14),
        'max_active_loans' => dashboard_setting($pdo, 'max_active_loans', 5),
    ];
}
} catch (Throwable $exception) {
    error_log('Book Store dashboard data query failed: ' . $exception->getMessage());
    http_response_code(503);
    exit('Dashboard data could not be loaded. The database may be using an older table structure. Back up the database, import the current schema.sql, confirm the database settings in includes/app.php, and try again. See the hosting PHP error log for the exact missing table or column.');
}

$notificationsUrl = 'dashboard.php?page=notifications';
$searchTarget = $isAdmin ? 'books' : 'catalog';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#102744">
    <title><?php echo e($pages[$page]); ?> | KDU Book Store</title>
    <link rel="stylesheet" href="assets/css/site.css?v=20261122">
    <link rel="stylesheet" href="assets/css/dashboard.css?v=20261121-student-session">
    <link rel="icon" type="image/png" href="assets/images/kdu.png">
    <style>
        .profile-photo-field {
            display:flex !important;
            flex-direction:row !important;
            align-items:center !important;
            justify-content:flex-start;
            gap:24px;
            width:100%;
            margin-bottom:20px;
        }
        .profile-photo-delete-form {
            order:0;
            flex:0 0 116px;
            width:116px;
            margin:0;
        }
        .profile-photo-preview {
            display:flex !important;
            align-items:center;
            justify-content:center;
            width:112px !important;
            height:112px !important;
            min-width:112px;
            padding:0 !important;
            overflow:hidden;
            border-radius:50% !important;
        }
        .profile-photo-preview img,
        .profile-photo-preview .avatar {
            display:block;
            width:100% !important;
            height:100% !important;
            border-radius:50% !important;
            object-fit:cover;
        }
        .profile-photo-upload-label {
            order:1;
            display:flex !important;
            flex:1 1 auto;
            flex-direction:column;
            align-items:flex-start;
            justify-content:center;
            min-width:0;
            margin:0;
        }
        .profile-photo-upload-label .profile-photo-file-control {
            display:inline-flex;
            position:relative;
            align-items:center;
            min-height:40px;
            max-width:100%;
            margin-top:6px;
        }
        .profile-photo-upload-label .profile-photo-choose-button {
            display:inline-flex;
            align-items:center;
            justify-content:center;
            min-height:38px;
            max-width:100%;
            padding:0 14px;
            overflow:hidden;
            border:1px solid #cbd5e1;
            border-radius:8px;
            background:#f8fafc;
            color:#1e293b;
            font:inherit;
            text-overflow:ellipsis;
            white-space:nowrap;
            cursor:pointer;
        }
        .profile-photo-upload-label .profile-photo-file-control input[type="file"] {
            position:absolute;
            inset:0;
            width:100%;
            height:100%;
            opacity:0;
            cursor:pointer;
        }
        .profile-photo-upload-label small { display:block; margin-top:6px; }
        @media (max-width:480px) {
            .profile-photo-field { gap:14px; }
            .profile-photo-delete-form { flex-basis:84px; width:84px; }
            .profile-photo-preview { width:80px !important; height:80px !important; min-width:80px; }
            .profile-photo-upload-label { font-size:14px; }
        }

        /* Reliable dashboard navigation on touch screens and desktop */
        .dashboard-topbar { position: relative; z-index: 10002; }
        .sidebar-toggle {
            position: relative;
            z-index: 10004;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 44px;
            min-height: 44px;
            flex: 0 0 44px;
            cursor: pointer;
            touch-action: manipulation;
            -webkit-tap-highlight-color: transparent;
            pointer-events: auto;
        }
        .sidebar-backdrop { display: none; }
        @media (max-width: 700px) {
            .dashboard-sidebar {
                position: fixed !important;
                top: 0 !important;
                bottom: 0 !important;
                left: 0 !important;
                z-index: 10000 !important;
                display: block !important;
                width: min(86vw, 320px) !important;
                max-width: 320px !important;
                height: 100dvh !important;
                max-height: 100dvh !important;
                overflow-y: auto !important;
                overscroll-behavior: contain;
                box-sizing: border-box !important;
                padding-top: max(16px, env(safe-area-inset-top)) !important;
                padding-bottom: max(20px, env(safe-area-inset-bottom)) !important;
                transform: translateX(-110%) !important;
                visibility: hidden !important;
                transition: transform .22s ease, visibility .22s ease !important;
                box-shadow: 8px 0 28px rgba(0,0,0,.22) !important;
            }
            .dashboard-sidebar.is-open {
                transform: translateX(0) !important;
                visibility: visible !important;
            }
            .sidebar-backdrop.is-visible {
                display: block !important;
                position: fixed !important;
                inset: 0 !important;
                z-index: 9999 !important;
                width: 100% !important;
                height: 100% !important;
                border: 0 !important;
                border-radius: 0 !important;
                background: rgba(10, 25, 45, .48) !important;
                cursor: pointer;
                touch-action: manipulation;
            }
            .dashboard-topbar { z-index: 10002 !important; }
            .dashboard-shell { min-width: 0 !important; }
            .dashboard-main { min-width: 0 !important; max-width: 100% !important; }
            body.sidebar-menu-open { overflow: hidden !important; }
        }

        @media (max-width: 700px) {
            .dashboard-sidebar nav {
                display: flex !important;
                flex-direction: column !important;
                width: 100% !important;
                min-height: max-content !important;
                gap: 4px !important;
                padding-bottom: 24px !important;
            }
            .dashboard-sidebar nav a {
                display: flex !important;
                align-items: center !important;
                width: 100% !important;
                min-height: 46px !important;
                flex: 0 0 auto !important;
                box-sizing: border-box !important;
                visibility: visible !important;
                opacity: 1 !important;
            }
        }
        @media (min-width: 701px) {
            .dashboard-sidebar { transition: none; }
            .dashboard-shell.sidebar-collapsed .dashboard-sidebar {
                display: none !important;
            }
            .dashboard-shell.sidebar-collapsed .dashboard-main {
                width: 100% !important;
                max-width: 100% !important;
                grid-column: 1 / -1;
            }
        }
        @media (prefers-reduced-motion: reduce) {
            .dashboard-sidebar { transition: none !important; }
        }

        /* Final mobile navigation overrides */
        .sidebar-toggle {
            color: #0875e1 !important;
            background: #ffffff !important;
            border: 1px solid #cfe2ff !important;
            border-radius: 9px !important;
            font-size: 30px !important;
            line-height: 1 !important;
            box-shadow: 0 1px 5px rgba(0,0,0,.10) !important;
        }
        .sidebar-toggle .hamburger-glyph { color: #0875e1 !important; }
        @media (max-width: 767px) {
            .dashboard-sidebar {
                position: fixed !important;
                inset: 0 auto 0 0 !important;
                width: min(82vw, 310px) !important;
                height: 100vh !important;
                height: 100dvh !important;
                max-height: 100vh !important;
                overflow-x: hidden !important;
                overflow-y: auto !important;
                padding: 18px 12px 28px !important;
                box-sizing: border-box !important;
                z-index: 2147483001 !important;
                background: #fff !important;
                display: block !important;
                transform: translate3d(-105%, 0, 0) !important;
                visibility: hidden !important;
                opacity: 1 !important;
                transition: transform .25s ease, visibility .25s ease !important;
                -webkit-overflow-scrolling: touch;
            }
            .dashboard-sidebar.is-open {
                transform: translate3d(0, 0, 0) !important;
                visibility: visible !important;
            }
            .dashboard-sidebar nav,
            .dashboard-sidebar nav a {
                visibility: visible !important;
                opacity: 1 !important;
            }
            .dashboard-sidebar nav {
                display: flex !important;
                flex-direction: column !important;
                width: 100% !important;
                height: auto !important;
            }
            .dashboard-sidebar nav a {
                display: flex !important;
                width: 100% !important;
                min-height: 48px !important;
                flex: 0 0 auto !important;
                white-space: normal !important;
            }
            .sidebar-backdrop.is-visible {
                display: block !important;
                position: fixed !important;
                inset: 0 !important;
                width: 100vw !important;
                height: 100vh !important;
                height: 100dvh !important;
                z-index: 2147483000 !important;
                background: rgba(0,0,0,.48) !important;
                border: 0 !important;
                padding: 0 !important;
            }
            .dashboard-topbar { position: relative !important; z-index: 2147483002 !important; }
            body.sidebar-menu-open { overflow: hidden !important; touch-action: none; }
        }

        /* KDU themed mobile drawer: render every navigation item clearly */
        @media (max-width: 767px) {
            .dashboard-sidebar {
                background: #102b49 !important;
                color: #ffffff !important;
                width: min(84vw, 330px) !important;
                padding: 22px 14px 30px !important;
                border-right: 1px solid rgba(255,255,255,.16) !important;
                overflow-y: auto !important;
                overflow-x: hidden !important;
                /* Drawer must layer above the topbar/search area when open. */
                z-index: 2147483003 !important;
            }
            .dashboard-sidebar .sidebar-role {
                display: block !important;
                color: #b9d4ee !important;
                font-size: 12px !important;
                font-weight: 800 !important;
                letter-spacing: 1.5px !important;
                padding: 8px 12px 18px !important;
                margin: 0 !important;
            }
            .dashboard-sidebar nav {
                display: flex !important;
                flex-direction: column !important;
                align-items: stretch !important;
                gap: 6px !important;
                width: 100% !important;
                height: auto !important;
                min-height: 0 !important;
                overflow: visible !important;
                padding: 0 0 24px !important;
            }
            .dashboard-sidebar nav a,
            .dashboard-sidebar nav a:link,
            .dashboard-sidebar nav a:visited {
                display: flex !important;
                align-items: center !important;
                justify-content: flex-start !important;
                gap: 13px !important;
                position: relative !important;
                width: 100% !important;
                min-width: 0 !important;
                min-height: 48px !important;
                height: auto !important;
                flex: 0 0 auto !important;
                padding: 11px 13px !important;
                margin: 0 !important;
                box-sizing: border-box !important;
                color: #f5f9ff !important;
                background: transparent !important;
                border: 1px solid transparent !important;
                border-radius: 9px !important;
                text-decoration: none !important;
                font-size: 15px !important;
                line-height: 1.35 !important;
                white-space: normal !important;
                visibility: visible !important;
                opacity: 1 !important;
                transform: none !important;
                clip: auto !important;
                overflow: visible !important;
            }
            .dashboard-sidebar nav a .sidebar-icon {
                display: inline-flex !important;
                align-items: center !important;
                justify-content: center !important;
                flex: 0 0 24px !important;
                width: 24px !important;
                color: #9dccff !important;
                font-size: 19px !important;
            }
            .dashboard-sidebar nav a.active {
                background: #dceeff !important;
                color: #102b49 !important;
                border-color: #b9dcff !important;
                font-weight: 700 !important;
            }
            .dashboard-sidebar nav a.active .sidebar-icon { color: #0875e1 !important; }
            .dashboard-sidebar nav a .sidebar-badge {
                margin-left: auto !important;
                color: #102b49 !important;
                background: #f4c65e !important;
            }
        }

        /* Logout is now inside the navigation drawer to prevent topbar overlap. */
        .sidebar-logout-form { margin: 16px 0 8px; width: 100%; }
        .sidebar-logout-button { width: 100%; min-height: 48px; }
        @media (max-width: 767px) {
            .dashboard-sidebar .sidebar-logout-form { padding: 0 4px; box-sizing: border-box; }
            .dashboard-sidebar .sidebar-logout-button {
                display: flex !important; align-items: center; justify-content: center;
                width: 100% !important; min-height: 48px !important; margin: 0 !important;
                border-radius: 9px !important; font-size: 15px !important;
            }
        }
    </style>
    <script src="assets/js/site.js?v=20261121-student-session" defer></script>
</head>
<body class="dashboard-page">
    <header class="dashboard-topbar<?php echo $isAdmin ? '' : ' student-session-topbar'; ?>">
        <button class="sidebar-toggle" type="button" aria-expanded="true" aria-controls="dashboard-sidebar" aria-label="Toggle dashboard sections" title="View all dashboard sections"><span class="hamburger-glyph" aria-hidden="true">☰</span></button>
        <a class="dashboard-brand" href="dashboard.php" aria-label="KDU Book Store dashboard">
            <img src="assets/images/kdu-logo.png" alt="Kyungdong University">
            <span>BOOK STORE</span>
        </a>
        <form class="dashboard-search" method="get" action="dashboard.php">
            <input type="hidden" name="page" value="<?php echo e($searchTarget); ?>">
            <label class="sr-only" for="dashboard-search">Search books</label>
            <input id="dashboard-search" name="q" type="search" value="<?php echo e($query); ?>" placeholder="Search books, authors or ISBN">
            <button type="submit" aria-label="Search">⌕</button>
        </form>
        <a class="topbar-notifications" href="<?php echo e($notificationsUrl); ?>" aria-label="Notifications">
            <span aria-hidden="true">♢</span>
            <?php if ($unreadNotifications > 0): ?><b><?php echo $unreadNotifications > 99 ? '99+' : $unreadNotifications; ?></b><?php endif; ?>
        </a>
        <a class="topbar-profile" href="dashboard.php?page=profile">
            <?php if (!empty($user['profile_image'])): ?><img class="avatar" src="<?php echo e($user['profile_image']); ?>" alt=""><?php else: ?><span class="avatar"><?php echo e(strtoupper(substr($user['full_name'], 0, 1))); ?></span><?php endif; ?>
            <span><?php echo e($user['full_name']); ?></span>
        </a>
        <?php if (!$isAdmin): ?>
            <div class="student-session-countdown" data-session-countdown data-seconds-remaining="<?php echo max(0, (int) $_SESSION['student_session_expires_at'] - time()); ?>">
                <span>Session ends in</span>
                <time role="timer" aria-live="off">01:00:00</time>
            </div>
        <?php endif; ?>
    </header>

    <button class="sidebar-backdrop" type="button" aria-label="Close navigation" tabindex="-1" hidden></button>

    <div class="dashboard-shell">
        <aside class="dashboard-sidebar" id="dashboard-sidebar" aria-label="<?php echo $isAdmin ? 'Admin' : 'Student'; ?> navigation">
            <div class="sidebar-role"><?php echo $isAdmin ? 'ADMINISTRATION' : 'STUDENT SPACE'; ?></div>
            <nav>
                <?php foreach ($pages as $key => $label): ?>
                    <a class="<?php echo $page === $key ? 'active' : ''; ?>" href="dashboard.php?page=<?php echo rawurlencode($key); ?>">
                        <span class="sidebar-icon" aria-hidden="true"><?php
                            $icons = ['dashboard' => '⌂', 'catalog' => '▤', 'search' => '⌕', 'categories' => '▦', 'borrowed' => '↗', 'requests' => '◷', 'returns' => '↩', 'history' => '◷', 'notifications' => '♢', 'favorites' => '♡', 'profile' => '♙', 'books' => '▤', 'add-book' => '+', 'students' => '♙', 'records' => '▣', 'overdue' => '!', 'inventory' => '▦', 'reports' => '▥', 'activity' => '◷', 'settings' => '⚙', 'backup' => '↓', 'contact' => '✉'];
                            echo e($icons[$key] ?? '•');
                        ?></span>
                        <span><?php echo e($label); ?></span>
                        <?php if ($key === 'notifications' && $unreadNotifications > 0): ?><b class="sidebar-badge"><?php echo $unreadNotifications; ?></b><?php endif; ?>
                    </a>
                <?php endforeach; ?>
            </nav>
            <form class="sidebar-logout-form" method="post" action="logout.php" data-logout-form>
                <?php echo csrf_field(); ?>
                <?php if (!$isAdmin): ?><input type="hidden" name="session_timeout" value="0"><?php endif; ?>
                <button class="logout-button sidebar-logout-button" type="submit">Log out</button>
            </form>
        </aside>

        <main class="dashboard-main">
            <div class="dashboard-heading">
                <div>
                    <p class="dashboard-kicker"><?php echo $isAdmin ? 'KDU BOOK STORE · ADMINISTRATION' : 'KDU BOOK STORE · STUDENT SPACE'; ?></p>
                    <h1><?php echo $page === 'dashboard' ? 'Welcome, ' . e($user['full_name']) : e($pages[$page]); ?></h1>
                    <?php if ($page === 'dashboard'): ?><p><?php echo $isAdmin ? 'Here is the latest overview of your book store.' : 'Here is your book store activity and what is new.'; ?></p><?php endif; ?>
                </div>
                <span class="today-date"><?php echo date('D, M j, Y'); ?></span>
            </div>

            <?php if ($notice !== ''): ?><div class="dashboard-alert success" role="status"><?php echo e($notice); ?></div><?php endif; ?>
            <?php if ($error !== ''): ?><div class="dashboard-alert error" role="alert"><?php echo e($error); ?></div><?php endif; ?>
            <?php if (!$isAdmin && $borrowPenaltyUntil !== null): ?><div class="dashboard-alert error" role="status">Your borrowing privileges are suspended until <?php echo e(date('M j, Y g:i a', strtotime($borrowPenaltyUntil))); ?>. You can still return books already borrowed.</div><?php endif; ?>

            <?php if ($page === 'dashboard'): ?>
                <section class="stat-grid <?php echo $isAdmin ? 'admin-stats' : ''; ?>" aria-label="Dashboard summary">
                    <?php foreach ($stats as [$label, $value, $icon]): ?>
                        <article class="stat-card">
                            <span class="stat-icon"><?php echo e($icon); ?></span>
                            <span class="stat-label"><?php echo e($label); ?></span>
                            <strong><?php echo number_format((int) $value); ?></strong>
                        </article>
                    <?php endforeach; ?>
                </section>

                <?php if ($isAdmin): ?>
                    <div class="dashboard-grid">
                        <section class="panel panel-wide">
                            <div class="panel-heading"><div><h2>Recent borrowing activity</h2><p>Latest approved book loans</p></div><a href="dashboard.php?page=records">All records →</a></div>
                            <?php if (!$recentRecords): ?><p class="empty-state">No borrowing activity yet.</p><?php else: ?>
                                <div class="table-wrap"><table><thead><tr><th>Student</th><th>Book</th><th>Borrowed</th><th>Due</th></tr></thead><tbody>
                                <?php foreach ($recentRecords as $row): ?><tr><td><?php echo e($row['full_name']); ?></td><td><?php echo e($row['title']); ?></td><td><?php echo e(date('M j, Y', strtotime($row['borrowed_at']))); ?></td><td><?php echo e(date('M j, Y', strtotime($row['due_at']))); ?></td></tr><?php endforeach; ?>
                                </tbody></table></div>
                            <?php endif; ?>
                        </section>
                        <section class="panel">
                            <div class="panel-heading"><div><h2>Recent returns</h2><p>Recently returned books</p></div><a href="dashboard.php?page=returns">View →</a></div>
                            <?php if (!$recentReturns): ?><p class="empty-state">No returns recorded yet.</p><?php else: ?>
                                <ul class="activity-list"><?php foreach ($recentReturns as $row): ?><li><span class="activity-mark">↩</span><div><strong><?php echo e($row['title']); ?></strong><small><?php echo e($row['full_name']); ?> · <?php echo e(date('M j', strtotime($row['returned_at']))); ?></small></div></li><?php endforeach; ?></ul>
                            <?php endif; ?>
                        </section>
                        <section class="panel">
                            <div class="panel-heading"><div><h2>Borrowing by month</h2><p>Last six months</p></div><a href="dashboard.php?page=reports">Reports →</a></div>
                            <?php if (!$monthlyStats): ?><p class="empty-state">No borrowing data yet.</p><?php else: ?><div class="chart-bars"><?php $maxMonthly = max(array_map(static function ($row) { return (int) $row['total']; }, $monthlyStats)); foreach ($monthlyStats as $month): ?><div class="chart-column"><span><?php echo (int) $month['total']; ?></span><div style="height: <?php echo max(4, (int) round(((int) $month['total'] / max(1, $maxMonthly)) * 100)); ?>%"></div><small><?php echo e(date('M', strtotime($month['month'] . '-01'))); ?></small></div><?php endforeach; ?></div><?php endif; ?>
                        </section>
                    </div>
                <?php else: ?>
                    <div class="dashboard-grid">
                        <section class="panel panel-wide browse-books-panel">
                            <div class="panel-heading"><div><h2>Browse the book collection</h2><p>Search available titles by book, author, or ISBN.</p></div></div>
                            <a class="primary-button browse-books-link" href="dashboard.php?page=catalog">Browse books <span aria-hidden="true">→</span></a>
                        </section>
                        <section class="panel">
                            <div class="panel-heading"><div><h2>Recommended for you</h2><p>Popular in the collection</p></div></div>
                            <?php if (!$recommendations): ?><p class="empty-state">Recommendations will appear as the catalog grows.</p><?php else: ?><ul class="activity-list"><?php foreach ($recommendations as $book): ?><li><span class="activity-mark">▤</span><div><strong><?php echo e($book['title']); ?></strong><small><?php echo e($book['author']); ?></small></div><a href="dashboard.php?page=catalog&q=<?php echo rawurlencode($book['title']); ?>" aria-label="Find <?php echo e($book['title']); ?>">→</a></li><?php endforeach; ?></ul><?php endif; ?>
                        </section>
                        <section class="panel">
                            <div class="panel-heading"><div><h2>Recent borrowing activity</h2><p>Your latest loans</p></div><a href="dashboard.php?page=history">History →</a></div>
                            <?php if (!$recentRecords): ?><p class="empty-state">Your borrowing activity will appear here.</p><?php else: ?><ul class="activity-list"><?php foreach ($recentRecords as $row): ?><li><span class="activity-mark"><?php echo $row['returned_at'] ? '✓' : '↗'; ?></span><div><strong><?php echo e($row['title']); ?></strong><small><?php echo e(date('M j, Y', strtotime($row['borrowed_at']))); ?> · due <?php echo e(date('M j', strtotime($row['due_at']))); ?></small></div></li><?php endforeach; ?></ul><?php endif; ?>
                        </section>
                    </div>
                <?php endif; ?>
            <?php elseif (in_array($page, ['catalog', 'search', 'books', 'add-book', 'favorites'], true)): ?>
                <?php if ($isAdmin && in_array($page, ['add-book', 'books'], true)): ?>
                    <section class="panel form-panel">
                        <div class="panel-heading"><div><h2>Add a book</h2><p>Add a title to the searchable collection.</p></div></div>
                        <form class="dashboard-form grid-form" method="post" enctype="multipart/form-data">
                            <?php echo csrf_field(); ?><input type="hidden" name="action" value="add_book">
                            <label>Title<input name="title" maxlength="240" required></label>
                            <label>Author<input name="author" maxlength="180" required></label>
                            <label>ISBN<input name="isbn" maxlength="32"></label>
                            <label>Publisher<input name="publisher" maxlength="180"></label>
                            <label>Category<select name="category_id"><option value="">Uncategorized</option><?php foreach ($categories as $category): ?><option value="<?php echo (int) $category['id']; ?>"><?php echo e($category['name']); ?></option><?php endforeach; ?></select></label>
                            <label>Department<input name="department" maxlength="120"></label>
                            <label>Publication year<input name="publication_year" type="number" min="1450" max="<?php echo (int) date('Y'); ?>"></label>
                            <label class="inventory-quantity-field">Available copies<input name="available_copies" type="number" min="0" max="100000" value="1" required><small>Total stock starts at this available quantity.</small></label>
                            <label class="full-field">Book cover image<input name="cover_image" type="file" accept="image/jpeg,image/png,image/webp"><small>JPG, PNG or WebP. Maximum file size: 10 MB.</small></label>
                            <label class="full-field">Description<textarea name="description" rows="2"></textarea></label>
                            <div class="full-field"><button class="primary-button" type="submit">Add book</button></div>
                        </form>
                    </section>
                <?php endif; ?>
                <section class="panel">
                    <div class="panel-heading"><div><h2><?php echo $page === 'favorites' ? 'Your favorite books' : ($isAdmin ? 'Book inventory' : 'Available books'); ?></h2><p><?php echo $query !== '' ? 'Search results for “' . e($query) . '”' : 'Search by title, author or ISBN.'; ?></p></div></div>
                    <?php if (!$tableRows): ?><p class="empty-state">No books found.</p><?php else: ?><div class="book-grid"><?php foreach ($tableRows as $book): ?><article class="book-card">
                        <?php if ($book['category']): ?><span class="book-category"><?php echo e($book['category']); ?></span><?php endif; ?>
                        <?php if (!empty($book['cover_image'])): ?><img class="book-cover" src="<?php echo e($book['cover_image']); ?>" alt="Cover of <?php echo e($book['title']); ?>" loading="lazy"><?php endif; ?>
                        <h3><?php echo e($book['title']); ?></h3><p><?php echo e($book['author']); ?></p>
                        <?php if (!empty($book['isbn'])): ?><small>ISBN <?php echo e($book['isbn']); ?></small><?php endif; ?>
                        <?php if (!empty($book['publisher'])): ?><small><?php echo e($book['publisher']); ?><?php echo $book['publication_year'] ? ' · ' . (int) $book['publication_year'] : ''; ?></small><?php endif; ?>
                        <?php if (!empty($book['description'])): ?><p class="book-description"><?php echo e($book['description']); ?></p><?php endif; ?>
                        <?php if (!empty($book['availability'])): ?><small><?php echo e($book['availability']); ?></small><?php endif; ?>
                        <?php if ($book['price'] !== null): ?><small>Price: <?php echo e(number_format((float) $book['price'], 2)); ?></small><?php endif; ?>
                        <?php if (!empty($book['license'])): ?><small>License: <?php echo e($book['license']); ?></small><?php endif; ?>
                        <?php if (!empty($book['book_information_url']) || !empty($book['reading_url']) || !empty($book['pdf_download_url'])): ?><div class="book-resource-links"><?php if (!empty($book['book_information_url'])): ?><a href="<?php echo e($book['book_information_url']); ?>" target="_blank" rel="noopener noreferrer">Book information</a><?php endif; ?><?php if (!empty($book['reading_url'])): ?><a href="<?php echo e($book['reading_url']); ?>" target="_blank" rel="noopener noreferrer">Read / preview</a><?php endif; ?><?php if (!empty($book['pdf_download_url'])): ?><a href="<?php echo e($book['pdf_download_url']); ?>" target="_blank" rel="noopener noreferrer">Free legal PDF</a><?php endif; ?></div><?php endif; ?>
                        <small><?php echo (int) $book['available_copies']; ?> of <?php echo (int) $book['total_copies']; ?> copies available</small>
                        <?php if ($isAdmin): ?>
                            <form method="post" enctype="multipart/form-data" class="inline-book-form">
                                <?php echo csrf_field(); ?><input type="hidden" name="action" value="update_book"><input type="hidden" name="book_id" value="<?php echo (int) $book['id']; ?>">
                                <input name="title" aria-label="Title" value="<?php echo e($book['title']); ?>" required><input name="author" aria-label="Author" value="<?php echo e($book['author']); ?>" required>
                                <input name="isbn" aria-label="ISBN" value="<?php echo e($book['isbn'] ?? ''); ?>">
                                <input name="publisher" aria-label="Publisher" value="<?php echo e($book['publisher']); ?>">
                                <select name="category_id" aria-label="Category"><option value="">Uncategorized</option><?php foreach ($categories as $category): ?><option value="<?php echo (int) $category['id']; ?>" <?php echo (int) $book['category_id'] === (int) $category['id'] ? 'selected' : ''; ?>><?php echo e($category['name']); ?></option><?php endforeach; ?></select>
                                <input name="department" aria-label="Department" value="<?php echo e($book['department']); ?>">
                                <input name="publication_year" type="number" min="1450" max="<?php echo (int) date('Y'); ?>" aria-label="Publication year" value="<?php echo e((string) ($book['publication_year'] ?? '')); ?>">
                                <label class="cover-upload-field">Replace cover image<input name="cover_image" type="file" accept="image/jpeg,image/png,image/webp"><small>JPG, PNG or WebP · 10 MB max. Leave empty to keep the current cover.</small></label>
                                <label class="inventory-quantity-field">Available copies<input name="available_copies" type="number" min="0" max="100000" value="<?php echo (int) $book['available_copies']; ?>" aria-label="Available copies" required><small>Total stock recalculates to include active loans.</small></label>
                                <textarea name="description" aria-label="Description" rows="2"><?php echo e($book['description']); ?></textarea>
                                <label class="check-label"><input type="checkbox" name="is_active" <?php echo (int) $book['is_active'] === 1 ? 'checked' : ''; ?>> Active</label>
                                <button class="small-button" type="submit">Save changes</button>
                            </form>
                            <?php if ((int) $book['is_active'] === 1): ?>
                                <form method="post" class="delete-book-form" onsubmit="return confirm('Remove this book from the student catalog? Borrowing history will be kept.');">
                                    <?php echo csrf_field(); ?><input type="hidden" name="action" value="delete_book"><input type="hidden" name="book_id" value="<?php echo (int) $book['id']; ?>">
                                    <button class="danger-button" type="submit">Remove from catalog</button>
                                </form>
                            <?php else: ?>
                                <span class="status status-cancelled">Removed from catalog</span>
                            <?php endif; ?>
                        <?php else: ?>
                            <form method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="request_book"><input type="hidden" name="book_id" value="<?php echo (int) $book['id']; ?>"><button class="small-button" type="submit" <?php echo (int) $book['available_copies'] < 1 || $borrowPenaltyUntil !== null ? 'disabled' : ''; ?>>Request book</button></form>
                            <form method="post" class="favorite-form"><?php echo csrf_field(); ?><input type="hidden" name="action" value="toggle_favorite"><input type="hidden" name="book_id" value="<?php echo (int) $book['id']; ?>"><input type="hidden" name="return_page" value="<?php echo $page === 'favorites' ? 'favorites' : 'catalog'; ?>"><button class="quiet-button" type="submit"><?php echo !empty($book['favorite_id']) ? 'Remove favorite' : 'Add favorite'; ?></button></form>
                        <?php endif; ?>
                    </article><?php endforeach; ?></div><?php endif; ?>
                </section>
            <?php elseif ($page === 'categories'): ?>
                <?php if ($isAdmin): ?><section class="panel form-panel"><div class="panel-heading"><div><h2>Add category</h2><p>Organize titles for the catalog.</p></div></div><form class="dashboard-form grid-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="add_category"><label>Category name<input name="name" maxlength="120" required></label><label>Description<input name="description" maxlength="500"></label><div><button class="primary-button" type="submit">Add category</button></div></form></section><?php endif; ?>
                <section class="panel"><div class="panel-heading"><div><h2>Book categories</h2><p>Browse the collection by subject.</p></div></div><?php if (!$tableRows): ?><p class="empty-state">Categories will appear when books are added.</p><?php else: ?><div class="category-grid"><?php foreach ($tableRows as $category): ?>
                    <?php if ($isAdmin): ?>
                        <article class="category-card"><strong><?php echo e($category['name']); ?></strong><span><?php echo (int) $category['book_count']; ?> books</span><form class="category-edit-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="update_category"><input type="hidden" name="category_id" value="<?php echo (int) $category['id']; ?>"><input name="name" maxlength="120" value="<?php echo e($category['name']); ?>" aria-label="Category name" required><input name="description" maxlength="500" value="<?php echo e($category['description']); ?>" aria-label="Category description"><button class="small-button" type="submit">Save category</button></form><form method="post" onsubmit="return confirm('Delete this category? Books will remain in the catalog without a category.');"><?php echo csrf_field(); ?><input type="hidden" name="action" value="delete_category"><input type="hidden" name="category_id" value="<?php echo (int) $category['id']; ?>"><button class="quiet-button danger-button" type="submit">Delete category</button></form></article>
                    <?php else: ?>
                        <a href="dashboard.php?page=catalog&amp;category=<?php echo (int) $category['id']; ?>" class="category-card"><strong><?php echo e($category['name']); ?></strong><span><?php echo (int) $category['book_count']; ?> books</span></a>
                    <?php endif; ?>
                <?php endforeach; ?></div><?php endif; ?></section>
            <?php elseif ($page === 'requests'): ?>
                <section class="panel"><div class="panel-heading request-panel-heading"><div><h2><?php echo $isAdmin ? 'Student borrowing requests' : 'Your borrowing requests'; ?></h2><p><?php echo $isAdmin ? 'Review and process pending requests.' : 'Track requests and cancel pending ones.'; ?></p></div>
                    <?php if ($isAdmin): ?><div class="request-approval-controls">
                        <form class="auto-approval-control" method="post" onsubmit="return confirm('Change automatic approval for new requests? Existing pending requests will not be changed.');">
                            <?php echo csrf_field(); ?><input type="hidden" name="action" value="toggle_auto_approval">
                            <span class="auto-approval-title">Auto-approve new requests</span>
                            <button class="approval-switch <?php echo $autoApprovalEnabled ? 'is-enabled' : 'is-disabled'; ?>" type="submit" name="enabled" value="<?php echo $autoApprovalEnabled ? '0' : '1'; ?>" role="switch" aria-checked="<?php echo $autoApprovalEnabled ? 'true' : 'false'; ?>" aria-label="Automatic approval is <?php echo $autoApprovalEnabled ? 'on' : 'off'; ?>. Switch to turn it <?php echo $autoApprovalEnabled ? 'off' : 'on'; ?>.">
                                <span class="approval-switch-knob" aria-hidden="true"></span><span class="approval-switch-state"><?php echo $autoApprovalEnabled ? 'ON' : 'OFF'; ?></span>
                            </button>
                            <small>Existing pending requests are unchanged.</small>
                        </form>
                        <?php if ($pendingRequestCount > 0): ?><form class="bulk-approval-controls" method="post" onsubmit="return confirm('Approve all eligible pending borrowing requests? Requests with unavailable books, active suspensions or loan-limit conflicts will remain pending.');"><?php echo csrf_field(); ?><input type="hidden" name="action" value="approve_all_eligible_requests"><button class="primary-button" type="submit">Approve eligible (<?php echo $pendingRequestCount; ?>)</button><small>Ineligible requests stay pending.</small></form><?php endif; ?>
                    </div><?php endif; ?>
                </div>
                    <?php if (!$tableRows): ?><p class="empty-state">No borrowing requests yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><?php if ($isAdmin): ?><th>Student</th><?php endif; ?><th>Book</th><th>Requested</th><th>Status</th><th>Action</th></tr></thead><tbody><?php foreach ($tableRows as $row): ?><tr><?php if ($isAdmin): ?><td><?php echo e($row['full_name']); ?><small class="table-sub"><?php echo e($row['student_id']); ?></small></td><?php endif; ?><td><?php echo e($row['title']); ?></td><td><?php echo e(date('M j, Y', strtotime($row['requested_at']))); ?></td><td><span class="status status-<?php echo e($row['status']); ?>"><?php echo e(ucfirst($row['status'])); ?></span></td><td>                    <?php if ($isAdmin && $row['status'] === 'pending'): ?><form method="post" class="table-actions"><?php echo csrf_field(); ?><input type="hidden" name="request_id" value="<?php echo (int) $row['id']; ?>"><button class="small-button" name="action" value="approve_request">Approve</button><button class="quiet-button" name="action" value="reject_request">Decline</button></form><?php elseif (!$isAdmin && $row['status'] === 'pending'): ?><form method="post"><?php echo csrf_field(); ?><input type="hidden" name="request_id" value="<?php echo (int) $row['id']; ?>"><button class="quiet-button" name="action" value="cancel_request">Cancel</button></form><?php else: ?>—<?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
                </section>
            <?php elseif (in_array($page, ['borrowed', 'records', 'returns', 'overdue', 'history'], true)): ?>
                <section class="panel"><div class="panel-heading"><div><h2><?php echo e($pages[$page]); ?></h2><p><?php echo $page === 'returns' ? ($isAdmin ? 'Review return requests, confirm returns, and read your remarks in the history.' : 'Your return requests, confirmed returns and administrator remarks appear here.') : ($page === 'overdue' ? 'Books past their due date and administrator penalty controls.' : 'Book loans and due dates from the MySQL records.'); ?></p></div></div>
                    <?php if (!$tableRows): ?><p class="empty-state">No records to show.</p><?php else: ?>
                        <div class="table-wrap"><table>
                            <thead><tr><?php if ($isAdmin): ?><th>Student</th><?php endif; ?><th>Book</th><th>Borrowed</th><th>Due</th><?php if ($page === 'returns'): ?><th>Scheduled return</th><th>Returned at</th><th>Admin remarks</th><?php endif; ?><th>Status</th><?php if ($page === 'returns' || ($page === 'overdue' && $isAdmin)): ?><th>Action</th><?php endif; ?></tr></thead>
                            <tbody><?php foreach ($tableRows as $row): ?><tr>
                                <?php if ($isAdmin): ?><td><a href="dashboard.php?page=students&amp;student=<?php echo (int) $row['student_user_id']; ?>"><?php echo e($row['full_name']); ?></a><small class="table-sub">ID <?php echo e($row['student_id']); ?></small></td><?php endif; ?>
                                <td><?php echo e($row['title']); ?></td>
                                <td><?php echo e(date('M j, Y', strtotime($row['borrowed_at']))); ?></td>
                                <td><?php echo e(date('M j, Y', strtotime($row['due_at']))); ?></td>
                                <?php if ($page === 'returns'): ?><td><?php echo $row['scheduled_return_at'] ? e(date('M j, Y g:i a', strtotime($row['scheduled_return_at']))) : '—'; ?></td><td><?php echo $row['returned_at'] ? e(date('M j, Y g:i a', strtotime($row['returned_at']))) : '—'; ?></td><td><?php if (!empty($row['admin_remarks']) || !empty($row['return_condition'])): ?><strong><?php echo e(ucfirst((string) ($row['return_condition'] ?? ''))); ?></strong><?php echo !empty($row['admin_remarks']) ? '<br>' . e($row['admin_remarks']) : ''; ?><?php if (!empty($row['confirmed_by_name'])): ?><small class="table-sub">By <?php echo e($row['confirmed_by_name']); ?></small><?php endif; ?><?php else: ?>Awaiting admin review<?php endif; ?></td><?php endif; ?>
                                <td><?php if ($row['returned_at']): ?><span class="status status-returned">Returned</span><?php elseif ($row['return_requested_at']): ?><span class="status status-pending">Return requested</span><?php elseif (strtotime($row['scheduled_return_at'] ?: $row['due_at']) < time()): ?><span class="status status-overdue">Overdue</span><?php else: ?><span class="status status-approved">Borrowed</span><?php endif; ?></td>
                                <?php if ($page === 'returns' || ($page === 'overdue' && $isAdmin)): ?>
                                    <td>
                                        <?php if ($page === 'overdue' && $isAdmin): ?>
                                            <a class="quiet-button" href="dashboard.php?page=students&amp;student=<?php echo (int) $row['student_user_id']; ?>">Student details</a>
                                            <?php if (empty($row['borrowing_penalty_until'])): ?><form class="overdue-penalty-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="apply_student_penalty"><input type="hidden" name="user_id" value="<?php echo (int) $row['student_user_id']; ?>"><input type="hidden" name="return_page" value="overdue"><label class="penalty-duration-label">Suspension <select name="duration_days" aria-label="Borrowing suspension duration"><option value="1">1 day</option><option value="3">3 days</option><option value="7" selected>7 days</option><option value="14">14 days</option></select></label><input type="hidden" name="penalty_type" value="borrowing"><input name="reason" maxlength="500" required placeholder="Penalty reason"><button class="small-button" type="submit">Suspend borrowing (7 days)</button></form><?php else: ?><span class="status status-overdue">Suspended until <?php echo e(date('M j, Y', strtotime($row['borrowing_penalty_until']))); ?></span><form method="post" class="table-actions" onsubmit="return confirm('Lift this borrowing suspension now?');"><?php echo csrf_field(); ?><input type="hidden" name="action" value="revoke_student_penalty"><input type="hidden" name="penalty_id" value="<?php echo (int) $row['active_borrowing_penalty_id']; ?>"><input type="hidden" name="user_id" value="<?php echo (int) $row['student_user_id']; ?>"><input type="hidden" name="return_page" value="overdue"><button class="quiet-button" type="submit">Lift suspension</button></form><?php endif; ?>
                                        <?php elseif ($isAdmin && $page === 'returns' && !$row['returned_at']): ?>
                                            <form class="return-confirm-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="record_id" value="<?php echo (int) $row['id']; ?>"><select name="return_condition" aria-label="Return condition" required><option value="good">Good</option><option value="damaged">Damaged</option><option value="other">Other</option></select><input name="remarks" maxlength="1000" aria-label="Return remarks" placeholder="Admin remarks (optional)"><button class="small-button" name="action" value="complete_return">Confirm return</button></form>
                                        <?php elseif ($isAdmin): ?>
                                            <span class="status status-returned">Recorded</span>
                                        <?php elseif ($row['returned_at']): ?>
                                            <span class="status status-returned">Return confirmed</span>
                                        <?php elseif (!$row['return_requested_at']): ?>
                                            <form class="return-request-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="record_id" value="<?php echo (int) $row['id']; ?>"><label>Choose return date and time<input name="scheduled_return_at" type="datetime-local" min="<?php echo e(date('Y-m-d\TH:i')); ?>" max="<?php echo e(date('Y-m-d\TH:i', strtotime('+30 days'))); ?>" required></label><button class="small-button" name="action" value="request_return">Send return request</button></form>
                                        <?php else: ?><span class="status status-pending">Awaiting confirmation</span><?php endif; ?>
                                    </td>
                                <?php endif; ?>
                            </tr><?php endforeach; ?></tbody>
                        </table></div>
                    <?php endif; ?>
                </section>
            <?php elseif ($page === 'students'): ?>
                <?php if ($selectedStudent): ?>
                    <section class="panel student-detail-panel"><div class="panel-heading"><div><h2>Student details</h2><p>Account information for the selected student.</p></div><a href="dashboard.php?page=students">All students →</a></div>
                        <dl class="student-details">
                            <div><dt>Name</dt><dd><?php echo e($selectedStudent['full_name']); ?></dd></div>
                            <div><dt>Student ID</dt><dd><?php echo e($selectedStudent['student_id']); ?></dd></div>
                            <div><dt>Email</dt><dd><?php echo e($selectedStudent['email']); ?></dd></div>
                            <div><dt>Phone</dt><dd><?php echo e($selectedStudent['phone'] ?: 'Not provided'); ?></dd></div>
                            <div><dt>Department</dt><dd><?php echo e($selectedStudent['department'] ?: 'Not provided'); ?></dd></div>
                            <div><dt>Account status</dt><dd><?php echo e(ucfirst($selectedStudent['account_status'])); ?></dd></div>
                            <div><dt>Overdue books</dt><dd><?php echo (int) $selectedStudent['overdue_loans']; ?></dd></div>
                            <div><dt>Borrowing suspension</dt><dd><?php echo $selectedStudent['borrowing_penalty_until'] ? 'Until ' . e(date('M j, Y g:i a', strtotime($selectedStudent['borrowing_penalty_until']))) : 'None active'; ?></dd></div>
                            <div><dt>Login suspension</dt><dd><?php echo $selectedStudent['login_penalty_until'] ? 'Until ' . e(date('M j, Y g:i a', strtotime($selectedStudent['login_penalty_until']))) : 'None active'; ?></dd></div>
                            <div><dt>Joined</dt><dd><?php echo e(date('M j, Y', strtotime($selectedStudent['created_at']))); ?></dd></div>
                        </dl>
                    </section>
                    <?php if ((int) $selectedStudent['overdue_loans'] > 0): ?>
                        <section class="panel penalty-panel">
                            <div class="panel-heading"><div><h2>Apply an overdue penalty</h2><p>Penalties are applied manually by an administrator and expire automatically.</p></div></div>
                            <p class="penalty-note">A borrowing suspension blocks new requests and approvals. A login suspension blocks sign-in for exactly 7 days. Student IDs remain attached to their existing account and cannot be registered again.</p>
                            <form class="dashboard-form grid-form" method="post">
                                <?php echo csrf_field(); ?>
                                <input type="hidden" name="action" value="apply_student_penalty">
                                <input type="hidden" name="user_id" value="<?php echo (int) $selectedStudent['id']; ?>">
                                <label>Penalty type
                                    <select name="penalty_type" required>
                                        <option value="borrowing">Borrowing suspension (overdue books)</option>
                                        <option value="login">Block login for 7 days</option>
                                    </select>
                                </label>
                                <label>Borrowing suspension duration (days)
                                    <input name="duration_days" type="number" min="1" max="36500" value="7" required>
                                    <small>Default is 7 days. This blocks new book borrowing until the suspension expires or is lifted.</small>
                                </label>
                                <label class="full-field">Reason
                                    <textarea name="reason" rows="2" maxlength="500" required placeholder="Explain the overdue-book penalty"></textarea>
                                </label>
                                <div class="full-field"><button class="primary-button" type="submit">Apply penalty</button></div>
                            </form>
                        </section>
                    <?php endif; ?>
                    <section class="panel">
                        <div class="panel-heading"><div><h2>Penalty history</h2><p>Current, scheduled, expired, and lifted penalties.</p></div></div>
                        <?php if (!$selectedStudentPenalties): ?><p class="empty-state">No penalties have been recorded.</p><?php else: ?>
                            <div class="table-wrap"><table><thead><tr><th>Type</th><th>Starts</th><th>Ends</th><th>Reason</th><th>Applied by</th><th>Status</th><th>Action</th></tr></thead><tbody>
                                <?php foreach ($selectedStudentPenalties as $penalty):
                                    $penaltyStart = strtotime($penalty['starts_at']);
                                    $penaltyEnd = strtotime($penalty['ends_at']);
                                    $penaltyActive = !$penalty['revoked_at'] && $penaltyStart <= time() && $penaltyEnd > time();
                                    $penaltyScheduled = !$penalty['revoked_at'] && $penaltyStart > time() && $penaltyEnd > time();
                                    $penaltyStatus = $penalty['revoked_at'] ? 'Lifted' : ($penaltyActive ? 'Active' : ($penaltyScheduled ? 'Scheduled' : 'Expired'));
                                ?>
                                    <tr>
                                        <td><?php echo $penalty['penalty_type'] === 'login' ? '7-day login ban' : 'Borrowing suspension'; ?></td>
                                        <td><?php echo e(date('M j, Y g:i a', $penaltyStart)); ?></td>
                                        <td><?php echo e(date('M j, Y g:i a', $penaltyEnd)); ?></td>
                                        <td><?php echo e($penalty['reason']); ?></td>
                                        <td><?php echo e($penalty['issued_by_name'] ?? 'Administrator removed'); ?></td>
                                        <td><span class="status status-<?php echo strtolower($penaltyStatus); ?>"><?php echo e($penaltyStatus); ?></span></td>
                                        <td>
                                            <?php if (!$penalty['revoked_at'] && $penaltyEnd > time()): ?>
                                                <form method="post" class="table-actions" onsubmit="return confirm('Lift this penalty now?');">
                                                    <?php echo csrf_field(); ?><input type="hidden" name="action" value="revoke_student_penalty"><input type="hidden" name="penalty_id" value="<?php echo (int) $penalty['penalty_id']; ?>"><input type="hidden" name="user_id" value="<?php echo (int) $selectedStudent['id']; ?>"><button class="quiet-button" type="submit">Lift penalty</button>
                                                </form>
                                            <?php else: ?>—<?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody></table></div>
                        <?php endif; ?>
                    </section>
                <?php elseif (isset($_GET['student'])): ?>
                    <div class="dashboard-alert error" role="alert">That student account could not be found.</div>
                <?php endif; ?>
                <section class="panel"><div class="panel-heading"><div><h2>Registered students</h2><p>Student accounts, overdue books, and current borrowing restrictions.</p></div></div><?php if (!$tableRows): ?><p class="empty-state">No student accounts found.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>Student</th><th>Student ID</th><th>Email</th><th>Department</th><th>Phone</th><th>Status</th><th>Active loans</th><th>Overdue</th><th>Joined</th><th>Action</th></tr></thead><tbody><?php foreach ($tableRows as $row): ?><tr><td><a href="dashboard.php?page=students&amp;student=<?php echo (int) $row['id']; ?>"><?php echo e($row['full_name']); ?></a></td><td><?php echo e($row['student_id']); ?></td><td><?php echo e($row['email']); ?></td><td><?php echo e($row['department'] ?: '—'); ?></td><td><?php echo e($row['phone'] ?: '—'); ?></td><td><?php echo e(ucfirst($row['account_status'])); ?></td><td><?php echo (int) $row['active_loans']; ?></td><td><?php echo (int) $row['overdue_loans']; ?></td><td><?php echo e(date('M j, Y', strtotime($row['created_at']))); ?></td><td><form method="post" class="table-actions"><?php echo csrf_field(); ?><input type="hidden" name="action" value="set_student_status"><input type="hidden" name="user_id" value="<?php echo (int) $row['id']; ?>"><input type="hidden" name="account_status" value="<?php echo $row['account_status'] === 'active' ? 'suspended' : 'active'; ?>"><button class="quiet-button" type="submit"><?php echo $row['account_status'] === 'active' ? 'Suspend' : 'Reactivate'; ?></button></form></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
            <?php elseif ($page === 'notifications'): ?>
                <section class="panel"><div class="panel-heading"><div><h2>Your notifications</h2><p>Updates about requests and returns.</p></div><?php if (!empty($unreadNotificationCount)): ?><form method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="mark_all_notifications_read"><button class="quiet-button" type="submit">Mark all as read</button></form><?php endif; ?></div><?php if (!$tableRows): ?><p class="empty-state">You have no notifications.</p><?php else: ?><ul class="notification-list"><?php foreach ($tableRows as $row): ?><li class="<?php echo (int) $row['is_read'] === 1 ? 'is-read' : ''; ?>"><div><strong><?php echo e($row['title']); ?></strong><p><?php echo e($row['message']); ?></p><small><?php echo e(ucfirst($row['notification_type'])); ?> · <?php echo e(date('M j, Y g:i a', strtotime($row['created_at']))); ?></small><?php if ($isAdmin && $row['related_user_id'] !== null && $row['related_student_id'] !== null): ?><a class="notification-student-link" href="dashboard.php?page=students&amp;student=<?php echo (int) $row['related_user_id']; ?>">View student <?php echo e($row['related_student_id']); ?> details</a><?php endif; ?></div><form method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="toggle_notification"><input type="hidden" name="notification_id" value="<?php echo (int) $row['id']; ?>"><input type="hidden" name="is_read" value="<?php echo (int) $row['is_read'] === 1 ? '0' : '1'; ?>"><button class="quiet-button" type="submit"><?php echo (int) $row['is_read'] === 1 ? 'Mark unread' : 'Mark read'; ?></button></form></li><?php endforeach; ?></ul><?php endif; ?></section>
            <?php elseif ($page === 'profile'): ?>
                <section class="panel profile-panel"><div class="panel-heading"><div><h2>Account details</h2><p>Update your contact details.</p></div></div><div class="profile-photo-field full-field"><form class="profile-photo-delete-form" method="post" onsubmit="return confirm('Delete your profile photo?');"><?php echo csrf_field(); ?><input type="hidden" name="action" value="delete_profile_photo"><button class="profile-photo-preview profile-photo-delete" type="submit" <?php echo empty($profile['profile_image']) ? 'disabled aria-label="No profile photo to delete"' : 'aria-label="Click to delete profile photo" title="Click to delete profile photo"'; ?>><?php if (!empty($profile['profile_image'])): ?><img src="<?php echo e($profile['profile_image']); ?>" alt="Current profile photo"><?php else: ?><span class="avatar"><?php echo e(strtoupper(substr($profile['full_name'], 0, 1))); ?></span><?php endif; ?></button></form><label class="profile-photo-upload-label">Profile photo<span class="profile-photo-file-control"><span id="profile-photo-button-label" class="profile-photo-choose-button" aria-live="polite"><?php echo !empty($profile['profile_image_name']) ? e($profile['profile_image_name']) : 'Choose file'; ?></span><input id="profile-photo-input" name="profile_photo" form="profile-update-form" type="file" accept="image/jpeg,image/png,image/webp" aria-label="Choose profile photo"></span><small>JPG, PNG or WebP. Maximum file size: 10 MB.</small></label></div><form id="profile-update-form" class="dashboard-form" method="post" enctype="multipart/form-data"><?php echo csrf_field(); ?><input type="hidden" name="action" value="update_profile"><label>Full name<input name="full_name" value="<?php echo e($profile['full_name']); ?>" maxlength="160" required></label><label>Email address<input type="email" value="<?php echo e($profile['email']); ?>" readonly aria-readonly="true"><small>Email address cannot be changed.</small></label><label class="full-field">Phone <span class="label-hint">Optional</span><span class="phone-input-row"><select name="phone_country_code" aria-label="Phone country code" required><?php foreach (phone_country_codes() as $code => $country): ?><option value="<?php echo e($code); ?>" <?php echo $profilePhoneCountryCode === $code ? 'selected' : ''; ?>><?php echo e($country); ?></option><?php endforeach; ?></select><input name="phone_number" type="tel" autocomplete="tel-national" maxlength="20" value="<?php echo e($profilePhoneNumber); ?>" placeholder="Phone number"></span></label><label>Department<input value="<?php echo e($profile['department']); ?>" readonly aria-readonly="true"><small>Department cannot be changed.</small></label><label>Student ID<input value="<?php echo e($profile['student_id']); ?>" disabled></label><label>Role<input value="<?php echo e(ucfirst($profile['role'])); ?>" disabled></label><button class="primary-button" type="submit">Save profile</button></form></section>
            <?php elseif ($page === 'contact'): ?>
                <section class="panel contact-panel">
                    <div class="panel-heading"><div><h2>Contact KDU Book Store</h2><p><?php echo $isAdmin ? 'Manage the support email address and message shown to students.' : 'Contact the support team for account, borrowing, return, or catalog assistance.'; ?></p></div></div>
                    <?php if ($isAdmin): ?>
                        <form class="dashboard-form" method="post">
                            <?php echo csrf_field(); ?>
                            <input type="hidden" name="action" value="update_contact">
                            <label>Support Gmail address<input type="email" name="contact_email" maxlength="190" value="<?php echo e($contactEmail); ?>" placeholder="support@gmail.com" required></label>
                            <label class="full-field">Contact message<textarea name="contact_message" rows="5" maxlength="2000" required><?php echo e($contactMessage); ?></textarea></label>
                            <button class="primary-button" type="submit">Save contact details</button>
                        </form>
                    <?php endif; ?>
                    <div class="contact-details">
                        <span class="contact-label">Email support</span>
                        <a href="mailto:<?php echo e($contactEmail); ?>"><?php echo e($contactEmail); ?></a>
                        <p><?php echo nl2br(e($contactMessage)); ?></p>
                    </div>
                </section>
            <?php elseif ($page === 'reports'): ?>
                <section class="stat-grid report-totals"><?php foreach ($reportTotals as [$label, $value]): ?><article class="stat-card"><span class="stat-label"><?php echo e($label); ?></span><strong><?php echo number_format((int) $value); ?></strong></article><?php endforeach; ?></section>
                <section class="panel"><div class="panel-heading"><div><h2>Monthly borrowing statistics</h2><p>Loans recorded over the last six months.</p></div></div><?php if (!$monthlyStats): ?><p class="empty-state">No borrowing data available yet.</p><?php else: ?><div class="chart-bars report-chart"><?php $maxMonthly = max(array_map(static function ($row) { return (int) $row['total']; }, $monthlyStats)); foreach ($monthlyStats as $month): ?><div class="chart-column"><span><?php echo (int) $month['total']; ?></span><div style="height: <?php echo max(4, (int) round(((int) $month['total'] / max(1, $maxMonthly)) * 100)); ?>%"></div><small><?php echo e(date('M Y', strtotime($month['month'] . '-01'))); ?></small></div><?php endforeach; ?></div><?php endif; ?></section>
                <div class="report-tables">
                    <section class="panel"><div class="panel-heading"><div><h2>Most borrowed books</h2><p>Ranked by approved borrowing history.</p></div></div><?php if (!$mostBorrowedBooks): ?><p class="empty-state">No borrowing history yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>Book</th><th>Author</th><th>Borrowings</th></tr></thead><tbody><?php foreach ($mostBorrowedBooks as $row): ?><tr><td><?php echo e($row['title']); ?></td><td><?php echo e($row['author']); ?></td><td><?php echo (int) $row['borrow_count']; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
                    <section class="panel"><div class="panel-heading"><div><h2>Most active students</h2><p>Ranked by approved borrowing history.</p></div></div><?php if (!$mostActiveStudents): ?><p class="empty-state">No student borrowing history yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>Student</th><th>ID</th><th>Borrowings</th></tr></thead><tbody><?php foreach ($mostActiveStudents as $row): ?><tr><td><?php echo e($row['full_name']); ?></td><td><?php echo e($row['student_id']); ?></td><td><?php echo (int) $row['borrow_count']; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
                    <section class="panel"><div class="panel-heading"><div><h2>Borrowing activity by date</h2><p>Daily totals for the last 30 days.</p></div></div><?php if (!$dailyStats): ?><p class="empty-state">No borrowing data available yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>Date</th><th>Borrowings</th></tr></thead><tbody><?php foreach ($dailyStats as $row): ?><tr><td><?php echo e(date('M j, Y', strtotime($row['activity_date']))); ?></td><td><?php echo (int) $row['total']; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
                    <section class="panel"><div class="panel-heading"><div><h2>Inventory history</h2><p>Recent stock additions, loans, returns and adjustments.</p></div><a href="dashboard.php?page=inventory">Inventory →</a></div><?php if (!$inventoryHistory): ?><p class="empty-state">No inventory changes recorded yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>When</th><th>Book</th><th>Change</th><th>Available</th><th>By</th></tr></thead><tbody><?php foreach ($inventoryHistory as $row): ?><tr><td><?php echo e(date('M j, Y g:i a', strtotime($row['created_at']))); ?></td><td><?php echo e($row['title']); ?></td><td><?php echo e(ucfirst(str_replace('_', ' ', $row['change_type']))); ?></td><td><?php echo (int) $row['previous_available']; ?> → <?php echo (int) $row['new_available']; ?></td><td><?php echo e($row['full_name'] ?? 'System'); ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
                </div>
            <?php elseif ($page === 'activity'): ?>
                <section class="panel"><div class="panel-heading"><div><h2>Store activity</h2><p>Activity entries are automatically removed after 30 days.</p></div><form method="post" onsubmit="return confirm('Permanently clear every activity log entry?');"><?php echo csrf_field(); ?><input type="hidden" name="action" value="reset_activity"><button class="quiet-button danger-button" type="submit">Reset activity</button></form></div><?php if (!$tableRows): ?><p class="empty-state">No activity has been recorded.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>When</th><th>User</th><th>Activity</th><th>Description</th><th>IP address</th></tr></thead><tbody><?php foreach ($tableRows as $row): ?><tr><td><?php echo e(date('M j, Y g:i a', strtotime($row['created_at']))); ?></td><td><?php echo e($row['full_name'] ?? 'Account removed'); ?></td><td><?php echo e($row['action']); ?></td><td><?php echo e($row['description']); ?></td><td><?php echo e($row['ip_address'] ?? '—'); ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
            <?php elseif ($page === 'inventory'): ?>
                <section class="panel"><div class="panel-heading"><div><h2>Inventory overview</h2><p>Available and borrowed copies for each title.</p></div><a href="dashboard.php?page=books">Manage books →</a></div><?php if (!$tableRows): ?><p class="empty-state">No books in inventory.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>Book</th><th>Category</th><th>Total</th><th>Available</th><th>Borrowed</th><th>Status</th></tr></thead><tbody><?php foreach ($tableRows as $row): ?><tr><td><?php echo e($row['title']); ?></td><td><?php echo e($row['category'] ?? '—'); ?></td><td><?php echo (int) $row['total_copies']; ?></td><td><?php echo (int) $row['available_copies']; ?></td><td><?php echo (int) $row['total_copies'] - (int) $row['available_copies']; ?></td><td><?php echo (int) $row['is_active'] ? 'Active' : 'Inactive'; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
                <section class="panel"><div class="panel-heading"><div><h2>Inventory history</h2><p>All recent stock changes are recorded with their actor and timestamp.</p></div></div><?php if (!$inventoryHistory): ?><p class="empty-state">No inventory changes recorded yet.</p><?php else: ?><div class="table-wrap"><table><thead><tr><th>When</th><th>Book</th><th>Change</th><th>Total</th><th>Available</th><th>By</th><th>Details</th></tr></thead><tbody><?php foreach ($inventoryHistory as $row): ?><tr><td><?php echo e(date('M j, Y g:i a', strtotime($row['created_at']))); ?></td><td><?php echo e($row['title']); ?></td><td><?php echo e(ucfirst(str_replace('_', ' ', $row['change_type']))); ?></td><td><?php echo (int) $row['previous_total']; ?> → <?php echo (int) $row['new_total']; ?></td><td><?php echo (int) $row['previous_available']; ?> → <?php echo (int) $row['new_available']; ?></td><td><?php echo e($row['full_name'] ?? 'System'); ?></td><td><?php echo e($row['details']); ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
            <?php elseif ($page === 'settings'): ?>
                <section class="panel profile-panel"><div class="panel-heading"><div><h2>Borrowing settings</h2><p>Defaults used for new approved loans.</p></div></div><form class="dashboard-form" method="post"><?php echo csrf_field(); ?><input type="hidden" name="action" value="update_settings"><label>Loan period (days)<input name="loan_period_days" type="number" min="1" max="60" value="<?php echo (int) $settings['loan_period_days']; ?>" required></label><label>Maximum active loans per student<input name="max_active_loans" type="number" min="1" max="20" value="<?php echo (int) $settings['max_active_loans']; ?>" required></label><button class="primary-button" type="submit">Save settings</button></form></section>
            <?php elseif ($page === 'backup'): ?>
                <section class="panel profile-panel"><div class="panel-heading"><div><h2>Full website backup</h2><p>Download the PHP application and MySQL records together in one ZIP file.</p></div></div><p class="backup-note">The ZIP contains this website's source files, assets, uploads, schema, and records from the existing <strong>kdu_bookstore</strong> database. It does not create or connect to a second database. The archive contains private account and profile data; store it securely.</p><form method="post" action="backup.php"><?php echo csrf_field(); ?><button class="primary-button backup-link" type="submit">Download full ZIP backup</button></form></section>
            <?php endif; ?>
        </main>
    </div>
<script>
(function () {
    'use strict';
    var toggle = document.querySelector('.sidebar-toggle');
    var sidebar = document.getElementById('dashboard-sidebar');
    var shell = document.querySelector('.dashboard-shell');
    var backdrop = document.querySelector('.sidebar-backdrop');
    if (!toggle || !sidebar || !shell) return;

    function isMobile() { return window.innerWidth <= 767; }
    function setOpen(open) {
        sidebar.classList.toggle('is-open', !!open);
        if (backdrop) {
            backdrop.hidden = !open;
            backdrop.classList.toggle('is-visible', !!open);
        }
        document.body.classList.toggle('sidebar-menu-open', !!open);
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        toggle.setAttribute('aria-label', open ? 'Close dashboard sections' : 'Open dashboard sections');
    }
    function onToggle(event) {
        event.preventDefault();
        event.stopPropagation();
        if (isMobile()) {
            setOpen(!sidebar.classList.contains('is-open'));
        } else {
            shell.classList.toggle('sidebar-collapsed');
            toggle.setAttribute('aria-expanded', shell.classList.contains('sidebar-collapsed') ? 'false' : 'true');
        }
    }
    /* Capture phase prevents older theme handlers from swallowing mobile taps. */
    toggle.addEventListener('click', onToggle, true);
    toggle.addEventListener('touchend', function (event) {
        if (!isMobile()) return;
        event.preventDefault();
        event.stopPropagation();
        setOpen(!sidebar.classList.contains('is-open'));
    }, {capture:true, passive:false});
    if (backdrop) backdrop.addEventListener('click', function () { setOpen(false); }, true);
    sidebar.addEventListener('click', function (event) {
        var link = event.target.closest ? event.target.closest('a') : null;
        if (link && isMobile()) setOpen(false);
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') setOpen(false);
    });
    window.addEventListener('resize', function () {
        if (!isMobile()) setOpen(false);
    });
    setOpen(false);
})();
</script>
</body>
</html>
