<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/app.php';

function backup_remove_temp_file(?string $path): void
{
    if ($path !== null && is_file($path) && !unlink($path)) {
        error_log('Book Store could not remove a temporary backup file.');
    }
}

function backup_abort(string $message, $sqlHandle, ?string $sqlPath, ?string $zipPath): void
{
    if (is_resource($sqlHandle)) {
        fclose($sqlHandle);
    }
    backup_remove_temp_file($sqlPath);
    backup_remove_temp_file($zipPath);
    error_log('Book Store ZIP backup failed: ' . $message);
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store, private');
    }
    exit($message);
}

function backup_write_contents($handle, string $contents): bool
{
    $length = strlen($contents);
    $offset = 0;
    while ($offset < $length) {
        $written = fwrite($handle, substr($contents, $offset));
        if ($written === false || $written === 0) {
            return false;
        }
        $offset += $written;
    }

    return true;
}

function backup_zip_add_file($archiveHandle, string $sourcePath, string $archivePath, array &$entries): bool
{
    $size = filesize($sourcePath);
    $crcHex = hash_file('crc32b', $sourcePath);
    $nameLength = strlen($archivePath);
    $offset = ftell($archiveHandle);
    if (
        $size === false || $size > 4294967295 || $crcHex === false
        || $nameLength > 65535 || $offset === false || $offset > 4294967295
    ) {
        return false;
    }

    $crc = (int) hexdec($crcHex);
    $localHeader = pack(
        'VvvvvvVVVvv',
        0x04034b50,
        20,
        0x0800,
        0,
        0,
        0x0021,
        $crc,
        $size,
        $size,
        $nameLength,
        0
    );
    if (!backup_write_contents($archiveHandle, $localHeader . $archivePath)) {
        return false;
    }

    $sourceHandle = fopen($sourcePath, 'rb');
    if ($sourceHandle === false) {
        return false;
    }
    $copied = 0;
    while ($copied < $size) {
        $chunk = fread($sourceHandle, min(65536, $size - $copied));
        if ($chunk === false || $chunk === '') {
            fclose($sourceHandle);
            return false;
        }
        if (!backup_write_contents($archiveHandle, $chunk)) {
            fclose($sourceHandle);
            return false;
        }
        $copied += strlen($chunk);
    }
    $sourceClosed = fclose($sourceHandle);
    if (!$sourceClosed || $copied !== $size) {
        return false;
    }

    $entries[] = [
        'name' => $archivePath,
        'crc' => $crc,
        'size' => $size,
        'offset' => $offset,
    ];
    return true;
}

function backup_zip_add_string($archiveHandle, string $archivePath, string $contents, array &$entries): bool
{
    $size = strlen($contents);
    $nameLength = strlen($archivePath);
    $offset = ftell($archiveHandle);
    if ($nameLength > 65535 || $offset === false || $offset > 4294967295) {
        return false;
    }

    $crc = (int) hexdec(hash('crc32b', $contents));
    $localHeader = pack(
        'VvvvvvVVVvv',
        0x04034b50,
        20,
        0x0800,
        0,
        0,
        0x0021,
        $crc,
        $size,
        $size,
        $nameLength,
        0
    );
    if (!backup_write_contents($archiveHandle, $localHeader . $archivePath . $contents)) {
        return false;
    }

    $entries[] = [
        'name' => $archivePath,
        'crc' => $crc,
        'size' => $size,
        'offset' => $offset,
    ];
    return true;
}

function backup_add_project_files($archiveHandle, string $projectRoot, array &$entries): bool
{
    $rootPath = realpath($projectRoot);
    if ($rootPath === false) {
        return false;
    }
    $rootPrefix = rtrim(str_replace('\\', '/', $rootPath), '/') . '/';
    $excludedDirectories = ['.git', '.vscode', '.idea'];
    $directory = new RecursiveDirectoryIterator($rootPath, FilesystemIterator::SKIP_DOTS);
    $filtered = new RecursiveCallbackFilterIterator(
        $directory,
        static function (SplFileInfo $entry) use ($excludedDirectories): bool {
            return !$entry->isDir() || !in_array($entry->getFilename(), $excludedDirectories, true);
        }
    );
    $files = new RecursiveIteratorIterator($filtered);

    foreach ($files as $entry) {
        if (!$entry->isFile()) {
            continue;
        }

        $realPath = realpath($entry->getPathname());
        if ($realPath === false) {
            return false;
        }
        $normalizedPath = str_replace('\\', '/', $realPath);
        if (stripos($normalizedPath, $rootPrefix) !== 0) {
            continue;
        }

        $relativePath = substr($normalizedPath, strlen($rootPrefix));
        $filename = basename($relativePath);
        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if (
            preg_match('/^\.env(?:\..*)?$/i', $filename) === 1
            || preg_match('/^(?:credentials|secrets)(?:\..*)?$/i', $filename) === 1
            || in_array($extension, ['zip', 'pem', 'key', 'p12', 'pfx'], true)
            || strtolower($filename) === '.htpasswd'
        ) {
            continue;
        }

        $archivePath = str_replace('\\', '/', $relativePath);
        if (!backup_zip_add_file($archiveHandle, $realPath, $archivePath, $entries)) {
            return false;
        }
    }

    return true;
}

function backup_zip_finalize($archiveHandle, array $entries): bool
{
    $entryCount = count($entries);
    $directoryOffset = ftell($archiveHandle);
    if ($entryCount > 65535 || $directoryOffset === false || $directoryOffset > 4294967295) {
        return false;
    }

    $centralDirectory = '';
    foreach ($entries as $entry) {
        $name = $entry['name'];
        $nameLength = strlen($name);
        $centralDirectory .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            20,
            20,
            0x0800,
            0,
            0,
            0x0021,
            $entry['crc'],
            $entry['size'],
            $entry['size'],
            $nameLength,
            0,
            0,
            0,
            0,
            0,
            $entry['offset']
        ) . $name;
    }

    $directorySize = strlen($centralDirectory);
    if ($directorySize > 4294967295 || !backup_write_contents($archiveHandle, $centralDirectory)) {
        return false;
    }
    $endRecord = pack(
        'VvvvvVVv',
        0x06054b50,
        0,
        0,
        $entryCount,
        $entryCount,
        $directorySize,
        $directoryOffset,
        0
    );
    return backup_write_contents($archiveHandle, $endRecord);
}

if (empty($_SESSION['user']['id'])) {
    header('Location: login.php');
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: dashboard.php?page=backup');
    exit;
}

verify_csrf_token();

$sqlPath = null;
$zipPath = null;
$sqlHandle = null;

try {
    $pdo = db();
    $account = $pdo->prepare('SELECT id, role, account_status FROM users WHERE id = :id LIMIT 1');
    $account->execute(['id' => (int) $_SESSION['user']['id']]);
    $user = $account->fetch();
    if (!$user || $user['role'] !== 'admin' || $user['account_status'] !== 'active') {
        http_response_code(403);
        exit('Only an active administrator can download a full backup.');
    }
    $schema = file_get_contents(__DIR__ . '/schema.sql');
    if ($schema === false) {
        backup_abort('The database schema could not be read.', null, null, null);
    }

    $sqlPath = tempnam(sys_get_temp_dir(), 'kdu_sql_');
    $zipPath = tempnam(sys_get_temp_dir(), 'kdu_zip_');
    if ($sqlPath === false || $zipPath === false) {
        backup_abort('Temporary backup storage is unavailable.', null, $sqlPath ?: null, $zipPath ?: null);
    }

    $sqlHandle = fopen($sqlPath, 'wb');
    if ($sqlHandle === false) {
        $sqlHandle = null;
        backup_abort('The database dump could not be written.', null, $sqlPath, $zipPath);
    }

    audit_log(
        $pdo,
        (int) $user['id'],
        'Created full backup',
        'Downloaded a ZIP backup containing the application and database.'
    );

    $tables = [
        'users',
        'student_penalties',
        'password_resets',
        'categories',
        'books',
        'borrow_requests',
        'borrow_records',
        'borrowing_records',
        'return_records',
        'notifications',
        'activity_logs',
        'favorites',
        'profile_updates',
        'inventory_history',
        'app_settings',
    ];

    $sqlHeader = "-- KDU Global Book Store database backup\n";
    $sqlHeader .= "-- Restore the SQL file from this ZIP into the kdu_bookstore database.\n\n";
    $sqlHeader .= $schema . "\nSET FOREIGN_KEY_CHECKS = 0;\n";
    if (!backup_write_contents($sqlHandle, $sqlHeader)) {
        backup_abort('The database dump could not be written.', $sqlHandle, $sqlPath, $zipPath);
    }

    foreach ($tables as $table) {
        $columns = $pdo->query('SHOW COLUMNS FROM `' . $table . '`')->fetchAll();
        $insertColumns = [];
        foreach ($columns as $column) {
            if (stripos((string) $column['Extra'], 'GENERATED') === false) {
                $insertColumns[] = (string) $column['Field'];
            }
        }
        if (!$insertColumns) {
            continue;
        }

        $quotedColumns = implode(', ', array_map(static function (string $column): string {
            return '`' . str_replace('`', '``', $column) . '`';
        }, $insertColumns));
        $selectColumns = implode(', ', array_map(static function (string $column): string {
            return '`' . str_replace('`', '``', $column) . '`';
        }, $insertColumns));
        $rows = $pdo->query('SELECT ' . $selectColumns . ' FROM `' . $table . '`');
        while ($row = $rows->fetch(PDO::FETCH_NUM)) {
            $values = [];
            foreach ($row as $value) {
                if ($value === null) {
                    $values[] = 'NULL';
                    continue;
                }
                $quotedValue = $pdo->quote((string) $value);
                if ($quotedValue === false) {
                    backup_abort('A database value could not be encoded.', $sqlHandle, $sqlPath, $zipPath);
                }
                $values[] = $quotedValue;
            }
            $insert = 'INSERT INTO `' . $table . '` (' . $quotedColumns . ') VALUES (' . implode(', ', $values) . ");\n";
            if (!backup_write_contents($sqlHandle, $insert)) {
                backup_abort('The database dump could not be written.', $sqlHandle, $sqlPath, $zipPath);
            }
        }
    }

    $footerWritten = backup_write_contents($sqlHandle, "SET FOREIGN_KEY_CHECKS = 1;\n");
    $fileClosed = fclose($sqlHandle);
    $sqlHandle = null;
    if (!$footerWritten || !$fileClosed) {
        backup_abort('The database dump could not be finalized.', null, $sqlPath, $zipPath);
    }

    $archiveHandle = fopen($zipPath, 'wb');
    if ($archiveHandle === false) {
        backup_abort('The ZIP archive could not be opened.', null, $sqlPath, $zipPath);
    }
    $entries = [];
    if (!backup_zip_add_file($archiveHandle, $sqlPath, 'database/kdu_bookstore.sql', $entries)) {
        fclose($archiveHandle);
        backup_abort('The database dump could not be added to the ZIP archive.', null, $sqlPath, $zipPath);
    }
    if (!backup_add_project_files($archiveHandle, __DIR__, $entries)) {
        fclose($archiveHandle);
        backup_abort('The application files could not be added to the ZIP archive.', null, $sqlPath, $zipPath);
    }

    $instructions = "KDU Global Book Store full backup\n\n";
    $instructions .= "1. Extract the application files into your XAMPP htdocs folder.\n";
    $instructions .= "2. Create or select the kdu_bookstore database in phpMyAdmin.\n";
    $instructions .= "3. Import database/kdu_bookstore.sql into that database.\n";
    $instructions .= "4. Configure database environment variables if your MySQL settings differ from the XAMPP defaults.\n\n";
    $instructions .= "This archive contains the application source, assets, uploads, schema, and database records.\n";
    $instructions .= "Local environment secrets, editor settings, and Git history are excluded.\n";
    if (!backup_zip_add_string($archiveHandle, 'BACKUP_INSTRUCTIONS.txt', $instructions, $entries)) {
        fclose($archiveHandle);
        backup_abort('Backup instructions could not be added to the ZIP archive.', null, $sqlPath, $zipPath);
    }
    if (!backup_zip_finalize($archiveHandle, $entries)) {
        fclose($archiveHandle);
        backup_abort('The ZIP archive could not be finalized.', null, $sqlPath, $zipPath);
    }
    if (!fclose($archiveHandle)) {
        backup_abort('The ZIP archive could not be finalized.', null, $sqlPath, $zipPath);
    }

    $archiveSize = filesize($zipPath);
    if ($archiveSize === false || $archiveSize < 1) {
        backup_abort('The ZIP archive is empty or unreadable.', null, $sqlPath, $zipPath);
    }

    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="kdu_bookstore_full_backup_' . date('Ymd_His') . '.zip"');
    header('Content-Length: ' . $archiveSize);
    header('Cache-Control: no-store, private');
    header('Pragma: no-cache');
    $readBytes = readfile($zipPath);
    if ($readBytes === false) {
        error_log('Book Store ZIP backup could not be streamed to the administrator.');
    }
    backup_remove_temp_file($sqlPath);
    backup_remove_temp_file($zipPath);
    exit;
} catch (PDOException $exception) {
    error_log('Book Store ZIP backup database error: ' . $exception->getMessage());
    backup_abort('The full backup could not be generated. Check the database setup and try again.', $sqlHandle, $sqlPath, $zipPath);
}
