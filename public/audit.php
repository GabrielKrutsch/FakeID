<?php

declare(strict_types=1);

function audit_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;

    $pdo = new PDO('sqlite:' . dirname(__DIR__) . '/audit.sqlite');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT NOT NULL,
        display_name TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT \'\',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_log(created_at DESC)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_log(user_id)');
    return $pdo;
}

function audit_log(array $actor, string $action, string $details = ''): void
{
    try {
        $stmt = audit_db()->prepare('INSERT INTO audit_log (user_id, username, display_name, action, details) VALUES (?, ?, ?, ?, ?)');
        $stmt->execute([
            isset($actor['id']) ? (int)$actor['id'] : null,
            (string)($actor['username'] ?? 'desconhecido'),
            (string)($actor['display_name'] ?? 'Usuário'),
            substr($action, 0, 80),
            substr($details, 0, 500),
        ]);
    } catch (Throwable $e) {
        // Auditoria não deve derrubar o painel se o arquivo estiver temporariamente indisponível.
    }
}
