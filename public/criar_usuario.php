<?php
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if ($_SERVER['REQUEST_METHOD'] === 'POST' &&
    (!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['csrf'], $_POST['csrf']))) {
    http_response_code(403);
    exit('Sessão inválida. Recarregue a página.');
}
require_once __DIR__ . '/auth.php';

$db = auth_db();
$total = (int)$db->query('SELECT COUNT(*) FROM users')->fetchColumn();
$message = null; $error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $total === 0) {
    $username = trim((string)($_POST['username'] ?? ''));
    $name = trim((string)($_POST['display_name'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $confirm = (string)($_POST['confirm'] ?? '');

    if (!preg_match('/^[A-Za-z0-9_.-]{3,30}$/', $username)) $error = 'Use 3 a 30 caracteres no usuário: letras, números, ponto, _ ou -.';
    elseif ($name === '' || mb_strlen($name) > 60) $error = 'Informe um nome de até 60 caracteres.';
    elseif (strlen($password) < 8) $error = 'A senha precisa ter pelo menos 8 caracteres.';
    elseif ($password !== $confirm) $error = 'As senhas não coincidem.';
    else {
        $stmt = $db->prepare('INSERT INTO users(username, display_name, password_hash, role) SELECT ?,?,?,\'admin\' WHERE NOT EXISTS (SELECT 1 FROM users)');
        $stmt->execute([$username, $name, password_hash($password, PASSWORD_DEFAULT)]);
        $message = 'Usuário criado. Agora você já pode entrar.';
        $total = 1;
    }
}
?>
<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FakeID — Criar usuário</title><style>*{box-sizing:border-box}body{font-family:system-ui;background:#f4f7fb;color:#172033;min-height:100vh;display:grid;place-items:center;margin:0}.card{width:min(460px,calc(100% - 32px));background:#fff;border:1px solid #e4e9f2;border-radius:18px;padding:30px;box-shadow:0 20px 60px #17203318}h1{margin:0 0 8px;font-size:23px}p{color:#6f788a}label{display:block;font-weight:700;font-size:13px;margin:14px 0 6px}input{width:100%;padding:12px;border:1px solid #dbe1ea;border-radius:10px}button,.btn{display:block;width:100%;padding:12px;border:0;border-radius:10px;background:#2563eb;color:#fff;text-align:center;text-decoration:none;font-weight:700;margin-top:20px;cursor:pointer}.ok,.err{padding:11px;border-radius:10px;font-size:13px}.ok{background:#ecfdf3;color:#067647}.err{background:#fff1f2;color:#b42318}</style></head><body><main class="card"><h1>Primeiro usuário</h1><p>Crie a conta local que terá acesso ao FakeID.</p><?php if($message): ?><div class="ok"><?= htmlspecialchars($message) ?></div><a class="btn" href="login.php">Ir para o login</a><?php elseif($total>0): ?><div class="ok">Já existe um usuário cadastrado. A criação inicial foi bloqueada.</div><a class="btn" href="login.php">Ir para o login</a><?php else: ?><?php if($error): ?><div class="err"><?= htmlspecialchars($error) ?></div><?php endif; ?><form method="post"><input type="hidden" name="csrf" value="<?= $_SESSION['csrf'] ?>"><label>Nome</label><input name="display_name" required maxlength="60"><label>Usuário</label><input name="username" required maxlength="30" autocomplete="username"><label>Senha</label><input name="password" type="password" required minlength="8" autocomplete="new-password"><label>Confirmar senha</label><input name="confirm" type="password" required minlength="8" autocomplete="new-password"><button>Criar usuário</button></form><?php endif; ?></main></body></html>
