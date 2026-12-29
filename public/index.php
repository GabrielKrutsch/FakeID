<?php

session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/audit.php';
require_login();
$authUser = current_user();
if (!$authUser) { $_SESSION = []; session_destroy(); header('Location: login.php'); exit; }

const API = 'http://127.0.0.1:5001';

function api($path, $method='GET', $payload=null) {

    $ch=curl_init(API.$path);

    curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>8,CURLOPT_CUSTOMREQUEST=>$method]);

    if($payload!==null) curl_setopt_array($ch,[CURLOPT_POSTFIELDS=>json_encode($payload),CURLOPT_HTTPHEADER=>['Content-Type: application/json']]);

    $body=curl_exec($ch); $code=curl_getinfo($ch,CURLINFO_HTTP_CODE); $error=curl_error($ch); curl_close($ch);

    return [$code>=200 && $code<300 ? json_decode($body,true) : null, $error ?: ($code>=400 ? 'Erro da API (HTTP '.$code.')' : null)];

}

function h($s){return htmlspecialchars((string)$s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}

function apiOnline(){
    $ch=curl_init(API.'/mail?email=status-check%40example.test');
    curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT_MS=>350,CURLOPT_TIMEOUT_MS=>700]);
    curl_exec($ch);
    $code=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE);
    curl_close($ch);
    return $code>=200 && $code<500;
}

function smtpOnline(){
    $errno=0; $errstr='';
    $socket=@fsockopen('127.0.0.1',1025,$errno,$errstr,0.35);
    if($socket){fclose($socket);return true;}
    return false;
}

$mode=in_array($_GET['modo']??'dashboard',['dashboard','individual','massa','caixa','config','usuarios','atividades'],true)?($_GET['modo']??'dashboard'):'dashboard';

// Etapa 10B: a área de usuários é exclusiva de administradores.
$users = [];
if (in_array($mode, ['usuarios','atividades'], true)) {
    require_admin();
}
if ($mode === 'usuarios') {
    $users = auth_db()->query('SELECT id, username, display_name, role, created_at FROM users ORDER BY id ASC')->fetchAll();
}

$allowed=[1,5,10,25,50,100];

$qty=(int)($_GET['quantidade']??10); if(!in_array($qty,$allowed,true)) $qty=10;

$error=null; $notice=$_SESSION['flash_notice']??null; unset($_SESSION['flash_notice']);

if($_SERVER['REQUEST_METHOD']==='POST') {

    if(!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['csrf'], $_POST['csrf'])) {http_response_code(403);exit('Sessão inválida. Atualize a página.');}

    // Etapa 11C: registra somente QUAL campo foi copiado; nunca o valor copiado.
    if (($_POST['action'] ?? '') === 'audit_copy') {
        $allowedCopyFields = [
            'nome' => 'Nome completo',
            'email' => 'E-mail local de teste',
            'identificador' => 'Identificador sintético',
            'cartao' => 'Cartão fictício',
            'status' => 'Status',
        ];
        $field = (string)($_POST['field'] ?? '');
        if (!isset($allowedCopyFields[$field])) {
            http_response_code(400);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok'=>false]);
            exit;
        }
        audit_log($authUser, 'campo_copiado', 'Copiou o campo: '.$allowedCopyFields[$field]);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok'=>true]);
        exit;
    }

    // Etapa 10C: criação e edição de usuários (somente administradores).
    $userAction = $_POST['action'] ?? '';
    if (in_array($userAction, ['create_user','edit_user','reset_password','delete_user'], true)) {
        require_admin();
        $mode = 'usuarios';
        $db = auth_db();

        if ($userAction === 'create_user') {
            $displayName = trim((string)($_POST['display_name'] ?? ''));
            $username = strtolower(trim((string)($_POST['username'] ?? '')));
            $password = (string)($_POST['password'] ?? '');
            $role = (($_POST['role'] ?? 'user') === 'admin') ? 'admin' : 'user';

            $displayNameLen = function_exists('mb_strlen') ? mb_strlen($displayName, 'UTF-8') : strlen($displayName);
            if ($displayNameLen < 2 || $displayNameLen > 80) $error = 'Informe um nome entre 2 e 80 caracteres';
            elseif (!preg_match('/^[a-z0-9._-]{3,32}$/', $username)) $error = 'O usuário deve ter de 3 a 32 caracteres e usar apenas letras minúsculas, números, ponto, hífen ou underline';
            elseif (strlen($password) < 8) $error = 'A senha precisa ter pelo menos 8 caracteres';
            else {
                try {
                    $stmt = $db->prepare('INSERT INTO users (username, display_name, password_hash, role) VALUES (?, ?, ?, ?)');
                    $stmt->execute([$username, $displayName, password_hash($password, PASSWORD_DEFAULT), $role]);
                    audit_log($authUser, 'usuario_criado', 'Criou @'.$username.' como '.($role === 'admin' ? 'Administrador' : 'Usuário'));
                    $_SESSION['flash_notice'] = 'Usuário criado com sucesso.';
                    header('Location: ?modo=usuarios'); exit;
                } catch (PDOException $e) {
                    $error = str_contains(strtolower($e->getMessage()), 'unique') ? 'Esse nome de usuário já está em uso' : 'Não foi possível criar o usuário';
                }
            }
        }

        if ($userAction === 'edit_user') {
            $targetId = (int)($_POST['user_id'] ?? 0);
            $displayName = trim((string)($_POST['display_name'] ?? ''));
            $username = strtolower(trim((string)($_POST['username'] ?? '')));
            $role = (($_POST['role'] ?? 'user') === 'admin') ? 'admin' : 'user';
            $target = $db->prepare('SELECT id, role FROM users WHERE id = ?');
            $target->execute([$targetId]); $target = $target->fetch();

            $displayNameLen = function_exists('mb_strlen') ? mb_strlen($displayName, 'UTF-8') : strlen($displayName);
            if (!$target) $error = 'Usuário não encontrado';
            elseif ($displayNameLen < 2 || $displayNameLen > 80) $error = 'Informe um nome entre 2 e 80 caracteres';
            elseif (!preg_match('/^[a-z0-9._-]{3,32}$/', $username)) $error = 'O usuário deve ter de 3 a 32 caracteres e usar apenas letras minúsculas, números, ponto, hífen ou underline';
            elseif ($targetId === (int)$authUser['id'] && $role !== 'admin') $error = 'Você não pode remover sua própria permissão de administrador';
            else {
                try {
                    $stmt = $db->prepare('UPDATE users SET display_name = ?, username = ?, role = ? WHERE id = ?');
                    $stmt->execute([$displayName, $username, $role, $targetId]);
                    audit_log($authUser, 'usuario_editado', 'Editou a conta @'.$username);
                    $_SESSION['flash_notice'] = 'Usuário atualizado com sucesso.';
                    header('Location: ?modo=usuarios'); exit;
                } catch (PDOException $e) {
                    $error = str_contains(strtolower($e->getMessage()), 'unique') ? 'Esse nome de usuário já está em uso' : 'Não foi possível atualizar o usuário';
                }
            }
        }

        if ($userAction === 'reset_password') {
            $targetId = (int)($_POST['user_id'] ?? 0);
            $password = (string)($_POST['password'] ?? '');
            $exists = $db->prepare('SELECT id FROM users WHERE id = ?');
            $exists->execute([$targetId]);
            if (!$exists->fetch()) $error = 'Usuário não encontrado';
            elseif (strlen($password) < 8) $error = 'A nova senha precisa ter pelo menos 8 caracteres';
            else {
                $stmt = $db->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
                $stmt->execute([password_hash($password, PASSWORD_DEFAULT), $targetId]);
                audit_log($authUser, 'senha_redefinida', 'Redefiniu a senha do usuário ID '.$targetId);
                $_SESSION['flash_notice'] = 'Senha redefinida com sucesso.';
                header('Location: ?modo=usuarios'); exit;
            }
        }

        if ($userAction === 'delete_user') {
            $targetId = (int)($_POST['user_id'] ?? 0);
            $stmt = $db->prepare('SELECT id, username, role FROM users WHERE id = ? LIMIT 1');
            $stmt->execute([$targetId]);
            $target = $stmt->fetch();

            if (!$target) {
                $error = 'Usuário não encontrado';
            } elseif ($targetId === (int)$authUser['id']) {
                $error = 'Você não pode excluir a própria conta enquanto está conectado';
            } else {
                if (($target['role'] ?? 'user') === 'admin') {
                    $adminCount = (int)$db->query("SELECT COUNT(*) FROM users WHERE role = 'admin'")->fetchColumn();
                    if ($adminCount <= 1) {
                        $error = 'O último administrador do sistema não pode ser excluído';
                    }
                }
                if ($error === null) {
                    $delete = $db->prepare('DELETE FROM users WHERE id = ?');
                    $delete->execute([$targetId]);
                    audit_log($authUser, 'usuario_excluido', 'Excluiu @'.(string)$target['username']);
                    $_SESSION['flash_notice'] = 'Usuário excluído com sucesso.';
                    header('Location: ?modo=usuarios'); exit;
                }
            }
        }
    }

    if(($_POST['action']??'')==='test_mail') {

        $email=$_SESSION['identity']['email']??'';

        [$result,$error]=api('/mail','POST',['email'=>$email,'remetente'=>'Sistema de teste','assunto'=>substr($_POST['assunto']??'',0,200),'mensagem'=>substr($_POST['mensagem']??'',0,10000)]);

        if($result) $notice='Mensagem adicionada à caixa local.';

        $mode='caixa';

    }

    if(($_POST['action']??'')==='mark_unread') {

        $email=$_SESSION['identity']['email']??'';

        $mailId=(int)($_POST['mail_id']??0);

        if($mailId>0 && $email!=='') {

            [$result,$error]=api('/mail/'.$mailId.'/unread','PATCH',['email'=>$email]);

            if($result && !empty($result['nao_lida'])) {

                $notice='Mensagem marcada como não lida.';

                header('Location: ?modo=caixa&pasta='.rawurlencode($_POST['folder']??'inbox'));

                exit;

            } elseif(!$error) {

                $error='Não foi possível marcar a mensagem como não lida';

            }

        } else {

            $error='Mensagem inválida';

        }

        $mode='caixa';

    }



    if(($_POST['action']??'')==='delete_mail') {
        $email=$_SESSION['identity']['email']??'';
        $mailId=(int)($_POST['mail_id']??0);
        if($mailId>0 && $email!=='') {
            [$result,$error]=api('/mail/'.$mailId.'/trash','PATCH',['email'=>$email]);
            if($result && !empty($result['lixeira'])) {
                header('Location: ?modo=caixa&pasta=trash');
                exit;
            } elseif(!$error) $error='Não foi possível mover a mensagem para a lixeira';
        }
        $mode='caixa';
    }

    if(($_POST['action']??'')==='archive_mail') {
        $email=$_SESSION['identity']['email']??'';
        $mailId=(int)($_POST['mail_id']??0);
        if($mailId>0 && $email!=='') {
            [$result,$error]=api('/mail/'.$mailId.'/archive','PATCH',['email'=>$email]);
            if($result && !empty($result['arquivada'])) {
                header('Location: ?modo=caixa&pasta=archive');
                exit;
            } elseif(!$error) $error='Não foi possível arquivar a mensagem';
        }
        $mode='caixa';
    }

    if(($_POST['action']??'')==='restore_mail') {
        $email=$_SESSION['identity']['email']??'';
        $mailId=(int)($_POST['mail_id']??0);
        if($mailId>0 && $email!=='') {
            [$result,$error]=api('/mail/'.$mailId.'/restore','PATCH',['email'=>$email]);
            if($result && !empty($result['restaurada'])) {
                header('Location: ?modo=caixa&pasta=inbox');
                exit;
            } elseif(!$error) $error='Não foi possível restaurar a mensagem';
        }
        $mode='caixa';
    }

    if(($_POST['action']??'')==='delete_permanent') {
        $email=$_SESSION['identity']['email']??'';
        $mailId=(int)($_POST['mail_id']??0);
        if($mailId>0 && $email!=='') {
            [$result,$error]=api('/mail/'.$mailId.'/permanent','DELETE',['email'=>$email]);
            if($result && !empty($result['excluida'])) {
                header('Location: ?modo=caixa&pasta=trash');
                exit;
            } elseif(!$error) $error='Não foi possível excluir a mensagem definitivamente';
        }
        $mode='caixa';
    }

}


// Recarrega a listagem após validações da Etapa 10C.
if ($mode === 'usuarios') {
    require_admin();
    $users = auth_db()->query('SELECT id, username, display_name, role, created_at FROM users ORDER BY id ASC')->fetchAll();
}



if(isset($_GET['exportar']) && $mode==='massa') {

    $items=$_SESSION['batch']??[];

    if(!in_array($_GET['exportar'],['csv','json'],true) || !$items){http_response_code(400);exit('Gere um lote primeiro.');}

    if($_GET['exportar']==='json'){

        header('Content-Type: application/json; charset=utf-8');

        header('Content-Disposition: attachment; filename="identidades_fakeid.json"');

        echo json_encode($items,JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE);exit;

    }

    header('Content-Type: text/csv; charset=utf-8');

    header('Content-Disposition: attachment; filename="identidades_fakeid.csv"');

    $fp=fopen('php://output','w');fwrite($fp,"\xEF\xBB\xBF");

    fputcsv($fp,['Nome','E-mail','Identificador de teste','Cartão de teste','Compras'],';');

    foreach($items as $item)fputcsv($fp,[$item['nome'],$item['email'],$item['cpf'],$item['cartao'],count($item['historico'])],';');

    fclose($fp);exit;

}

if($mode==='individual' && (!isset($_SESSION['identity']) || isset($_GET['novo']))) {

    [$result,$error]=api('/generate');
    if($result){
        $_SESSION['identity']=$result;
        audit_log($authUser, 'identidade_gerada', 'Gerou uma identidade sintética individual');
    }

}

if($mode==='massa' && (!isset($_SESSION['batch']) || isset($_GET['gerar']))) {

    [$result,$error]=api('/generate-batch?quantidade='.$qty);

    if($result){
        $_SESSION['batch']=$result['identidades'];
        audit_log($authUser, 'lote_gerado', 'Gerou um lote com '.$qty.' identidades sintéticas');
    }

}

$identity=$_SESSION['identity']??null;

$items=$_SESSION['batch']??[];

$messages=[];

$selectedMailId=(int)($_GET['mensagem']??0);
$search=trim((string)($_GET['busca']??''));
$filter=(string)($_GET['filtro']??'todas');
if(!in_array($filter,['todas','nao_lidas','lidas'],true)) $filter='todas';
$folder=(string)($_GET['pasta']??'inbox');
if(!in_array($folder,['inbox','archive','trash'],true)) $folder='inbox';
if(!in_array($filter,['todas','nao_lidas','lidas'],true)){$filter='todas';}

$allMessages=[];
if(in_array($mode,['dashboard','caixa'],true) && $identity){
    [$result,$mailError]=api('/mail?email='.rawurlencode($identity['email']));
    $allMessages=$result['mensagens']??[];
    $messages=$allMessages;
    $error=$error??$mailError;
}

if($mode==='caixa'){
    $messages=array_values(array_filter($messages,function($mail) use ($folder){return (($mail['folder']??'inbox')===$folder);}));
}

$dashboardCounts=['total'=>0,'unread'=>0,'archive'=>0,'trash'=>0,'inbox'=>0];
if($mode==='dashboard'){
    $dashboardCounts['total']=count($allMessages);
    foreach($allMessages as $mail){
        $mailFolder=$mail['folder']??'inbox';
        if($mailFolder==='inbox'){$dashboardCounts['inbox']++;}
        elseif($mailFolder==='archive'){$dashboardCounts['archive']++;}
        elseif($mailFolder==='trash'){$dashboardCounts['trash']++;}
        if($mailFolder==='inbox' && empty($mail['is_read'])){$dashboardCounts['unread']++;}
    }
}


$auditRows=[];
$auditTotal=0;
$auditToday=0;
$auditUsers=0;
$auditFilterUser=trim((string)($_GET['usuario']??''));
$auditFilterAction=trim((string)($_GET['acao']??''));
$auditFilterDate=trim((string)($_GET['data']??''));
$auditSearch=trim((string)($_GET['busca']??''));
$auditUserOptions=[];
$auditActionOptions=[];
if($mode==='atividades'){
    $adb=audit_db();
    $auditUserOptions=$adb->query('SELECT DISTINCT username, display_name FROM audit_log ORDER BY display_name COLLATE NOCASE')->fetchAll();
    $auditActionOptions=$adb->query('SELECT DISTINCT action FROM audit_log ORDER BY action')->fetchAll(PDO::FETCH_COLUMN);
    $where=[]; $params=[];
    if($auditFilterUser!==''){ $where[]='username = ?'; $params[]=$auditFilterUser; }
    if($auditFilterAction!==''){ $where[]='action = ?'; $params[]=$auditFilterAction; }
    if($auditFilterDate!=='' && preg_match('/^\d{4}-\d{2}-\d{2}$/',$auditFilterDate)){ $where[]='date(created_at) = ?'; $params[]=$auditFilterDate; }
    if($auditSearch!==''){ $where[]='(display_name LIKE ? OR username LIKE ? OR details LIKE ?)'; $term='%'.$auditSearch.'%'; array_push($params,$term,$term,$term); }
    $sql='SELECT id, user_id, username, display_name, action, details, created_at FROM audit_log'.($where?' WHERE '.implode(' AND ',$where):'').' ORDER BY id DESC LIMIT 100';
    $stmt=$adb->prepare($sql); $stmt->execute($params); $auditRows=$stmt->fetchAll();
    $auditTotal=(int)$adb->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
    $auditToday=(int)$adb->query("SELECT COUNT(*) FROM audit_log WHERE date(created_at) = date('now')")->fetchColumn();
    $auditUsers=(int)$adb->query('SELECT COUNT(DISTINCT username) FROM audit_log')->fetchColumn();
}

$apiIsOnline=apiOnline();
$smtpIsOnline=smtpOnline();

?>

<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FakeID — Testes</title>

<style>
:root{--nav:#111c2f;--nav2:#182740;--blue:#2563eb;--blue2:#3b82f6;--bg:#f3f6fb;--card:#fff;--text:#101828;--muted:#667085;--line:#e4eaf2;--danger:#e5484d;--success:#16a34a}
*{box-sizing:border-box}html,body{min-height:100%}body{margin:0;font-family:Inter,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text)}a{color:inherit}.app{min-height:100vh;display:grid;grid-template-columns:260px 1fr}.sidebar{position:fixed;inset:0 auto 0 0;width:260px;background:linear-gradient(180deg,var(--nav),#14233a);color:#d8e2f1;padding:24px 14px;display:flex;flex-direction:column;z-index:20;box-shadow:8px 0 30px #0b12201a}.brand{font-size:30px;font-weight:800;color:#fff;padding:0 10px 24px;letter-spacing:-1px}.brand span{color:#4d91ff}.nav-label{font-size:11px;letter-spacing:.09em;color:#8091aa;font-weight:800;padding:20px 12px 8px}.side-link{display:flex;align-items:center;gap:12px;padding:12px 14px;margin:3px 0;border-radius:10px;text-decoration:none;color:#dbe5f4;font-weight:650;transition:.15s}.side-link:hover{background:#ffffff0c}.side-link.active{background:linear-gradient(135deg,#2475ed,#3b8cff);color:#fff;box-shadow:0 8px 20px #1765d62f}.side-icon{width:22px;text-align:center;font-size:17px}.sidebar-foot{margin-top:auto;background:#ffffff0a;border:1px solid #ffffff0b;border-radius:12px;padding:14px;font-size:12px;color:#aebbd0;line-height:1.7}.online{color:#53dc75;font-weight:800}.offline{color:#ff6b6b;font-weight:800}.status-dot.offline{background:#ef4444;box-shadow:0 0 0 4px #ef444418}.system-status{display:flex;align-items:center;gap:16px}.service-status{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:700;color:#475467}.service-status .mini-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 0 3px #22c55e14}.service-status.off .mini-dot{background:#ef4444;box-shadow:0 0 0 3px #ef444414}.service-status.off{color:#b42318}.shell{grid-column:2;min-width:0}.topbar{height:70px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:flex-end;padding:0 28px;position:sticky;top:0;z-index:10}.top-status{display:flex;align-items:center;gap:10px;font-size:13px;font-weight:700}.status-dot{width:9px;height:9px;background:#22c55e;border-radius:50%;box-shadow:0 0 0 4px #22c55e18}.profile{margin-left:26px;padding-left:26px;border-left:1px solid var(--line);display:flex;align-items:center;gap:10px}.avatar{width:36px;height:36px;border-radius:50%;background:#17243a;color:#fff;display:grid;place-items:center;font-weight:800}.profile small{display:block;color:var(--muted);margin-top:2px}.content{padding:30px;max-width:1500px;margin:auto}.page-head{display:flex;align-items:flex-start;justify-content:space-between;gap:18px;margin-bottom:22px}.page-head h1{font-size:26px;margin:0 0 6px;letter-spacing:-.4px}.muted,p.muted{color:var(--muted);margin:0 0 20px}.tabs{display:none}.card{background:var(--card);border:1px solid #e8edf4;border-radius:16px;padding:24px;margin:18px 0;box-shadow:0 5px 22px #1720330a}.card h2,.card h3{margin-top:0}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.field{background:#f8faff;border:1px solid var(--line);border-radius:11px;padding:15px;overflow-wrap:anywhere}.field small{display:block;color:#7a8799;text-transform:uppercase;letter-spacing:.04em;font-size:11px;font-weight:700;margin-bottom:7px}.field b{font-size:15px}.actions{display:flex;gap:9px;justify-content:flex-end;flex-wrap:wrap;margin-top:20px}.btn{display:inline-flex;align-items:center;justify-content:center;border:0;border-radius:9px;padding:10px 15px;text-decoration:none;background:var(--blue);color:#fff;font-weight:700;cursor:pointer;font:inherit;transition:.15s;box-shadow:0 3px 8px #2563eb1c}.btn:hover{filter:brightness(.97);transform:translateY(-1px)}.btn.secondary{background:#eef4ff;color:#2256a7;box-shadow:none}.btn.danger{background:#fff0f0;color:#b42318;box-shadow:none}.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:11px}table{border-collapse:collapse;width:100%}th,td{padding:13px 14px;border-bottom:1px solid var(--line);text-align:left}th{background:#f8faff;color:#536176;font-size:12px;text-transform:uppercase;letter-spacing:.03em}tr:last-child td{border-bottom:0}input,select,textarea{width:100%;padding:11px 12px;border:1px solid #d7deea;border-radius:9px;font:inherit;background:#fff;outline:none;transition:.15s}input:focus,select:focus,textarea:focus{border-color:#75a7f7;box-shadow:0 0 0 3px #2563eb12}label{display:block;font-weight:700;margin:12px 0 6px;font-size:13px}.alert,.ok{padding:13px 15px;border-radius:10px;margin:12px 0}.alert{background:#fff0f0;color:#9f2525;border:1px solid #ffd7d7}.ok{background:#ecfdf3;color:#18753a;border:1px solid #c7f0d5}.folder-tabs{display:flex;gap:8px;flex-wrap:wrap;margin:20px 0 8px}.folder-tab,.mail-filter{padding:9px 13px;border-radius:9px;text-decoration:none;background:#f0f3f8;color:#526174;font-weight:700;font-size:13px}.folder-tab.active{background:#17243a;color:#fff}.mail-filters{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0}.mail-filter.active{background:#e8f1ff;color:#1760cf}.inbox-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin:22px 0 10px}.inbox-count,.unread-count{border-radius:999px;padding:5px 10px;font-size:12px;font-weight:800}.inbox-count{background:#eef4ff;color:#1d4ed8}.unread-count{background:#2563eb;color:#fff}.mail-search{display:flex;gap:9px;align-items:center;margin:14px 0 18px}.mail-search input{flex:1}.mail-search .btn{white-space:nowrap}.mail-row{display:flex;align-items:center;gap:13px;border:1px solid var(--line);border-radius:11px;padding:14px 15px;margin:9px 0;text-decoration:none;color:inherit;background:#fff;transition:.15s}.mail-row:hover{border-color:#bdd1f3;background:#f8fbff;transform:translateY(-1px);box-shadow:0 5px 16px #1720330b}.mail-row.unread{background:#f4f8ff;border-color:#cbdcf7}.mail-row.unread .mail-summary strong,.mail-row.unread .mail-summary span{font-weight:750;color:#172033}.mail-dot{width:8px;height:8px;border-radius:50%;background:#2878f0;flex:0 0 8px}.mail-summary{min-width:0;flex:1}.mail-summary strong,.mail-summary span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.mail-summary span{color:#667085;margin-top:4px}.new-badge{display:inline-block!important;margin-top:6px;background:#2563eb;color:#fff!important;border-radius:999px;padding:3px 8px;font-size:10px;font-weight:800!important;width:max-content}.mail-date{color:#7b8798;font-size:12px;white-space:nowrap}.mail-arrow{font-size:21px;color:#9aa5b5}.reader-head{border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:20px}.reader-head h2{margin:12px 0;font-size:24px}.reader-meta{color:#667085;line-height:1.8}.reader-body{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.7;min-height:100px;background:#fbfcfe;border:1px solid var(--line);padding:20px;border-radius:12px}.back-link{display:inline-block;text-decoration:none;color:#2563eb;font-weight:700;margin-bottom:6px}.delete-form{margin:0}.identity-layout{display:grid;grid-template-columns:300px minmax(0,1fr);gap:20px;align-items:start}.identity-profile{background:linear-gradient(160deg,#14233a,#1c3150);color:#fff;border:0;position:sticky;top:90px;overflow:hidden}.identity-profile:before{content:"";position:absolute;width:180px;height:180px;border-radius:50%;background:#3b82f622;right:-70px;top:-60px}.identity-avatar{width:82px;height:82px;border-radius:22px;background:linear-gradient(135deg,#3b82f6,#2457c5);display:grid;place-items:center;font-size:32px;font-weight:850;box-shadow:0 12px 30px #07101f55;margin-bottom:18px;position:relative}.identity-profile h2{font-size:21px;margin:0 0 5px;position:relative}.identity-profile .profile-email{color:#b9c8dd;font-size:13px;overflow-wrap:anywhere;position:relative}.identity-badge{display:inline-flex;align-items:center;gap:7px;background:#22c55e18;color:#8cf0a7;border:1px solid #52db772b;border-radius:999px;padding:7px 10px;font-size:11px;font-weight:800;margin-top:16px;position:relative}.identity-badge:before{content:"";width:7px;height:7px;background:#53dc75;border-radius:50%}.identity-profile-meta{border-top:1px solid #ffffff16;margin-top:22px;padding-top:18px;display:grid;gap:13px;position:relative}.identity-profile-meta small{color:#8296b1;display:block;font-size:10px;text-transform:uppercase;letter-spacing:.07em;font-weight:800;margin-bottom:4px}.identity-profile-meta strong{font-size:13px;overflow-wrap:anywhere}.identity-main{min-width:0}.identity-main>.card:first-child{margin-top:0}.identity-section-head{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:18px}.identity-section-head h2{margin:0}.identity-section-head p{margin:4px 0 0;color:var(--muted);font-size:13px}.identity-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.identity-data{border:1px solid var(--line);border-radius:12px;padding:14px;background:#fbfcfe;min-width:0}.identity-data.wide{grid-column:1/-1}.identity-data-label{display:flex;align-items:center;justify-content:space-between;gap:8px;color:#7a8799;text-transform:uppercase;letter-spacing:.05em;font-size:10px;font-weight:800;margin-bottom:8px}.identity-data-value{font-size:14px;font-weight:750;overflow-wrap:anywhere}.copy-btn{border:0;background:#eaf2ff;color:#2563eb;border-radius:7px;padding:6px 9px;font-size:11px;font-weight:800;cursor:pointer;transition:.15s}.copy-btn:hover{background:#dbeafe}.copy-btn.copied{background:#dcfce7;color:#15803d}.identity-actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:18px}.purchase-title{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}.purchase-title h2{margin:0}.purchase-count{background:#eef4ff;color:#2563eb;border-radius:999px;padding:5px 10px;font-size:11px;font-weight:800}.inbox-workspace{display:grid;grid-template-columns:minmax(340px,42%) minmax(0,58%);border:1px solid var(--line);border-radius:16px;overflow:hidden;background:#fff;min-height:620px;margin-top:20px}.inbox-list-pane{border-right:1px solid var(--line);min-width:0;background:#fff}.inbox-list-top{padding:20px 20px 14px;border-bottom:1px solid var(--line)}.inbox-list-top .inbox-head{margin:0 0 12px}.inbox-list-top .mail-search{margin:12px 0}.inbox-list-top .mail-filters{margin:10px 0 0}.inbox-list-scroll{max-height:660px;overflow:auto}.inbox-list-scroll .mail-row{margin:0;border:0;border-bottom:1px solid var(--line);border-radius:0;padding:16px 18px;box-shadow:none;transform:none}.inbox-list-scroll .mail-row:hover{background:#f8fbff;border-color:var(--line);box-shadow:none;transform:none}.inbox-list-scroll .mail-row.selected{background:#eaf3ff;border-left:3px solid var(--blue);padding-left:15px}.mail-avatar{width:40px;height:40px;flex:0 0 40px;border-radius:50%;display:grid;place-items:center;background:#e7efff;color:#2563eb;font-weight:800;font-size:15px}.mail-row.unread .mail-avatar{background:#2563eb;color:#fff}.mail-preview{display:block!important;color:#8a96a8!important;font-size:12px!important;font-weight:500!important;margin-top:3px!important}.inbox-reader-pane{min-width:0;background:#fff;padding:24px}.reader-empty{height:100%;min-height:420px;display:grid;place-items:center;text-align:center;color:#8a96a8;padding:40px}.reader-empty-icon{width:64px;height:64px;border-radius:18px;background:#eef4ff;color:#2563eb;display:grid;place-items:center;font-size:28px;margin:0 auto 14px}.reader-toolbar{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding-bottom:18px;border-bottom:1px solid var(--line);margin-bottom:20px}.reader-toolbar h2{margin:0 0 6px;font-size:22px}.reader-toolbar .actions{margin:0;justify-content:flex-end}.reader-sender{display:flex;gap:12px;align-items:center;margin-bottom:18px}.reader-sender .mail-avatar{width:44px;height:44px;flex-basis:44px}.reader-sender small{display:block;color:var(--muted);margin-top:3px;overflow-wrap:anywhere}.reader-info{margin-top:18px;border:1px solid var(--line);border-radius:12px;padding:16px;background:#fbfcfe}.reader-info h4{margin:0 0 12px}.reader-info-grid{display:grid;grid-template-columns:120px 1fr;gap:9px 14px;font-size:13px}.reader-info-grid span:nth-child(odd){color:#667085;font-weight:700}.reader-info-grid span:nth-child(even){overflow-wrap:anywhere}.composer-toggle{margin-left:auto}.composer-box{margin-top:14px;padding:16px;border:1px solid var(--line);border-radius:12px;background:#f8faff}.folder-tabs.compact{margin:0 0 14px}.folder-tabs.compact .folder-tab{padding:8px 11px}.dashboard-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:4px 0 24px}.stat-card{background:#fff;border:1px solid var(--line);border-radius:16px;padding:20px;display:flex;align-items:center;gap:16px;box-shadow:0 5px 22px #1720330a}.stat-icon{width:48px;height:48px;border-radius:13px;display:grid;place-items:center;background:#edf4ff;color:#2563eb;font-size:22px;flex:0 0 48px}.stat-card:nth-child(2) .stat-icon{background:#fff7e8;color:#d97706}.stat-card:nth-child(3) .stat-icon{background:#eefbf3;color:#16a34a}.stat-card:nth-child(4) .stat-icon{background:#fff0f0;color:#dc2626}.stat-value{font-size:28px;font-weight:850;letter-spacing:-.6px;line-height:1}.stat-label{font-size:12px;color:var(--muted);font-weight:700;margin-top:7px}.dashboard-panels{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(280px,.8fr);gap:18px}.activity-list{border:1px solid var(--line);border-radius:12px;overflow:hidden}.activity-item{display:flex;align-items:center;gap:13px;padding:14px 16px;border-bottom:1px solid var(--line);text-decoration:none}.activity-item:last-child{border-bottom:0}.activity-item:hover{background:#f8fbff}.activity-main{min-width:0;flex:1}.activity-main strong,.activity-main span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.activity-main span{font-size:12px;color:var(--muted);margin-top:4px}.quick-actions{display:grid;gap:10px}.quick-action{display:flex;align-items:center;gap:12px;padding:14px;border:1px solid var(--line);border-radius:12px;text-decoration:none;font-weight:750;background:#fff}.quick-action:hover{border-color:#bdd1f3;background:#f8fbff}.quick-action .stat-icon{width:38px;height:38px;flex-basis:38px;font-size:17px}.dashboard-welcome{background:linear-gradient(135deg,#17243a,#233b62);color:#fff;border:0;overflow:hidden;position:relative}.dashboard-welcome:after{content:'';position:absolute;width:220px;height:220px;border-radius:50%;background:#3b82f62b;right:-55px;top:-95px}.dashboard-welcome h2{position:relative;z-index:1;margin-bottom:8px}.dashboard-welcome p{position:relative;z-index:1;color:#c7d4e8;margin:0;max-width:650px}.empty-activity{padding:28px;text-align:center;color:var(--muted)}footer{text-align:center;color:#8b96a8;padding:8px 25px 30px;font-size:12px}
@media(max-width:1100px){.dashboard-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-panels{grid-template-columns:1fr}.inbox-workspace{grid-template-columns:minmax(310px,45%) minmax(0,55%)}.reader-toolbar{display:block}.reader-toolbar .actions{justify-content:flex-start;margin-top:14px}}
.profile-user{min-width:0}.profile-user strong,.profile-user small{display:block;max-width:180px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.logout-link{margin-left:8px;padding:8px 10px;border-radius:8px;text-decoration:none;color:#b42318;background:#fff0f0;font-size:12px;font-weight:800}.logout-link:hover{background:#fee2e2}html[data-theme="dark"] .logout-link{background:#3a1d25;color:#ff9caa}html[data-theme="dark"] .logout-link:hover{background:#4a222d}
@media(max-width:900px){.app{grid-template-columns:78px 1fr}.sidebar{width:78px;padding:20px 9px}.brand{font-size:0;text-align:center;padding:0 0 22px}.brand:after{content:'F';font-size:26px}.brand span,.nav-label,.side-link span:not(.side-icon),.sidebar-foot{display:none}.side-link{justify-content:center;padding:13px 8px}.side-icon{font-size:19px}.content{padding:22px}.profile>div:last-child{display:none}}
@media(max-width:760px){.inbox-workspace{display:block}.inbox-list-pane{border-right:0}.inbox-reader-pane{border-top:1px solid var(--line)}.inbox-list-scroll{max-height:430px}}
@media(max-width:650px){.dashboard-grid{grid-template-columns:1fr}.app{display:block}.sidebar{position:static;width:100%;height:auto;display:flex;flex-direction:row;overflow:auto;padding:8px}.brand,.nav-label,.sidebar-foot{display:none}.side-link{min-width:48px;margin:0}.side-link span:not(.side-icon){display:none}.shell{grid-column:auto}.topbar{height:58px;padding:0 14px}.profile{margin-left:14px;padding-left:14px}.content{padding:16px}.grid{grid-template-columns:1fr}.page-head{display:block}.mail-date{display:none}.mail-row{align-items:flex-start}.mail-search{flex-wrap:wrap}.mail-search input{flex-basis:100%}}

@media(max-width:980px){.identity-layout{grid-template-columns:1fr}.identity-profile{position:relative;top:auto}.identity-fields{grid-template-columns:1fr}.identity-data.wide{grid-column:auto}.batch-layout{grid-template-columns:1fr}.batch-generator{position:relative;top:auto}.batch-summary{grid-template-columns:1fr}.export-box{align-items:flex-start;flex-direction:column}}

.settings-grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(300px,.65fr);gap:18px;align-items:start}.settings-stack{display:grid;gap:18px}.settings-stack .card,.settings-side .card{margin:0}.settings-side{display:grid;gap:18px;position:sticky;top:88px}.settings-title{display:flex;align-items:center;gap:12px;margin-bottom:18px}.settings-title .settings-icon{width:42px;height:42px;border-radius:12px;background:#edf4ff;color:#2563eb;display:grid;place-items:center;font-size:20px;font-weight:800}.settings-title h2{margin:0;font-size:18px}.settings-title p{margin:4px 0 0;color:var(--muted);font-size:13px}.setting-row{display:grid;grid-template-columns:minmax(150px,.8fr) minmax(0,1.2fr);gap:18px;padding:14px 0;border-top:1px solid var(--line);align-items:center}.setting-row:first-of-type{border-top:0}.setting-label{font-size:13px;color:var(--muted);font-weight:700}.setting-value{font-weight:750;overflow-wrap:anywhere}.setting-code{font-family:Consolas,monospace;background:#f6f8fb;border:1px solid var(--line);padding:8px 10px;border-radius:8px;font-size:13px}.service-card{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px;border:1px solid var(--line);border-radius:12px;margin-top:10px;background:#fbfcfe}.service-card strong{display:block}.service-card small{display:block;color:var(--muted);margin-top:4px}.status-pill{display:inline-flex;align-items:center;gap:7px;padding:7px 10px;border-radius:999px;font-size:12px;font-weight:800;background:#ecfdf3;color:#18753a}.status-pill.off{background:#fff0f0;color:#b42318}.status-pill:before{content:'';width:7px;height:7px;border-radius:50%;background:#22c55e}.status-pill.off:before{background:#ef4444}.readonly-note{background:#f7f9fc;border:1px dashed #cfd8e6;border-radius:12px;padding:14px;color:#59677a;font-size:13px;line-height:1.6}.future-option{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:13px 0;border-top:1px solid var(--line)}.future-option:first-of-type{border-top:0}.future-option small{display:block;color:var(--muted);margin-top:3px}.future-tag{font-size:11px;font-weight:800;color:#2563eb;background:#edf4ff;padding:6px 8px;border-radius:999px;white-space:nowrap}@media(max-width:900px){.settings-grid{grid-template-columns:1fr}.settings-side{position:static}}@media(max-width:600px){.setting-row{grid-template-columns:1fr;gap:6px}}

/* Etapa 8 — tema claro/escuro */
.theme-toggle{display:inline-flex;align-items:center;gap:4px;padding:4px;background:#eef2f7;border:1px solid var(--line);border-radius:10px;margin-left:18px}
.theme-choice{border:0;background:transparent;color:#667085;border-radius:7px;padding:7px 10px;font:inherit;font-size:12px;font-weight:800;cursor:pointer;transition:.15s}.theme-choice.active{background:#fff;color:#1d4ed8;box-shadow:0 2px 8px #17203312}.theme-choice:hover{color:#2563eb}
.theme-setting{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px;border:1px solid var(--line);border-radius:12px;background:#fbfcfe}.theme-setting small{display:block;color:var(--muted);margin-top:4px}.theme-setting .theme-toggle{margin-left:0;flex:0 0 auto}
html[data-theme="dark"]{color-scheme:dark;--bg:#0b1220;--card:#121c2d;--text:#e8eef8;--muted:#93a4ba;--line:#26364d;--blue:#3b82f6;--blue2:#60a5fa;--danger:#fb7185;--success:#4ade80}
html[data-theme="dark"] body{background:var(--bg);color:var(--text)}
html[data-theme="dark"] .topbar{background:#0f1929;border-color:var(--line)}

.users-toolbar{display:flex;justify-content:space-between;align-items:center;gap:14px;margin-bottom:14px}.user-form-card{border:1px solid var(--line);border-radius:14px;padding:18px;background:#fbfcfe;margin:14px 0 20px}.user-form-card h3{margin:0 0 4px}.user-form-card p{margin:0 0 12px}.user-form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px}.user-form-actions{display:flex;gap:9px;justify-content:flex-end;align-items:end;margin-top:14px}.user-actions{display:flex;gap:7px;flex-wrap:wrap}.btn.small{padding:7px 10px;font-size:12px}.self-protected{font-size:11px;color:var(--muted);font-weight:700;padding:7px 4px;white-space:nowrap}.password-box{margin-top:10px;padding-top:14px;border-top:1px solid var(--line)}@media(max-width:700px){.user-form-grid{grid-template-columns:1fr}.users-toolbar{align-items:flex-start;flex-direction:column}}
.users-summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:4px 0 18px}.user-stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}.user-stat strong{display:block;font-size:25px;margin-bottom:5px}.user-stat span{color:var(--muted);font-size:12px;font-weight:700}.users-table .user-cell{display:flex;align-items:center;gap:11px}.user-mini-avatar{width:36px;height:36px;border-radius:10px;background:#eaf2ff;color:#2563eb;display:grid;place-items:center;font-weight:850;flex:0 0 36px}.user-cell small{display:block;color:var(--muted);margin-top:3px}.role-pill{display:inline-flex;align-items:center;border-radius:999px;padding:6px 10px;font-size:11px;font-weight:800;background:#eef4ff;color:#2563eb}.role-pill.user{background:#f2f4f7;color:#596579}.status-pill-user{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:800;color:#15803d}.status-pill-user:before{content:'';width:7px;height:7px;border-radius:50%;background:#22c55e}.users-note{display:flex;gap:12px;align-items:flex-start;background:#f8faff;border:1px solid var(--line);border-radius:12px;padding:15px;margin-top:16px;color:var(--muted);font-size:13px;line-height:1.6}.users-note strong{color:var(--text)}
@media(max-width:700px){.users-summary{grid-template-columns:1fr}.users-table th:nth-child(4),.users-table td:nth-child(4){display:none}}
html[data-theme="dark"] .user-form-card{background:#0f1929}html[data-theme="dark"] .user-mini-avatar{background:#132a49;color:#8bb8ff}html[data-theme="dark"] .role-pill{background:#132a49;color:#8bb8ff}html[data-theme="dark"] .role-pill.user{background:#1b2637;color:#aab7c8}html[data-theme="dark"] .users-note{background:#101a2a}

html[data-theme="dark"] .sidebar{background:linear-gradient(180deg,#09111f,#0d1a2d);box-shadow:8px 0 30px #00000030}
html[data-theme="dark"] .card,html[data-theme="dark"] .stat-card,html[data-theme="dark"] .quick-action,html[data-theme="dark"] .mail-row,html[data-theme="dark"] .inbox-workspace,html[data-theme="dark"] .inbox-list-pane,html[data-theme="dark"] .inbox-reader-pane{background:var(--card);border-color:var(--line);box-shadow:0 5px 22px #00000018}
html[data-theme="dark"] .field,html[data-theme="dark"] .identity-data,html[data-theme="dark"] .reader-body,html[data-theme="dark"] .reader-info,html[data-theme="dark"] .composer-box,html[data-theme="dark"] .theme-setting{background:#0f1929;border-color:var(--line)}
html[data-theme="dark"] input,html[data-theme="dark"] select,html[data-theme="dark"] textarea{background:#0d1726;color:var(--text);border-color:#31435d}
html[data-theme="dark"] input::placeholder,html[data-theme="dark"] textarea::placeholder{color:#6f8198}
html[data-theme="dark"] th{background:#0f1929;color:#a9b8cb}html[data-theme="dark"] td,html[data-theme="dark"] th{border-color:var(--line)}
html[data-theme="dark"] .folder-tab,html[data-theme="dark"] .mail-filter{background:#17243a;color:#aebdd0}html[data-theme="dark"] .folder-tab.active{background:#2f6fdb;color:#fff}html[data-theme="dark"] .mail-filter.active{background:#18345f;color:#7db2ff}
html[data-theme="dark"] .mail-row:hover,html[data-theme="dark"] .activity-item:hover,html[data-theme="dark"] .quick-action:hover,html[data-theme="dark"] .inbox-list-scroll .mail-row:hover{background:#152238}
html[data-theme="dark"] .mail-row.unread{background:#14233a;border-color:#29466d}html[data-theme="dark"] .mail-row.unread .mail-summary strong,html[data-theme="dark"] .mail-row.unread .mail-summary span{color:#eef5ff}html[data-theme="dark"] .inbox-list-scroll .mail-row.selected{background:#17325a}
html[data-theme="dark"] .mail-avatar{background:#1c365c;color:#78adff}html[data-theme="dark"] .mail-row.unread .mail-avatar{background:#2f75e8;color:#fff}
html[data-theme="dark"] .btn.secondary{background:#172b49;color:#8bb8ff}html[data-theme="dark"] .btn.danger{background:#3a1820;color:#ff9aa9}
html[data-theme="dark"] .copy-btn,html[data-theme="dark"] .copy-mini{background:#18345f;color:#8bb8ff}html[data-theme="dark"] .copy-btn.copied,html[data-theme="dark"] .copy-mini.copied{background:#123822;color:#77e49a}
html[data-theme="dark"] .inbox-count,html[data-theme="dark"] .purchase-count{background:#18345f;color:#8bb8ff}
html[data-theme="dark"] .stat-card:nth-child(1) .stat-icon,html[data-theme="dark"] .reader-empty-icon{background:#18345f;color:#79adff}html[data-theme="dark"] .stat-card:nth-child(2) .stat-icon{background:#3a2b12;color:#fbbf24}html[data-theme="dark"] .stat-card:nth-child(3) .stat-icon{background:#123822;color:#6ee790}html[data-theme="dark"] .stat-card:nth-child(4) .stat-icon{background:#3a1820;color:#ff8b9d}
html[data-theme="dark"] .dashboard-welcome{background:linear-gradient(135deg,#101d31,#17325a)}
html[data-theme="dark"] .service-card,html[data-theme="dark"] .future-option,html[data-theme="dark"] .setting-row{border-color:var(--line)}
html[data-theme="dark"] .readonly-note{background:#10253a;border-color:#1e4569;color:#a9c9e8}
html[data-theme="dark"] .theme-toggle{background:#0b1422;border-color:#2b3b52}html[data-theme="dark"] .theme-choice{color:#91a2b8}html[data-theme="dark"] .theme-choice.active{background:#1d3557;color:#8bb8ff;box-shadow:none}
html[data-theme="dark"] .service-status{color:#b8c5d6}html[data-theme="dark"] .profile{border-color:var(--line)}html[data-theme="dark"] footer{color:#718198}
html[data-theme="dark"] code{color:#9fc3ff}
@media(max-width:780px){.theme-toggle.top-theme{margin-left:10px}.theme-choice{padding:6px 8px}.theme-choice .theme-text{display:none}}
</style><script>(function(){try{var t=localStorage.getItem("fakeid-theme");if(t!=="dark"&&t!=="light")t="light";document.documentElement.setAttribute("data-theme",t)}catch(e){document.documentElement.setAttribute("data-theme","light")}})();</script></head><body><div class="app">
<aside class="sidebar">
    <div class="brand">Fake<span>ID</span></div>
    <a class="side-link <?= $mode==='dashboard'?'active':'' ?>" href="?modo=dashboard"><span class="side-icon">⌂</span><span>Dashboard</span></a>
    <div class="nav-label">IDENTIDADES</div>
    <a class="side-link <?= $mode==='individual'?'active':'' ?>" href="?modo=individual"><span class="side-icon">◆</span><span>Individual</span></a>
    <a class="side-link <?= $mode==='massa'?'active':'' ?>" href="?modo=massa"><span class="side-icon">♟</span><span>Em massa</span></a>
    <div class="nav-label">MENSAGENS</div>
    <a class="side-link <?= $mode==='caixa' && $folder==='inbox'?'active':'' ?>" href="?modo=caixa&pasta=inbox"><span class="side-icon">✉</span><span>Caixa de entrada</span></a>
    <a class="side-link <?= $mode==='caixa' && $folder==='archive'?'active':'' ?>" href="?modo=caixa&pasta=archive"><span class="side-icon">▣</span><span>Arquivadas</span></a>
    <a class="side-link <?= $mode==='caixa' && $folder==='trash'?'active':'' ?>" href="?modo=caixa&pasta=trash"><span class="side-icon">♜</span><span>Lixeira</span></a>
    <div class="nav-label">SISTEMA</div>
    <?php if(is_admin()): ?><a class="side-link <?= $mode==='usuarios'?'active':'' ?>" href="?modo=usuarios"><span class="side-icon">♟</span><span>Usuários</span></a><?php endif; ?>
    <?php if(is_admin()): ?><a class="side-link <?= $mode==='atividades'?'active':'' ?>" href="?modo=atividades"><span class="side-icon">≡</span><span>Atividades</span></a><?php endif; ?>
    <a class="side-link <?= $mode==='config'?'active':'' ?>" href="?modo=config"><span class="side-icon">⚙</span><span>Configurações</span></a>
    <a class="side-link" href="#" onclick="return false"><span class="side-icon">ⓘ</span><span>Sobre</span></a>
    <div class="sidebar-foot"><div><span class="<?= $apiIsOnline?'online':'offline' ?>">●</span> API Local <?= $apiIsOnline?'Online':'Offline' ?></div><div><span class="<?= $smtpIsOnline?'online':'offline' ?>">●</span> SMTP Local <?= $smtpIsOnline?'Online':'Offline' ?></div><div>API 127.0.0.1:5001</div><div>SMTP 127.0.0.1:1025</div></div>
</aside>
<div class="shell">
<header class="topbar"><div class="system-status"><div class="top-status"><span class="status-dot <?= $apiIsOnline?'':'offline' ?>"></span> API <?= $apiIsOnline?'Online':'Offline' ?></div><div class="service-status <?= $smtpIsOnline?'':'off' ?>"><span class="mini-dot"></span> SMTP <?= $smtpIsOnline?'Online':'Offline' ?></div></div><div class="theme-toggle top-theme" role="group" aria-label="Tema"><button type="button" class="theme-choice" data-theme-choice="light" title="Tema claro">☀ <span class="theme-text">Claro</span></button><button type="button" class="theme-choice" data-theme-choice="dark" title="Tema escuro">◐ <span class="theme-text">Escuro</span></button></div><div class="profile"><div class="avatar"><?=h(strtoupper(substr((string)($authUser['display_name']??'U'),0,1)))?></div><div class="profile-user"><strong><?=h($authUser['display_name']??'Usuário')?></strong><small>@<?=h($authUser['username']??'usuario')?> · <?= (($authUser['role']??'user') === 'admin') ? 'Administrador' : 'Usuário' ?></small></div><a class="logout-link" href="logout.php" title="Sair da conta">Sair</a></div></header>
<main class="content">
<?php
$pageTitles=['dashboard'=>'Dashboard','individual'=>'Identidade individual','massa'=>'Geração em massa','caixa'=>'Mensagens','config'=>'Configurações','usuarios'=>'Usuários','atividades'=>'Atividades'];
$pageDescriptions=['dashboard'=>'Visão geral do ambiente local de testes.','individual'=>'Identidades sintéticas para testes de software.','massa'=>'Identidades sintéticas para testes de software.','caixa'=>'Gerencie as mensagens simuladas do ambiente local.','config'=>'Consulte a configuração e o estado do ambiente FakeID.','usuarios'=>'Gerencie quem possui acesso ao ambiente local do FakeID.','atividades'=>'Histórico administrativo das ações realizadas no ambiente local.'];
?>
<div class="page-head"><div><h1><?=h($pageTitles[$mode]??'FakeID')?></h1><p class="muted"><?=h($pageDescriptions[$mode]??'')?></p></div></div>
<nav class="tabs"><a class="<?= $mode==='individual'?'active':'' ?>" href="?modo=individual">Individual</a><a class="<?= $mode==='massa'?'active':'' ?>" href="?modo=massa">Em massa</a><a class="<?= $mode==='caixa'?'active':'' ?>" href="?modo=caixa">Caixa de entrada</a></nav>

<?php if($error):?><div class="alert"><?=h($error)?></div><?php endif;?>

<?php if($notice):?><div class="ok"><?=h($notice)?></div><?php endif;?>

<?php if($mode==='dashboard'): ?>

<div class="card dashboard-welcome"><h2>Bem-vindo ao FakeID</h2><p>Gerencie identidades sintéticas e acompanhe as mensagens do ambiente local em um único painel.</p></div>

<div class="dashboard-grid">
    <div class="stat-card"><div class="stat-icon">✉</div><div><div class="stat-value"><?=h($dashboardCounts['total'])?></div><div class="stat-label">Total de mensagens</div></div></div>
    <div class="stat-card"><div class="stat-icon">●</div><div><div class="stat-value"><?=h($dashboardCounts['unread'])?></div><div class="stat-label">Não lidas na entrada</div></div></div>
    <div class="stat-card"><div class="stat-icon">▣</div><div><div class="stat-value"><?=h($dashboardCounts['archive'])?></div><div class="stat-label">Arquivadas</div></div></div>
    <div class="stat-card"><div class="stat-icon">♜</div><div><div class="stat-value"><?=h($dashboardCounts['trash'])?></div><div class="stat-label">Na lixeira</div></div></div>
</div>

<div class="dashboard-panels">
    <div class="card" style="margin:0"><div class="inbox-head"><h2 style="margin:0">Atividade recente</h2><a class="btn secondary" href="?modo=caixa&pasta=inbox">Abrir mensagens</a></div>
        <div class="activity-list">
        <?php $recent=array_slice($allMessages,0,5); if(!$recent): ?>
            <div class="empty-activity">Nenhuma mensagem recebida ainda.</div>
        <?php else: foreach($recent as $mail): ?>
            <?php $recentFolder=$mail['folder']??'inbox'; $recentInitial=strtoupper(function_exists('mb_substr')?mb_substr((string)($mail['sender']??'M'),0,1,'UTF-8'):substr((string)($mail['sender']??'M'),0,1)); ?>
            <a class="activity-item" href="?modo=caixa&pasta=<?=rawurlencode($recentFolder)?>&mensagem=<?=urlencode((string)$mail['id'])?>"><span class="mail-avatar"><?=h($recentInitial?:'M')?></span><span class="activity-main"><strong><?=h($mail['subject']??'Sem assunto')?></strong><span><?=h($mail['sender']??'Remetente')?> • <?=h($mail['created_at']??'')?></span></span><?php if(empty($mail['is_read'])):?><span class="new-badge">NOVA</span><?php endif;?></a>
        <?php endforeach; endif; ?>
        </div>
    </div>
    <div class="card" style="margin:0"><h2>Ações rápidas</h2><p class="muted">Atalhos para as áreas mais usadas.</p><div class="quick-actions">
        <a class="quick-action" href="?modo=individual&novo=1"><span class="stat-icon">◆</span><span>Gerar nova identidade</span></a>
        <a class="quick-action" href="?modo=massa"><span class="stat-icon">♟</span><span>Geração em massa</span></a>
        <a class="quick-action" href="?modo=caixa&pasta=inbox"><span class="stat-icon">✉</span><span>Caixa de entrada <small style="display:block;color:var(--muted);margin-top:3px"><?=h($dashboardCounts['inbox'])?> mensagens</small></span></a>
    </div></div>
</div>

<?php elseif($mode==='individual'): ?>

<?php if($identity): ?>
<?php $identityInitial=strtoupper(function_exists('mb_substr')?mb_substr((string)($identity['nome']??'F'),0,1,'UTF-8'):substr((string)($identity['nome']??'F'),0,1)); ?>
<div class="identity-layout">
    <aside class="card identity-profile">
        <div class="identity-avatar"><?=h($identityInitial?:'F')?></div>
        <h2><?=h($identity['nome']??'Identidade de teste')?></h2>
        <div class="profile-email"><?=h($identity['email']??'')?></div>
        <div class="identity-badge">Identidade sintética ativa</div>
        <div class="identity-profile-meta">
            <div><small>Ambiente</small><strong>Local de testes</strong></div>
            <div><small>Status do e-mail</small><strong><?=h($identity['status_email']??'Disponível')?></strong></div>
            <div><small>Compras simuladas</small><strong><?=count($identity['historico']??[])?> registros</strong></div>
        </div>
    </aside>
    <section class="identity-main">
        <div class="card">
            <div class="identity-section-head"><div><h2>Dados da identidade</h2><p>Informações sintéticas geradas exclusivamente para testes.</p></div><a class="btn" href="?modo=individual&novo=1">Gerar nova</a></div>
            <div class="identity-fields">
                <?php foreach(['nome'=>'Nome completo','email'=>'E-mail local de teste','cpf'=>'Identificador sintético','cartao'=>'Cartão fictício','status_email'=>'Status'] as $key=>$label): ?>
                <div class="identity-data <?= $key==='email'?'wide':'' ?>">
                    <div class="identity-data-label"><span><?=h($label)?></span><button type="button" class="copy-btn" data-copy="<?=h($identity[$key]??'')?>" data-audit-field="<?=h(['nome'=>'nome','email'=>'email','cpf'=>'identificador','cartao'=>'cartao','status_email'=>'status'][$key]??'')?>">Copiar</button></div>
                    <div class="identity-data-value"><?=h($identity[$key]??'')?></div>
                </div>
                <?php endforeach; ?>
            </div>
            <div class="identity-actions"><a class="btn secondary" href="?modo=caixa&pasta=inbox">Abrir caixa de entrada</a></div>
        </div>
        <div class="card">
            <div class="purchase-title"><h2>Histórico de compras</h2><span class="purchase-count"><?=count($identity['historico']??[])?> compras</span></div>
            <div class="tablewrap"><table><thead><tr><th>Produto</th><th>Valor</th><th>Data</th></tr></thead><tbody><?php foreach(($identity['historico']??[]) as $purchase):?><tr><td><?=h($purchase['item'])?></td><td>R$ <?=number_format($purchase['valor'],2,',','.')?></td><td><?=h(date('d/m/Y',strtotime($purchase['data'])))?></td></tr><?php endforeach;?></tbody></table></div>
        </div>
    </section>
</div>
<?php else: ?>
<div class="card"><h2>Nenhuma identidade disponível</h2><p class="muted">A API precisa estar online para gerar uma identidade sintética.</p><a class="btn" href="?modo=individual&novo=1">Tentar gerar</a></div>
<?php endif; ?>

<?php elseif($mode==='massa'): ?>

<div class="batch-layout">
    <aside class="card batch-generator">
        <span class="test-pill">AMBIENTE SINTÉTICO</span>
        <h2 style="margin-top:14px">Novo lote</h2>
        <p class="muted">Crie várias identidades fictícias de uma vez para testes locais de software.</p>
        <form method="get">
            <input type="hidden" name="modo" value="massa"><input type="hidden" name="gerar" value="1">
            <label for="quantidade">Quantidade de identidades</label>
            <select name="quantidade" id="quantidade"><?php foreach($allowed as $n):?><option value="<?=$n?>" <?=$qty===$n?'selected':''?>><?=$n?> identidades</option><?php endforeach;?></select>
            <div class="batch-number"><?=h($qty)?></div><div class="muted" style="font-size:12px">registros no próximo lote</div>
            <button class="btn" style="width:100%;margin-top:18px">Gerar novo lote</button>
        </form>
        <div class="batch-note"><strong>Somente para testes.</strong><br>IDs usam prefixo TEST, cartões são fictícios e os e-mails utilizam domínio reservado <code>.test</code>.</div>
    </aside>
    <section>
    <?php if($items): ?>
        <?php $purchaseTotal=0; foreach($items as $batchItem){$purchaseTotal+=count($batchItem['historico']??[]);} ?>
        <div class="batch-summary">
            <div class="batch-summary-item"><small>Identidades</small><strong><?=count($items)?></strong></div>
            <div class="batch-summary-item"><small>Compras simuladas</small><strong><?=h($purchaseTotal)?></strong></div>
            <div class="batch-summary-item"><small>Formato</small><strong style="font-size:15px">TEST / .test</strong></div>
        </div>
        <div class="card" style="margin-top:0">
            <div class="batch-table-head"><div><h2>Lote gerado</h2><p><?=count($items)?> identidades sintéticas prontas para uso.</p></div><span class="test-pill">DADOS DE TESTE</span></div>
            <div class="tablewrap"><table><thead><tr><th>#</th><th>Nome</th><th>E-mail</th><th>ID teste</th><th>Cartão fictício</th><th>Compras</th></tr></thead><tbody>
            <?php foreach($items as $i=>$item):?><tr>
                <td><strong><?=($i+1)?></strong></td>
                <td><?=h($item['nome'])?></td>
                <td><span class="batch-email"><?=h($item['email'])?></span><button type="button" class="copy-mini" data-copy="<?=h($item['email'])?>" data-audit-field="email">Copiar</button></td>
                <td><span class="batch-id"><?=h($item['cpf'])?></span><button type="button" class="copy-mini" data-copy="<?=h($item['cpf'])?>" data-audit-field="identificador">Copiar</button></td>
                <td><span class="batch-id"><?=h($item['cartao'])?></span><button type="button" class="copy-mini" data-copy="<?=h($item['cartao'])?>" data-audit-field="cartao">Copiar</button></td>
                <td><?=count($item['historico']??[])?></td>
            </tr><?php endforeach;?></tbody></table></div>
            <div class="export-box"><div><strong>Exportar lote</strong><p>Salve os dados sintéticos em um formato adequado ao seu teste.</p></div><div class="export-actions"><a class="btn secondary" href="?modo=massa&exportar=json">Exportar JSON</a><a class="btn" href="?modo=massa&exportar=csv">Exportar CSV</a></div></div>
        </div>
    <?php else: ?>
        <div class="card batch-empty"><div><div class="batch-empty-icon">♟</div><h2>Nenhum lote gerado</h2><p>Escolha a quantidade ao lado e gere identidades sintéticas para começar.</p></div></div>
    <?php endif; ?>
    </section>
</div>

<?php elseif($mode==='usuarios'): ?>

<?php
$totalUsers=count($users);
$totalAdmins=count(array_filter($users,fn($u)=>(($u['role']??'user')==='admin')));
$totalRegular=$totalUsers-$totalAdmins;
$editId=(int)($_GET['editar']??0);
$editUser=null;
if($editId>0){foreach($users as $u){if((int)$u['id']===$editId){$editUser=$u;break;}}}
$showNew=isset($_GET['novo']);
?>
<div class="users-summary">
    <div class="user-stat"><strong><?=h($totalUsers)?></strong><span>Usuários cadastrados</span></div>
    <div class="user-stat"><strong><?=h($totalAdmins)?></strong><span>Administradores</span></div>
    <div class="user-stat"><strong><?=h($totalRegular)?></strong><span>Usuários comuns</span></div>
</div>

<div class="card">
    <div class="users-toolbar">
        <div><h2 style="margin:0">Contas do FakeID</h2><p class="muted" style="margin:6px 0 0">Crie contas e gerencie dados, função e senha dos usuários locais.</p></div>
        <a class="btn" href="?modo=usuarios&novo=1">+ Novo usuário</a>
    </div>

    <?php if($showNew): ?>
    <div class="user-form-card">
        <h3>Novo usuário</h3><p class="muted">Crie uma nova conta local. A senha nunca será exibida depois de salva.</p>
        <form method="post" action="?modo=usuarios&novo=1">
            <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="create_user">
            <div class="user-form-grid">
                <div><label>Nome</label><input name="display_name" maxlength="80" required placeholder="Nome do usuário"></div>
                <div><label>Usuário</label><input name="username" maxlength="32" required placeholder="ex: operador.teste" autocomplete="off"></div>
                <div><label>Senha</label><input type="password" name="password" minlength="8" required autocomplete="new-password" placeholder="Mínimo de 8 caracteres"></div>
                <div><label>Função</label><select name="role"><option value="user">Usuário</option><option value="admin">Administrador</option></select></div>
            </div>
            <div class="user-form-actions"><a class="btn secondary" href="?modo=usuarios">Cancelar</a><button class="btn" type="submit">Criar usuário</button></div>
        </form>
    </div>
    <?php endif; ?>

    <?php if($editUser): ?>
    <div class="user-form-card">
        <h3>Editar <?=h($editUser['display_name'])?></h3><p class="muted">Atualize os dados da conta ou defina uma nova senha.</p>
        <form method="post">
            <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="edit_user"><input type="hidden" name="user_id" value="<?=h($editUser['id'])?>">
            <div class="user-form-grid">
                <div><label>Nome</label><input name="display_name" maxlength="80" required value="<?=h($editUser['display_name'])?>"></div>
                <div><label>Usuário</label><input name="username" maxlength="32" required value="<?=h($editUser['username'])?>"></div>
                <div><label>Função</label><select name="role"><option value="user" <?=($editUser['role']??'user')==='user'?'selected':''?>>Usuário</option><option value="admin" <?=($editUser['role']??'user')==='admin'?'selected':''?>>Administrador</option></select></div>
            </div>
            <div class="user-form-actions"><a class="btn secondary" href="?modo=usuarios">Cancelar</a><button class="btn" type="submit">Salvar alterações</button></div>
        </form>
        <div class="password-box">
            <form method="post">
                <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="reset_password"><input type="hidden" name="user_id" value="<?=h($editUser['id'])?>">
                <div class="user-form-grid"><div><label>Nova senha</label><input type="password" name="password" minlength="8" required autocomplete="new-password" placeholder="Mínimo de 8 caracteres"></div></div>
                <div class="user-form-actions"><button class="btn secondary" type="submit">Redefinir senha</button></div>
            </form>
        </div>
    </div>
    <?php elseif($editId>0): ?>
        <div class="alert">Usuário não encontrado.</div>
    <?php endif; ?>

    <div class="tablewrap">
        <table class="users-table">
            <thead><tr><th>Usuário</th><th>Função</th><th>Status</th><th>Criado em</th><th>Ações</th></tr></thead>
            <tbody>
            <?php foreach($users as $user): ?>
                <tr>
                    <td><div class="user-cell"><div class="user-mini-avatar"><?=h(strtoupper(substr((string)$user['display_name'],0,1)))?></div><div><strong><?=h($user['display_name'])?></strong><small>@<?=h($user['username'])?><?= ((int)$user['id']===(int)$authUser['id'])?' · você':'' ?></small></div></div></td>
                    <td><span class="role-pill <?= (($user['role']??'user')==='admin')?'':'user' ?>"><?= (($user['role']??'user')==='admin')?'Administrador':'Usuário' ?></span></td>
                    <td><span class="status-pill-user">Ativo</span></td>
                    <td><?=h(date('d/m/Y H:i',strtotime((string)$user['created_at'])))?></td>
                    <td><div class="user-actions"><a class="btn secondary small" href="?modo=usuarios&editar=<?=h($user['id'])?>">Editar</a><?php if((int)$user['id'] !== (int)$authUser['id']): ?><form method="post" action="?modo=usuarios" style="display:inline" onsubmit="return confirm('Excluir o usuário <?=h(addslashes((string)$user['username']))?>? Esta ação não pode ser desfeita.');"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="delete_user"><input type="hidden" name="user_id" value="<?=h($user['id'])?>"><button class="btn danger small" type="submit">Excluir</button></form><?php else: ?><span class="self-protected">Conta atual protegida</span><?php endif; ?></div></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <div class="users-note"><span>ⓘ</span><div><strong>Etapa 10D — gerenciamento seguro de contas.</strong><br>Administradores podem criar, editar, redefinir senhas e excluir outras contas. A conta atual e o último administrador permanecem protegidos.</div></div>
</div>


<?php elseif($mode==='atividades'): ?>
<?php
$actionLabels=[
    'identidade_gerada'=>'Identidade gerada',
    'lote_gerado'=>'Lote gerado',
    'usuario_criado'=>'Usuário criado',
    'usuario_editado'=>'Usuário editado',
    'senha_redefinida'=>'Senha redefinida',
    'usuario_excluido'=>'Usuário excluído',
    'campo_copiado'=>'Campo copiado'
];
?>
<div class="dashboard-grid">
    <div class="stat-card"><div class="stat-icon">≡</div><div><div class="stat-value"><?=h($auditTotal)?></div><div class="stat-label">Eventos registrados</div></div></div>
    <div class="stat-card"><div class="stat-icon">◷</div><div><div class="stat-value"><?=h($auditToday)?></div><div class="stat-label">Eventos hoje</div></div></div>
    <div class="stat-card"><div class="stat-icon">♟</div><div><div class="stat-value"><?=h($auditUsers)?></div><div class="stat-label">Usuários no histórico</div></div></div>
    <div class="stat-card"><div class="stat-icon">✓</div><div><div class="stat-value">100</div><div class="stat-label">Últimos eventos exibidos</div></div></div>
</div>
<div class="card">
    <div class="identity-section-head"><div><h2>Histórico de atividades</h2><p>Registro local das ações recentes. Senhas e segredos não são armazenados.</p></div></div>
    <form method="get" class="audit-filters" style="display:grid;grid-template-columns:1.1fr 1.1fr 1fr 1.5fr auto;gap:10px;align-items:end;margin:18px 0">
        <input type="hidden" name="modo" value="atividades">
        <div><label>Usuário</label><select name="usuario"><option value="">Todos</option><?php foreach($auditUserOptions as $opt): ?><option value="<?=h($opt['username'])?>" <?=$auditFilterUser===$opt['username']?'selected':''?>><?=h($opt['display_name'])?> (@<?=h($opt['username'])?>)</option><?php endforeach; ?></select></div>
        <div><label>Ação</label><select name="acao"><option value="">Todas</option><?php foreach($auditActionOptions as $optAction): ?><option value="<?=h($optAction)?>" <?=$auditFilterAction===$optAction?'selected':''?>><?=h($actionLabels[$optAction]??str_replace('_',' ',ucfirst((string)$optAction)))?></option><?php endforeach; ?></select></div>
        <div><label>Data</label><input type="date" name="data" value="<?=h($auditFilterDate)?>"></div>
        <div><label>Pesquisar</label><input name="busca" value="<?=h($auditSearch)?>" placeholder="Usuário ou detalhes"></div>
        <div style="display:flex;gap:7px"><button class="btn" type="submit">Filtrar</button><a class="btn secondary" href="?modo=atividades">Limpar</a></div>
    </form>
    <?php if(!$auditRows): ?>
        <div class="empty-activity">Nenhuma atividade registrada ainda.</div>
    <?php else: ?>
    <div class="tablewrap"><table>
        <thead><tr><th>Data / hora</th><th>Usuário</th><th>Ação</th><th>Detalhes</th></tr></thead>
        <tbody>
        <?php foreach($auditRows as $row): ?>
            <tr>
                <td><?=h(date('d/m/Y H:i:s',strtotime((string)$row['created_at'])))?></td>
                <td><strong><?=h($row['display_name'])?></strong><br><small class="muted">@<?=h($row['username'])?></small></td>
                <td><span class="role-pill"><?=h($actionLabels[$row['action']]??str_replace('_',' ',ucfirst((string)$row['action'])))?></span></td>
                <td><?=h($row['details']!==''?$row['details']:'—')?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php endif; ?>
    <div class="users-note"><span>ⓘ</span><div><strong>Auditoria local.</strong><br>Esta página é exclusiva para administradores e mostra no máximo os 100 eventos mais recentes.</div></div>
</div>

<?php elseif($mode==='config'): ?>

<div class="settings-grid">
    <section class="settings-stack">
        <div class="card">
            <div class="settings-title"><span class="settings-icon">⚙</span><div><h2>Sistema</h2><p>Informações gerais do ambiente local.</p></div></div>
            <div class="setting-row"><span class="setting-label">Aplicação</span><span class="setting-value">FakeID</span></div>
            <div class="setting-row"><span class="setting-label">Ambiente</span><span class="setting-value">Desenvolvimento local</span></div>
            <div class="setting-row"><span class="setting-label">Interface</span><span class="setting-value">Painel web PHP</span></div>
            <div class="setting-row"><span class="setting-label">Sessão</span><span class="setting-value">Sessão local protegida por CSRF</span></div>
        </div>

        <div class="card">
            <div class="settings-title"><span class="settings-icon">↔</span><div><h2>Serviços locais</h2><p>Endereços utilizados atualmente pelo FakeID.</p></div></div>
            <div class="service-card"><div><strong>API Local</strong><small class="setting-code">http://127.0.0.1:5001</small></div><span class="status-pill <?= $apiIsOnline?'':'off' ?>"><?= $apiIsOnline?'Online':'Offline' ?></span></div>
            <div class="service-card"><div><strong>SMTP Local</strong><small class="setting-code">127.0.0.1:1025</small></div><span class="status-pill <?= $smtpIsOnline?'':'off' ?>"><?= $smtpIsOnline?'Online':'Offline' ?></span></div>
        </div>

        <div class="card">
            <div class="settings-title"><span class="settings-icon">◇</span><div><h2>Dados de teste</h2><p>Padrões usados para diferenciar dados sintéticos de dados reais.</p></div></div>
            <div class="setting-row"><span class="setting-label">Identificador</span><span class="setting-code">TEST-#########</span></div>
            <div class="setting-row"><span class="setting-label">Cartão fictício</span><span class="setting-code">TEST-CARD-########</span></div>
            <div class="setting-row"><span class="setting-label">Domínio de e-mail</span><span class="setting-code">example.test</span></div>
            <div class="readonly-note"><strong>Ambiente sintético.</strong> Esta instalação foi preparada para gerar e manipular somente dados fictícios de desenvolvimento.</div>
        </div>
    </section>

    <aside class="settings-side">
        <div class="card">
            <div class="settings-title"><span class="settings-icon">◐</span><div><h2>Interface</h2><p>Personalize a aparência local do FakeID.</p></div></div>
            <div class="theme-setting"><div><strong>Tema da interface</strong><small>A escolha fica salva neste navegador.</small></div><div class="theme-toggle" role="group" aria-label="Tema da interface"><button type="button" class="theme-choice" data-theme-choice="light">☀ Claro</button><button type="button" class="theme-choice" data-theme-choice="dark">◐ Escuro</button></div></div>
            <div class="future-option"><div><strong>Preferência persistente</strong><small>O tema já é salvo automaticamente no navegador.</small></div><span class="future-tag">ATIVO</span></div>
            <div class="future-option"><div><strong>Perfil e login</strong><small>Área reservada para autenticação futura.</small></div><span class="future-tag">FUTURO</span></div>
        </div>
        <div class="card">
            <div class="settings-title"><span class="settings-icon">✓</span><div><h2>Modo seguro</h2><p>Nesta etapa, as configurações são somente leitura.</p></div></div>
            <div class="readonly-note">Nenhuma opção desta tela altera portas, API, SMTP ou banco de dados. Assim podemos validar o novo painel antes de permitir alterações reais.</div>
        </div>
    </aside>
</div>

<?php else: ?>

<div class="card"><h2>Caixa de entrada local</h2><p class="muted">Esta caixa recebe mensagens simuladas pela API, não e-mails enviados pela internet.</p>

<?php if(!$identity):?><p>Gere uma identidade primeiro.</p><?php else:?><div class="field"><small>Endereço da caixa</small><b><?=h($identity['email'])?></b></div><form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="test_mail"><label for="assunto">Assunto</label><input id="assunto" name="assunto" maxlength="200" value="Confirmação de cadastro" required><label for="mensagem">Mensagem de teste</label><textarea id="mensagem" name="mensagem" rows="4" maxlength="10000" required>Olá! Esta é uma mensagem enviada ao ambiente local de testes.</textarea><div class="actions"><button class="btn">Enviar mensagem de teste</button><a class="btn secondary" href="?modo=caixa">Atualizar caixa</a></div></form>

<?php

$selectedMail=null;

if($selectedMailId>0){

    foreach($messages as $candidate){

        if((int)($candidate['id']??0)===$selectedMailId){

            $selectedMail=$candidate;

            break;

        }

    }

    if($selectedMail && empty($selectedMail['is_read'])){

        [$readResult,$readError]=api('/mail/'.$selectedMailId.'/read','PATCH',['email'=>$identity['email']]);

        if($readResult && !empty($readResult['lida'])){

            $selectedMail['is_read']=1;

            foreach($messages as &$messageItem){

                if((int)($messageItem['id']??0)===$selectedMailId){$messageItem['is_read']=1;break;}

            }

            unset($messageItem);

        }

    }

}

$unreadCount=0;

foreach($messages as $messageItem){if(empty($messageItem['is_read'])){$unreadCount++;}}

$displayMessages=$messages;
if($filter==='nao_lidas'){
    $displayMessages=array_values(array_filter($displayMessages,function($mail){return empty($mail['is_read']);}));
} elseif($filter==='lidas'){
    $displayMessages=array_values(array_filter($displayMessages,function($mail){return !empty($mail['is_read']);}));
}
if($search!==''){
    $needle=function_exists('mb_strtolower') ? mb_strtolower($search,'UTF-8') : strtolower($search);
    $displayMessages=array_values(array_filter($displayMessages,function($mail) use ($needle){
        $sender=function_exists('mb_strtolower') ? mb_strtolower((string)($mail['sender']??''),'UTF-8') : strtolower((string)($mail['sender']??''));
        $subject=function_exists('mb_strtolower') ? mb_strtolower((string)($mail['subject']??''),'UTF-8') : strtolower((string)($mail['subject']??''));
        return strpos($sender,$needle)!==false || strpos($subject,$needle)!==false;
    }));
}

?>

<div class="folder-tabs compact">
    <a class="folder-tab <?=$folder==='inbox'?'active':''?>" href="?modo=caixa&pasta=inbox">Caixa de entrada</a>
    <a class="folder-tab <?=$folder==='archive'?'active':''?>" href="?modo=caixa&pasta=archive">Arquivadas</a>
    <a class="folder-tab <?=$folder==='trash'?'active':''?>" href="?modo=caixa&pasta=trash">Lixeira</a>
</div>

<div class="inbox-workspace">
    <section class="inbox-list-pane">
        <div class="inbox-list-top">
            <div class="inbox-head">
                <h3 style="margin:0"><?=$folder==='inbox'?'Caixa de entrada':($folder==='archive'?'Arquivadas':'Lixeira')?></h3>
                <?php if($unreadCount>0):?><span class="unread-count"><?=$unreadCount?> <?=$unreadCount===1?'não lida':'não lidas'?></span><?php else:?><span class="inbox-count">Tudo lido</span><?php endif;?>
            </div>

            <form class="mail-search" method="get">
                <input type="hidden" name="filtro" value="<?=h($filter)?>">
                <input type="hidden" name="pasta" value="<?=h($folder)?>">
                <input type="hidden" name="modo" value="caixa">
                <input type="search" name="busca" value="<?=h($search)?>" placeholder="Buscar por remetente ou assunto..." maxlength="200">
                <button class="btn" type="submit">Buscar</button>
                <?php if($search!==''):?><a class="btn secondary" href="?modo=caixa&pasta=<?=rawurlencode($folder)?>&filtro=<?=rawurlencode($filter)?>">Limpar</a><?php endif;?>
            </form>

            <div class="mail-filters">
                <a class="mail-filter <?=$filter==='todas'?'active':''?>" href="?modo=caixa&pasta=<?=rawurlencode($folder)?>&filtro=todas<?= $search!=='' ? '&busca='.rawurlencode($search) : '' ?>">Todas</a>
                <a class="mail-filter <?=$filter==='nao_lidas'?'active':''?>" href="?modo=caixa&pasta=<?=rawurlencode($folder)?>&filtro=nao_lidas<?= $search!=='' ? '&busca='.rawurlencode($search) : '' ?>">Não lidas</a>
                <a class="mail-filter <?=$filter==='lidas'?'active':''?>" href="?modo=caixa&pasta=<?=rawurlencode($folder)?>&filtro=lidas<?= $search!=='' ? '&busca='.rawurlencode($search) : '' ?>">Lidas</a>
            </div>
        </div>

        <div class="inbox-list-scroll">
            <?php if($search!=='' && !$displayMessages):?>
                <div class="reader-empty" style="min-height:180px"><div><strong>Nenhuma mensagem encontrada</strong><p>Não encontramos resultados para “<?=h($search)?>”.</p></div></div>
            <?php elseif(!$messages):?>
                <div class="reader-empty" style="min-height:180px"><div><strong>Nenhuma mensagem aqui</strong><p>Esta pasta ainda está vazia.</p></div></div>
            <?php endif;?>

            <?php foreach($displayMessages as $mail):?>
                <?php
                    $isUnread=empty($mail['is_read']);
                    $isSelected=((int)($mail['id']??0)===$selectedMailId);
                    $sender=(string)($mail['sender']??'');
                    $initial=function_exists('mb_substr') ? mb_substr($sender,0,1,'UTF-8') : substr($sender,0,1);
                    $initial=strtoupper($initial ?: 'M');
                    $preview=trim((string)($mail['body']??''));
                    if(function_exists('mb_strlen') && mb_strlen($preview,'UTF-8')>70){$preview=mb_substr($preview,0,70,'UTF-8').'…';}
                    elseif(strlen($preview)>70){$preview=substr($preview,0,70).'…';}
                ?>
                <a class="mail-row <?=$isUnread?'unread':'read'?> <?=$isSelected?'selected':''?>" href="?modo=caixa&pasta=<?=rawurlencode($folder)?>&mensagem=<?=urlencode((string)$mail['id'])?>&filtro=<?=rawurlencode($filter)?><?= $search!=='' ? '&busca='.rawurlencode($search) : '' ?>">
                    <span class="mail-avatar"><?=h($initial)?></span>
                    <span class="mail-summary">
                        <strong><?=h($mail['sender'])?></strong>
                        <span><?=h($mail['subject'])?></span>
                        <?php if($preview!==''):?><span class="mail-preview"><?=h($preview)?></span><?php endif;?>
                        <?php if($isUnread):?><span class="new-badge">NOVA</span><?php endif;?>
                    </span>
                    <span class="mail-date"><?=h($mail['created_at'])?></span>
                </a>
            <?php endforeach;?>
        </div>
    </section>

    <section class="inbox-reader-pane">
        <?php if($selectedMail):?>
            <?php
                $selectedSender=(string)($selectedMail['sender']??'');
                $selectedInitial=function_exists('mb_substr') ? mb_substr($selectedSender,0,1,'UTF-8') : substr($selectedSender,0,1);
                $selectedInitial=strtoupper($selectedInitial ?: 'M');
            ?>
            <div class="reader-toolbar">
                <div>
                    <h2><?=h($selectedMail['subject'])?></h2>
                    <span class="muted"><?=h($selectedMail['created_at'])?></span>
                </div>
                <div class="actions">
                    <form method="post">
                        <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
                        <input type="hidden" name="action" value="mark_unread">
                        <input type="hidden" name="folder" value="<?=h($folder)?>">
                        <input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>">
                        <button class="btn secondary" type="submit">✉ Marcar como não lida</button>
                    </form>
                    <?php if($folder==='inbox'):?>
                        <form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="archive_mail"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn secondary" type="submit">▣ Arquivar</button></form>
                        <form class="delete-form" method="post" onsubmit="return confirm('Mover esta mensagem para a lixeira?');"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="delete_mail"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn danger" type="submit">♜ Lixeira</button></form>
                    <?php elseif($folder==='archive'):?>
                        <form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="restore_mail"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn secondary" type="submit">↩ Restaurar</button></form>
                        <form class="delete-form" method="post" onsubmit="return confirm('Mover esta mensagem para a lixeira?');"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="delete_mail"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn danger" type="submit">♜ Lixeira</button></form>
                    <?php else:?>
                        <form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="restore_mail"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn secondary" type="submit">↩ Restaurar</button></form>
                        <form class="delete-form" method="post" onsubmit="return confirm('Excluir definitivamente? Esta ação não pode ser desfeita.');"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>"><input type="hidden" name="action" value="delete_permanent"><input type="hidden" name="mail_id" value="<?=h($selectedMail['id'])?>"><button class="btn danger" type="submit">Excluir definitivamente</button></form>
                    <?php endif;?>
                </div>
            </div>

            <div class="reader-sender">
                <span class="mail-avatar"><?=h($selectedInitial)?></span>
                <div><strong><?=h($selectedMail['sender'])?></strong><small>para <?=h($identity['email'])?></small></div>
            </div>

            <div class="reader-body"><?=h($selectedMail['body'])?></div>

            <div class="reader-info">
                <h4>Informações da mensagem</h4>
                <div class="reader-info-grid">
                    <span>De</span><span><?=h($selectedMail['sender'])?></span>
                    <span>Para</span><span><?=h($identity['email'])?></span>
                    <span>Assunto</span><span><?=h($selectedMail['subject'])?></span>
                    <span>Recebida em</span><span><?=h($selectedMail['created_at'])?></span>
                    <span>Status</span><span><?=empty($selectedMail['is_read'])?'Não lida':'Lida'?></span>
                </div>
            </div>
        <?php else:?>
            <div class="reader-empty">
                <div>
                    <div class="reader-empty-icon">✉</div>
                    <strong>Selecione uma mensagem</strong>
                    <p>Escolha uma mensagem à esquerda para abrir o conteúdo aqui.</p>
                </div>
            </div>
        <?php endif;?>
    </section>
</div>

<?php endif;?></div>

<?php endif; ?></main><footer>FakeID • Somente ambiente local de desenvolvimento</footer></div></div><script>
function setFakeIdTheme(theme){if(theme!=='dark'&&theme!=='light')theme='light';document.documentElement.setAttribute('data-theme',theme);try{localStorage.setItem('fakeid-theme',theme)}catch(e){}document.querySelectorAll('[data-theme-choice]').forEach(function(btn){btn.classList.toggle('active',btn.dataset.themeChoice===theme);btn.setAttribute('aria-pressed',btn.dataset.themeChoice===theme?'true':'false')})}
document.addEventListener('DOMContentLoaded',function(){setFakeIdTheme(document.documentElement.getAttribute('data-theme')||'light')});
document.addEventListener('click',function(e){const btn=e.target.closest('[data-theme-choice]');if(!btn)return;setFakeIdTheme(btn.dataset.themeChoice)});
document.addEventListener('click',async function(e){
 const btn=e.target.closest('.copy-btn, .copy-mini');if(!btn)return;
 const value=btn.dataset.copy||''; const field=btn.dataset.auditField||''; const old=btn.textContent;
 let copied=false;
 try{await navigator.clipboard.writeText(value);copied=true}catch(err){try{const ta=document.createElement('textarea');ta.value=value;document.body.appendChild(ta);ta.select();copied=document.execCommand('copy');ta.remove()}catch(e){copied=false}}
 if(!copied)return;
 btn.textContent='Copiado';btn.classList.add('copied');setTimeout(()=>{btn.textContent=old;btn.classList.remove('copied')},1200);
 if(field){
   const body=new URLSearchParams({action:'audit_copy',csrf:<?=json_encode($_SESSION['csrf'])?>,field:field});
   fetch(window.location.pathname,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8','X-Requested-With':'XMLHttpRequest'},body:body.toString(),credentials:'same-origin'}).catch(()=>{});
 }
});
</script>
</body></html>
