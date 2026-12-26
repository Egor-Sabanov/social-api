<?php
$c = require __DIR__.'/../config.php';
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
$o = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($o, $c['origins'], true)) {
  header("Access-Control-Allow-Origin: $o"); header('Vary: Origin');
  header('Access-Control-Allow-Headers: Authorization, Content-Type');
  header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
}
$m = $_SERVER['REQUEST_METHOD'];
if ($m === 'OPTIONS') { http_response_code(204); exit; }

function out($data, $code = 200) { http_response_code($code); echo json_encode($data, JSON_UNESCAPED_UNICODE); exit; }
function fail($msg, $code) { out(['error'=>$msg], $code); }
set_exception_handler(function($e){ error_log($e); fail('Ошибка сервера', 500); });
$db = new PDO($c['dsn'], $c['user'], $c['pass'], [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
  PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES=>false]);
function q($sql, $p = []) { global $db; $s = $db->prepare($sql); $s->execute($p); return $s; }

$base = rtrim(str_replace('\\','/',dirname($_SERVER['SCRIPT_NAME'])), '/');
$path = '/'.trim(substr(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), strlen($base)), '/');
$id = preg_match('~/(\d+)$~', $path, $x) ? (int)$x[1] : 0;
$route = substr(preg_replace('~/\d+$~', '/{id}', $path), 0, 100);
$ip = $_SERVER['REMOTE_ADDR'];

// лимит запросов в минуту с одного IP, отдельный и строгий для входа
function hits($extra, $p) { return q("SELECT COUNT(*) FROM logs WHERE ip=? AND status<>429 AND created_at > NOW() - INTERVAL 1 MINUTE $extra", $p)->fetchColumn(); }
$limited = hits('', [$ip]) >= $c['limit'] || ($route === '/auth/login' && hits('AND route=?', [$ip, $route]) >= $c['login_limit']);
register_shutdown_function(function() use ($ip, $m, $route) {
  q('INSERT INTO logs(ip,method,route,status) VALUES(?,?,?,?)', [$ip, substr($m,0,10), $route, http_response_code()]);
});
if ($limited) { header('Retry-After: 60'); fail('Слишком много запросов', 429); }

function b64($s) { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function sign($s) { global $c; return b64(hash_hmac('sha256', $s, $c['secret'], true)); }
function token($uid) { global $c;
  $t = b64('{"alg":"HS256","typ":"JWT"}').'.'.b64(json_encode(['sub'=>(int)$uid,'exp'=>time()+$c['ttl']]));
  return "$t.".sign($t); }
function auth($admin = false) {
  $p = explode('.', preg_replace('/^Bearer\s+/i', '', $_SERVER['HTTP_AUTHORIZATION'] ?? ''));
  if (count($p) !== 3 || !hash_equals(sign("$p[0].$p[1]"), $p[2])) fail('Нужна авторизация', 401);
  $d = json_decode(base64_decode(strtr($p[1], '-_', '+/')), true);
  if (($d['exp'] ?? 0) < time()) fail('Токен истёк', 401);
  $u = q('SELECT id,name,email,bio,role,created_at FROM users WHERE id=?', [$d['sub']])->fetch();
  if (!$u) fail('Пользователь не найден', 401);
  if ($admin && $u['role'] !== 'admin') fail('Только для администратора', 403);
  return $u; }
$in = json_decode(file_get_contents('php://input'), true);
function field($k, $min, $max) { global $in;
  $v = $in[$k] ?? ''; $v = is_string($v) ? ($k === 'password' ? $v : trim($v)) : '';
  $n = mb_strlen($v); if ($n < $min || $n > $max) fail("Поле $k: от $min до $max символов", 422);
  return $v; }
$postSql = 'SELECT p.id,p.body,p.created_at,p.user_id,u.name author FROM posts p JOIN users u ON u.id=p.user_id';
$page = max(1, (int)($_GET['page'] ?? 1)); $lim = ' LIMIT 20 OFFSET '.(($page-1)*20);

switch ("$m $route") {
  case 'POST /auth/register':
    $name = field('name',2,50); $email = field('email',5,190); $pw = field('password',8,72);
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Некорректный email', 422);
    if (q('SELECT 1 FROM users WHERE email=?', [$email])->fetch()) fail('Email уже занят', 409);
    q('INSERT INTO users(name,email,password) VALUES(?,?,?)', [$name, $email, password_hash($pw, PASSWORD_DEFAULT)]);
    out(['token'=>token($db->lastInsertId())], 201);
  case 'POST /auth/login':
    $u = q('SELECT id,password FROM users WHERE email=?', [field('email',5,190)])->fetch();
    if (!password_verify(field('password',1,72), $u['password'] ?? '')) fail('Неверный email или пароль', 401);
    out(['token'=>token($u['id'])]);
  case 'GET /profile': out(auth());
  case 'PUT /profile':
    $u = auth(); q('UPDATE users SET name=?, bio=? WHERE id=?', [field('name',2,50), field('bio',0,300), $u['id']]); out(auth());
  case 'DELETE /profile': q('DELETE FROM users WHERE id=?', [auth()['id']]); out(['ok'=>true]);
  case 'GET /posts': out(q("$postSql ORDER BY p.id DESC$lim")->fetchAll());
  case 'POST /posts':
    $u = auth(); q('INSERT INTO posts(user_id,body) VALUES(?,?)', [$u['id'], field('body',1,5000)]);
    out(['id'=>(int)$db->lastInsertId()], 201);
  case 'GET /posts/{id}': case 'PUT /posts/{id}': case 'DELETE /posts/{id}':
    $u = $m === 'GET' ? null : auth();
    $post = q("$postSql WHERE p.id=?", [$id])->fetch(); if (!$post) fail('Пост не найден', 404);
    if ($m === 'GET') out($post);
    if ($post['user_id'] != $u['id'] && !($m === 'DELETE' && $u['role'] === 'admin')) fail('Нет доступа', 403);
    if ($m === 'PUT') q('UPDATE posts SET body=? WHERE id=?', [field('body',1,5000), $id]);
    else q('DELETE FROM posts WHERE id=?', [$id]);
    out(['ok'=>true]);
  case 'GET /admin/stats': auth(true);
    out(q('SELECT (SELECT COUNT(*) FROM users) users, (SELECT COUNT(*) FROM posts) posts, COUNT(*) requests, COALESCE(SUM(status=429),0) limited FROM logs')->fetch()
      + ['endpoints'=>q('SELECT method,route,COUNT(*) total FROM logs GROUP BY method,route ORDER BY total DESC LIMIT 10')->fetchAll()]);
  case 'GET /admin/users': auth(true); out(q("SELECT id,name,email,role,created_at FROM users ORDER BY id DESC$lim")->fetchAll());
  case 'DELETE /admin/users/{id}':
    if (auth(true)['id'] == $id) fail('Нельзя удалить себя', 422);
    q('DELETE FROM users WHERE id=?', [$id]); out(['ok'=>true]);
  default: fail('Маршрут не найден', 404);
}
