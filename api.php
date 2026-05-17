<?php
// ============================================================
//  Mutuelle de Solidarité — API Backend (PHP + SQLite)
// ============================================================

// ── CORS (en premier, avant tout) ───────────────────────────
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Accept, Authorization');
header('Content-Type: application/json; charset=utf-8');

if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ── getallheaders fallback ───────────────────────────────────
if (!function_exists('getallheaders')) {
    function getallheaders(): array {
        $headers = [];
        foreach ($_SERVER as $key => $val) {
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace('_', '-', ucwords(strtolower(substr($key, 5)), '_'));
                $headers[$name] = $val;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE']))   $headers['Content-Type']   = $_SERVER['CONTENT_TYPE'];
        if (isset($_SERVER['CONTENT_LENGTH'])) $headers['Content-Length'] = $_SERVER['CONTENT_LENGTH'];
        return $headers;
    }
}

// ── SQLite ───────────────────────────────────────────────────
$db = new PDO('sqlite:' . __DIR__ . '/mutuelle.sqlite');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$db->exec('PRAGMA foreign_keys = ON');

// ── TABLES ───────────────────────────────────────────────────
$db->exec("CREATE TABLE IF NOT EXISTS membres (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nom TEXT NOT NULL,
    telephone TEXT,
    date_adhesion TEXT NOT NULL,
    cotisation_mensuelle REAL NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
)");
$db->exec("CREATE TABLE IF NOT EXISTS cotisations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    membre_id INTEGER NOT NULL REFERENCES membres(id) ON DELETE CASCADE,
    mois TEXT NOT NULL,
    montant_paye REAL NOT NULL,
    date_paiement TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
)");
$db->exec("CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    membre_id INTEGER REFERENCES membres(id) ON DELETE CASCADE,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'membre',
    created_at TEXT DEFAULT (datetime('now'))
)");
$db->exec("CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
)");

// ── HELPERS ──────────────────────────────────────────────────
function json_out($data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function body(): array { return json_decode(file_get_contents('php://input'), true) ?? []; }
function cm(int $id): string { return 'M' . str_pad($id, 3, '0', STR_PAD_LEFT); }
function cp(int $id): string { return 'P' . str_pad($id, 3, '0', STR_PAD_LEFT); }

function mois_ecoules(string $date): int {
    $diff = (new DateTime($date))->diff(new DateTime());
    return max(0, $diff->y * 12 + $diff->m);
}

function suivi(array $m, PDO $db): array {
    $mois = mois_ecoules($m['date_adhesion']);
    $att  = round($mois * (float)$m['cotisation_mensuelle'], 2);
    $s    = $db->prepare("SELECT COALESCE(SUM(montant_paye),0) as t FROM cotisations WHERE membre_id=?");
    $s->execute([$m['id']]);
    $paye   = round((float)$s->fetch()['t'], 2);
    $solde  = round($paye - $att, 2);
    $statut = $solde > 0.01 ? 'SURPLUS' : ($solde > -0.01 ? 'A_JOUR' : 'PAS_A_JOUR');
    $d      = DateTime::createFromFormat('Y-m-d', substr($m['date_adhesion'], 0, 10));
    return [
        'id'                   => (int)$m['id'],
        'code_membre'          => cm((int)$m['id']),
        'nom'                  => $m['nom'],
        'telephone'            => $m['telephone'],
        'date_adhesion'        => $d ? $d->format('d/m/Y') : $m['date_adhesion'],
        'cotisation_mensuelle' => (float)$m['cotisation_mensuelle'],
        'mois_depuis_adhesion' => $mois,
        'total_attendu'        => $att,
        'total_paye'           => $paye,
        'solde'                => $solde,
        'statut'               => $statut,
        'created_at'           => $m['created_at'],
    ];
}

function fmt_cot(array $c, PDO $db): array {
    $s = $db->prepare("SELECT id, nom FROM membres WHERE id=?");
    $s->execute([$c['membre_id']]);
    $m = $s->fetch();
    $d = DateTime::createFromFormat('Y-m-d', substr($c['date_paiement'], 0, 10));
    return [
        'id'            => (int)$c['id'],
        'code_paiement' => cp((int)$c['id']),
        'membre_id'     => (int)$c['membre_id'],
        'membre_nom'    => $m['nom'] ?? '—',
        'code_membre'   => $m ? cm((int)$m['id']) : '—',
        'mois'          => $c['mois'],
        'montant_paye'  => (float)$c['montant_paye'],
        'date_paiement' => $d ? $d->format('d/m/Y') : $c['date_paiement'],
        'created_at'    => $c['created_at'],
    ];
}

// ── AUTH HELPERS ─────────────────────────────────────────────
function generate_token(): string { return bin2hex(random_bytes(32)); }

function get_auth_user(PDO $db): ?array {
    $headers = getallheaders();
    $auth = $headers['Authorization'] ?? $headers['authorization'] ?? '';
    if (!preg_match('/^Bearer\s+(.+)$/i', $auth, $m)) return null;
    $s = $db->prepare("
        SELECT u.id, u.username, u.role, u.membre_id
        FROM sessions ses
        JOIN users u ON u.id = ses.user_id
        WHERE ses.token = ? AND ses.expires_at > datetime('now')
    ");
    $s->execute([$m[1]]);
    return $s->fetch() ?: null;
}

function require_auth(PDO $db): array {
    $user = get_auth_user($db);
    if (!$user) json_out(['message' => 'Non authentifié'], 401);
    return $user;
}

function require_admin(PDO $db): array {
    $user = require_auth($db);
    if ($user['role'] !== 'admin') json_out(['message' => 'Accès refusé — Administrateur requis'], 403);
    return $user;
}

// ── SEED MEMBRES ─────────────────────────────────────────────
$count = (int)$db->query("SELECT COUNT(*) as n FROM membres")->fetch()['n'];
if ($count === 0) {
    $membres = [
        ['Aminata Koné',      '+225 07 12 34 56', '2024-01-15', 5000],
        ['Moussa Traoré',     '+225 05 23 45 67', '2024-01-15', 5000],
        ['Fatoumata Diallo',  '+225 07 34 56 78', '2024-02-01', 7500],
        ['Ibrahim Coulibaly', '+225 05 45 67 89', '2024-03-10', 5000],
        ['Mariam Bamba',      '+225 07 56 78 90', '2024-03-10', 10000],
        ['Seydou Ouattara',   '+225 05 67 89 01', '2024-04-01', 5000],
        ['Kadiatou Camara',   '+225 07 78 90 12', '2024-05-15', 7500],
    ];
    $ins = $db->prepare("INSERT INTO membres (nom,telephone,date_adhesion,cotisation_mensuelle) VALUES (?,?,?,?)");
    foreach ($membres as $mm) $ins->execute($mm);

    $MOIS = ['Janvier','Février','Mars','Avril','Mai','Juin','Juillet','Août','Septembre','Octobre','Novembre','Décembre'];
    $today = new DateTime();
    $p = $db->prepare("INSERT INTO cotisations (membre_id,mois,montant_paye,date_paiement) VALUES (?,?,?,?)");

    $diff = (new DateTime('2024-01-15'))->diff($today);
    $n = max(0, $diff->y * 12 + $diff->m);
    for ($i = 0; $i < $n; $i++)
        $p->execute([1, $MOIS[$i%12], 5000, (new DateTime('2024-01-15'))->modify("+$i months")->format('Y-m-d')]);

    $diff2 = (new DateTime('2024-01-15'))->diff($today);
    $n2 = max(0, $diff2->y * 12 + $diff2->m + 2);
    for ($i = 0; $i < $n2; $i++)
        $p->execute([2, $MOIS[$i%12], 5000, (new DateTime('2024-01-15'))->modify("+$i months")->format('Y-m-d')]);

    $diff3 = (new DateTime('2024-02-01'))->diff($today);
    $n3 = max(0, $diff3->y * 12 + $diff3->m - 2);
    for ($i = 0; $i < $n3; $i++)
        $p->execute([3, $MOIS[$i%12], 7500, (new DateTime('2024-02-01'))->modify("+$i months")->format('Y-m-d')]);

    for ($i = 0; $i < 3; $i++)
        $p->execute([5, $MOIS[$i], 10000, (new DateTime('2024-03-10'))->modify("+$i months")->format('Y-m-d')]);
}

// ── SEED USERS ───────────────────────────────────────────────
$ucount = (int)$db->query("SELECT COUNT(*) as n FROM users")->fetch()['n'];
if ($ucount === 0) {
    $db->prepare("INSERT INTO users (membre_id, username, password_hash, role) VALUES (?, ?, ?, ?)")
       ->execute([null, 'admin', password_hash('Admin@2026', PASSWORD_DEFAULT), 'admin']);
    $all = $db->query("SELECT id FROM membres")->fetchAll();
    $pu  = $db->prepare("INSERT INTO users (membre_id, username, password_hash, role) VALUES (?, ?, ?, ?)");
    foreach ($all as $m) {
        $username = 'm' . str_pad($m['id'], 3, '0', STR_PAD_LEFT);
        $pu->execute([(int)$m['id'], $username, password_hash('Mutuelle@2026', PASSWORD_DEFAULT), 'membre']);
    }
}

// ── PING ─────────────────────────────────────────────────────
$currentUri = rtrim(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH), '/');
if (str_ends_with($currentUri, '/ping') && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    json_out(['status' => 'ok', 'version' => 'v6-auth', 'time' => date('c')]);
}

// ── ROUTER ───────────────────────────────────────────────────
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri    = $currentUri;

// Sur Apache/InfinityFree : SCRIPT_NAME='/api.php'
// Sur php -S             : SCRIPT_NAME = la route elle-même
$scriptName = $_SERVER['SCRIPT_NAME'] ?? '';
if (str_ends_with($scriptName, '.php')) {
    $sp = rtrim($scriptName, '/');
    if ($sp !== '' && str_starts_with($uri, $sp . '/')) {
        $uri = substr($uri, strlen($sp));
    }
}
$uri      = rtrim($uri, '/') ?: '/';
$segs     = explode('/', ltrim($uri, '/'));
$resource = $segs[0] ?? '';
$sub      = $segs[1] ?? null;
$id       = isset($segs[1]) && is_numeric($segs[1]) ? (int)$segs[1] : null;

// ── AUTH ROUTES ──────────────────────────────────────────────
if ($resource === 'auth') {

    if ($method === 'POST' && $sub === 'login') {
        $b = body();
        $username = trim($b['username'] ?? '');
        $password = $b['password'] ?? '';
        if (!$username || !$password) json_out(['message' => 'Identifiants requis'], 422);

        $s = $db->prepare("SELECT * FROM users WHERE username = ?");
        $s->execute([$username]);
        $user = $s->fetch();

        if (!$user || !password_verify($password, $user['password_hash']))
            json_out(['message' => 'Identifiants incorrects'], 401);

        $db->prepare("DELETE FROM sessions WHERE expires_at < datetime('now')")->execute();
        $token = generate_token();
        $exp   = (new DateTime())->modify('+8 hours')->format('Y-m-d H:i:s');
        $db->prepare("INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, ?)")
           ->execute([(int)$user['id'], $token, $exp]);

        $membre = null;
        if ($user['membre_id']) {
            $sm = $db->prepare("SELECT * FROM membres WHERE id = ?");
            $sm->execute([$user['membre_id']]);
            $mm = $sm->fetch();
            if ($mm) $membre = suivi($mm, $db);
        }

        json_out([
            'token'   => $token,
            'expires' => $exp,
            'user'    => [
                'id'        => (int)$user['id'],
                'username'  => $user['username'],
                'role'      => $user['role'],
                'membre_id' => $user['membre_id'] ? (int)$user['membre_id'] : null,
                'membre'    => $membre,
            ],
        ]);
    }

    if ($method === 'POST' && $sub === 'logout') {
        $headers = getallheaders();
        $auth = $headers['Authorization'] ?? $headers['authorization'] ?? '';
        if (preg_match('/^Bearer\s+(.+)$/i', $auth, $mm)) {
            $db->prepare("DELETE FROM sessions WHERE token = ?")->execute([$mm[1]]);
        }
        json_out(['message' => 'Déconnexion réussie']);
    }

    if ($method === 'GET' && $sub === 'me') {
        $user = require_auth($db);
        $membre = null;
        if ($user['membre_id']) {
            $sm = $db->prepare("SELECT * FROM membres WHERE id = ?");
            $sm->execute([$user['membre_id']]);
            $mm = $sm->fetch();
            if ($mm) $membre = suivi($mm, $db);
        }
        json_out([
            'id'        => (int)$user['id'],
            'username'  => $user['username'],
            'role'      => $user['role'],
            'membre_id' => $user['membre_id'] ? (int)$user['membre_id'] : null,
            'membre'    => $membre,
        ]);
    }

    if ($method === 'GET' && $sub === 'users') {
        require_admin($db);
        $rows = $db->query("
            SELECT u.id, u.username, u.role, u.membre_id, u.created_at, m.nom as membre_nom
            FROM users u LEFT JOIN membres m ON m.id = u.membre_id
            ORDER BY u.role DESC, u.username
        ")->fetchAll();
        json_out(array_map(fn($r) => [
            'id'         => (int)$r['id'],
            'username'   => $r['username'],
            'role'       => $r['role'],
            'membre_id'  => $r['membre_id'] ? (int)$r['membre_id'] : null,
            'membre_nom' => $r['membre_nom'] ?? null,
        ], $rows));
    }

    if ($method === 'PUT' && $sub === 'password') {
        $user = require_auth($db);
        $b = body();
        $old = $b['old_password'] ?? '';
        $new = $b['new_password'] ?? '';
        if (!$old || !$new) json_out(['message' => 'Champs requis'], 422);
        if (strlen($new) < 6) json_out(['message' => 'Minimum 6 caractères'], 422);
        $s = $db->prepare("SELECT password_hash FROM users WHERE id = ?");
        $s->execute([$user['id']]);
        $row = $s->fetch();
        if (!password_verify($old, $row['password_hash']))
            json_out(['message' => 'Mot de passe actuel incorrect'], 401);
        $db->prepare("UPDATE users SET password_hash = ? WHERE id = ?")
           ->execute([password_hash($new, PASSWORD_DEFAULT), $user['id']]);
        json_out(['message' => 'Mot de passe mis à jour']);
    }

    json_out(['message' => "Route auth '$uri' introuvable"], 404);
}

// ── ROUTES PROTÉGÉES ─────────────────────────────────────────
$currentUser = require_auth($db);
$isAdmin     = $currentUser['role'] === 'admin';
$myMembreId  = $currentUser['membre_id'] ? (int)$currentUser['membre_id'] : null;

// ── MON ESPACE ───────────────────────────────────────────────
if ($resource === 'mon-espace' && $method === 'GET') {
    if (!$myMembreId) json_out(['message' => 'Aucun profil membre associé'], 404);
    $s = $db->prepare("SELECT * FROM membres WHERE id = ?");
    $s->execute([$myMembreId]);
    $mm = $s->fetch();
    if (!$mm) json_out(['message' => 'Membre introuvable'], 404);
    $data = suivi($mm, $db);
    $sc = $db->prepare("SELECT * FROM cotisations WHERE membre_id = ? ORDER BY date_paiement DESC");
    $sc->execute([$myMembreId]);
    $data['cotisations'] = array_map(function($c) {
        $d = DateTime::createFromFormat('Y-m-d', substr($c['date_paiement'], 0, 10));
        return [
            'id'            => (int)$c['id'],
            'code_paiement' => cp((int)$c['id']),
            'mois'          => $c['mois'],
            'montant_paye'  => (float)$c['montant_paye'],
            'date_paiement' => $d ? $d->format('d/m/Y') : $c['date_paiement'],
        ];
    }, $sc->fetchAll());
    json_out($data);
}

// ── DASHBOARD ────────────────────────────────────────────────
if ($method === 'GET' && $resource === 'dashboard') {
    if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
    $all = $db->query("SELECT * FROM membres")->fetchAll();
    $total = count($all);
    $aJour = $retard = $surplus = $restant = 0;
    $suiviAll = [];
    foreach ($all as $m) {
        $sv = suivi($m, $db);
        $suiviAll[] = $sv;
        if ($sv['statut'] === 'SURPLUS')  { $aJour++; $surplus++; }
        elseif ($sv['statut'] === 'A_JOUR') $aJour++;
        else { $retard++; $restant += abs($sv['solde']); }
    }
    $totalCot = (float)$db->query("SELECT COALESCE(SUM(montant_paye),0) as t FROM cotisations")->fetch()['t'];
    $sm = $db->prepare("SELECT COALESCE(SUM(montant_paye),0) as t, COUNT(*) as n FROM cotisations WHERE strftime('%Y',date_paiement)=? AND strftime('%m',date_paiement)=?");
    $sm->execute([date('Y'), date('m')]);
    $mr = $sm->fetch();
    $deb = array_filter($suiviAll, fn($s) => $s['solde'] < -0.01);
    usort($deb, fn($a,$b) => $a['solde'] <=> $b['solde']);
    $top = array_map(fn($s) => ['nom'=>$s['nom'],'solde'=>$s['solde'],'dette'=>abs($s['solde'])], array_slice(array_values($deb), 0, 8));
    $evo = [];
    $nm = ['Jan','Fév','Mar','Avr','Mai','Juin','Juil','Aoû','Sep','Oct','Nov','Déc'];
    for ($i = 11; $i >= 0; $i--) {
        $ts = strtotime("-$i months");
        $se = $db->prepare("SELECT COALESCE(SUM(montant_paye),0) as t FROM cotisations WHERE strftime('%Y',date_paiement)=? AND strftime('%m',date_paiement)=?");
        $se->execute([date('Y',$ts), date('m',$ts)]);
        $evo[] = ['mois' => $nm[(int)date('m',$ts)-1].' '.date('Y',$ts), 'montant' => (float)$se->fetch()['t']];
    }
    json_out([
        'kpi' => [
            'total_membres'     => $total,
            'membres_a_jour'    => $aJour,
            'membres_en_retard' => $retard,
            'surplus'           => $surplus,
            'tx_recouvrement'   => $total > 0 ? round($aJour/$total*100,1) : 0,
            'total_cotisations' => round($totalCot,2),
            'montant_restant'   => round($restant,2),
            'total_ce_mois'     => (float)$mr['t'],
            'nb_paiements_mois' => (int)$mr['n'],
        ],
        'top_debiteurs' => $top,
        'pie_data'  => [['name'=>'À jour / Surplus','value'=>$aJour,'color'=>'#27AE60'],['name'=>'En retard','value'=>$retard,'color'=>'#C0392B']],
        'bar_data'  => [['name'=>'Total encaissé','valeur'=>round($totalCot,2),'color'=>'#2980B9'],['name'=>'Montant restant','valeur'=>round($restant,2),'color'=>'#C0392B']],
        'evolution' => $evo,
    ]);
}

// ── MEMBRES ──────────────────────────────────────────────────
if ($resource === 'membres') {
    if ($method === 'GET' && $id === null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        json_out(array_map(fn($m)=>suivi($m,$db), $db->query("SELECT * FROM membres ORDER BY nom")->fetchAll()));
    }
    if ($method === 'GET' && $id !== null) {
        if (!$isAdmin && $myMembreId !== $id) json_out(['message' => 'Accès refusé'], 403);
        $s=$db->prepare("SELECT * FROM membres WHERE id=?"); $s->execute([$id]);
        $m=$s->fetch(); if(!$m) json_out(['message'=>'Membre introuvable'],404);
        json_out(suivi($m,$db));
    }
    if ($method === 'POST') {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $b=body(); $nom=trim($b['nom']??'');
        if(!$nom||!($b['date_adhesion']??'')||!isset($b['cotisation_mensuelle'])) json_out(['message'=>'Champs requis manquants'],422);
        $s=$db->prepare("INSERT INTO membres (nom,telephone,date_adhesion,cotisation_mensuelle) VALUES (?,?,?,?)");
        $s->execute([$nom,$b['telephone']??null,$b['date_adhesion'],(float)$b['cotisation_mensuelle']]);
        $newId=(int)$db->lastInsertId();
        $uname = 'm' . str_pad($newId, 3, '0', STR_PAD_LEFT);
        $db->prepare("INSERT INTO users (membre_id, username, password_hash, role) VALUES (?, ?, ?, ?)")
           ->execute([$newId, $uname, password_hash('Mutuelle@2026', PASSWORD_DEFAULT), 'membre']);
        $s2=$db->prepare("SELECT * FROM membres WHERE id=?"); $s2->execute([$newId]);
        json_out(suivi($s2->fetch(),$db),201);
    }
    if ($method === 'PUT' && $id !== null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $b=body(); $s=$db->prepare("SELECT * FROM membres WHERE id=?"); $s->execute([$id]);
        $m=$s->fetch(); if(!$m) json_out(['message'=>'Membre introuvable'],404);
        $db->prepare("UPDATE membres SET nom=?,telephone=?,date_adhesion=?,cotisation_mensuelle=?,updated_at=datetime('now') WHERE id=?")
           ->execute([trim($b['nom']??$m['nom']),$b['telephone']??$m['telephone'],$b['date_adhesion']??$m['date_adhesion'],(float)($b['cotisation_mensuelle']??$m['cotisation_mensuelle']),$id]);
        $s2=$db->prepare("SELECT * FROM membres WHERE id=?"); $s2->execute([$id]);
        json_out(suivi($s2->fetch(),$db));
    }
    if ($method === 'DELETE' && $id !== null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $db->prepare("DELETE FROM membres WHERE id=?")->execute([$id]);
        json_out(['message'=>'Membre supprimé avec succès']);
    }
}

// ── COTISATIONS ──────────────────────────────────────────────
if ($resource === 'cotisations') {
    if ($method === 'GET' && $id === null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $w='1=1'; $p=[];
        if(!empty($_GET['membre_id'])){$w.=' AND membre_id=?';$p[]=(int)$_GET['membre_id'];}
        if(!empty($_GET['mois'])){$w.=' AND mois=?';$p[]=$_GET['mois'];}
        $s=$db->prepare("SELECT * FROM cotisations WHERE $w ORDER BY date_paiement DESC");
        $s->execute($p);
        json_out(array_map(fn($c)=>fmt_cot($c,$db),$s->fetchAll()));
    }
    if ($method === 'GET' && $id !== null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $s=$db->prepare("SELECT * FROM cotisations WHERE id=?"); $s->execute([$id]);
        $c=$s->fetch(); if(!$c) json_out(['message'=>'Paiement introuvable'],404);
        json_out(fmt_cot($c,$db));
    }
    if ($method === 'POST') {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $b=body();
        if(!($b['membre_id']??null)||!($b['mois']??'')||!isset($b['montant_paye'])||!($b['date_paiement']??'')) json_out(['message'=>'Champs requis manquants'],422);
        $chk=$db->prepare("SELECT id FROM membres WHERE id=?"); $chk->execute([(int)$b['membre_id']]);
        if(!$chk->fetch()) json_out(['message'=>'Membre introuvable'],422);
        $s=$db->prepare("INSERT INTO cotisations (membre_id,mois,montant_paye,date_paiement) VALUES (?,?,?,?)");
        $s->execute([(int)$b['membre_id'],$b['mois'],(float)$b['montant_paye'],$b['date_paiement']]);
        $id2=(int)$db->lastInsertId();
        $s2=$db->prepare("SELECT * FROM cotisations WHERE id=?"); $s2->execute([$id2]);
        json_out(fmt_cot($s2->fetch(),$db),201);
    }
    if ($method === 'PUT' && $id !== null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $b=body(); $s=$db->prepare("SELECT * FROM cotisations WHERE id=?"); $s->execute([$id]);
        $c=$s->fetch(); if(!$c) json_out(['message'=>'Paiement introuvable'],404);
        $db->prepare("UPDATE cotisations SET membre_id=?,mois=?,montant_paye=?,date_paiement=?,updated_at=datetime('now') WHERE id=?")
           ->execute([(int)($b['membre_id']??$c['membre_id']),$b['mois']??$c['mois'],(float)($b['montant_paye']??$c['montant_paye']),$b['date_paiement']??$c['date_paiement'],$id]);
        $s2=$db->prepare("SELECT * FROM cotisations WHERE id=?"); $s2->execute([$id2]);
        json_out(fmt_cot($s2->fetch(),$db));
    }
    if ($method === 'DELETE' && $id !== null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        $db->prepare("DELETE FROM cotisations WHERE id=?")->execute([$id]);
        json_out(['message'=>'Paiement supprimé avec succès']);
    }
}

// ── SUIVI ────────────────────────────────────────────────────
if ($resource === 'suivi') {
    if ($method === 'GET' && $id === null) {
        if (!$isAdmin) json_out(['message' => 'Accès refusé'], 403);
        json_out(array_map(fn($m)=>suivi($m,$db), $db->query("SELECT * FROM membres ORDER BY nom")->fetchAll()));
    }
    if ($method === 'GET' && $id !== null) {
        if (!$isAdmin && $myMembreId !== $id) json_out(['message' => 'Accès refusé'], 403);
        $s=$db->prepare("SELECT * FROM membres WHERE id=?"); $s->execute([$id]);
        $m=$s->fetch(); if(!$m) json_out(['message'=>'Membre introuvable'],404);
        $data=suivi($m,$db);
        $sc=$db->prepare("SELECT * FROM cotisations WHERE membre_id=? ORDER BY date_paiement DESC");
        $sc->execute([$id]);
        $data['cotisations']=array_map(function($c){
            $d=DateTime::createFromFormat('Y-m-d',substr($c['date_paiement'],0,10));
            return ['id'=>(int)$c['id'],'code_paiement'=>cp((int)$c['id']),'mois'=>$c['mois'],'montant_paye'=>(float)$c['montant_paye'],'date_paiement'=>$d?$d->format('d/m/Y'):$c['date_paiement']];
        },$sc->fetchAll());
        json_out($data);
    }
}

json_out(['message' => "Endpoint '$uri' introuvable"], 404);
