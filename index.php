<?php
// ========================================================
// Dao Derma - Single File Application
// Reviews + Auth Pages + Location + Admin Button + Custom Confirm Modal
// ========================================================
ob_start();
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');
session_start();

define('DB_HOST', 'localhost');
define('DB_NAME', 'dao_derma');
define('DB_USER', 'root');
define('DB_PASS', '');

function jsonResponse($data, $code = 200) {
    while (ob_get_level() > 0) { ob_end_clean(); }
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function ensureSchema($pdo) {
    static $done = false;
    if ($done) return;

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) NOT NULL UNIQUE,
            email VARCHAR(100) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role ENUM('user','admin') NOT NULL DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS categories (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(80) NOT NULL UNIQUE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS products (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(150) NOT NULL,
            category_id INT NOT NULL,
            price DECIMAL(10,2) NOT NULL DEFAULT 0,
            image VARCHAR(255) DEFAULT NULL,
            stock INT NOT NULL DEFAULT 0,
            sold INT NOT NULL DEFAULT 0,
            size VARCHAR(50) DEFAULT NULL,
            origin VARCHAR(80) DEFAULT 'Syria',
            mfg VARCHAR(50) DEFAULT NULL,
            exp VARCHAR(50) DEFAULT NULL,
            description TEXT,
            details TEXT,
            directions TEXT,
            ingredients TEXT,
            precautions TEXT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS news (
            id INT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(200) NOT NULL,
            type ENUM('Announcement','News','Product') NOT NULL DEFAULT 'News',
            description TEXT NOT NULL,
            date_label VARCHAR(50) DEFAULT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS reviews (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            username VARCHAR(50) NOT NULL,
            stars TINYINT NOT NULL DEFAULT 0,
            review_text TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $count = (int)$pdo->query("SELECT COUNT(*) FROM categories")->fetchColumn();
    if ($count === 0) {
        $pdo->exec("INSERT INTO categories (name) VALUES
            ('Body Oil'),('Body Lotion'),('Body Butter'),('Body Wash'),('Body Scrub')");
    }

    $done = true;
}

function getDB() {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $pdo = new PDO(
                "mysql:host=" . DB_HOST . ";charset=utf8mb4",
                DB_USER, DB_PASS,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false
                ]
            );
            $pdo->exec("CREATE DATABASE IF NOT EXISTS `" . DB_NAME . "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $pdo->exec("USE `" . DB_NAME . "`");
            ensureSchema($pdo);
        } catch (Throwable $e) {
            jsonResponse(['error' => 'DB failed: ' . $e->getMessage()], 500);
        }
    }
    return $pdo;
}

function requireAuth() {
    if (empty($_SESSION['user_id'])) jsonResponse(['error' => 'Authentication required'], 401);
    return (int)$_SESSION['user_id'];
}

function requireAdmin() {
    if (empty($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin')
        jsonResponse(['error' => 'Admin access required'], 403);
    return (int)$_SESSION['user_id'];
}

function shortText($text, $len = 200) {
    $text = (string)$text;
    return function_exists('mb_substr') ? mb_substr($text, 0, $len) : substr($text, 0, $len);
}

// ========================================================
// API ROUTER
// ========================================================
$api = $_GET['api'] ?? '';
if ($api !== '') {
    try {
        $db = getDB();

        switch ($api) {

            case 'ping':
                jsonResponse([
                    'ok' => true,
                    'php' => PHP_VERSION,
                    'session' => session_status() === PHP_SESSION_ACTIVE ? 'active' : 'inactive',
                    'db' => 'ok',
                    'user' => $_SESSION['username'] ?? null
                ]);

            case 'register':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $username = trim($_POST['username'] ?? '');
                $email    = trim($_POST['email'] ?? '');
                $password = $_POST['password'] ?? '';
                $confirm  = $_POST['confirm'] ?? '';

                if (strlen($username) < 3) jsonResponse(['error' => 'Username must be at least 3 characters'], 422);
                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) jsonResponse(['error' => 'Invalid email'], 422);
                if (strlen($password) < 6) jsonResponse(['error' => 'Password must be at least 6 characters'], 422);
                if ($password !== $confirm) jsonResponse(['error' => 'Passwords do not match'], 422);

                $stmt = $db->prepare("SELECT id FROM users WHERE username=? OR email=?");
                $stmt->execute([$username, $email]);
                if ($stmt->fetch()) jsonResponse(['error' => 'Username or email already exists'], 409);

                $hash = password_hash($password, PASSWORD_DEFAULT);
                $stmt = $db->prepare("INSERT INTO users (username,email,password_hash,role) VALUES (?,?,?,'user')");
                $stmt->execute([$username, $email, $hash]);
                $id = (int)$db->lastInsertId();

                $_SESSION['user_id'] = $id;
                $_SESSION['username'] = $username;
                $_SESSION['role'] = 'user';

                jsonResponse(['success' => true, 'user' => [
                    'id' => $id, 'username' => $username, 'email' => $email, 'role' => 'user'
                ]]);

            case 'login':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $username = trim($_POST['username'] ?? '');
                $password = $_POST['password'] ?? '';
                if (strlen($username) < 3) jsonResponse(['error' => 'Username required'], 422);
                if (strlen($password) < 4) jsonResponse(['error' => 'Password required'], 422);

                $stmt = $db->prepare("SELECT id,username,email,password_hash,role FROM users WHERE username=?");
                $stmt->execute([$username]);
                $u = $stmt->fetch();
                if (!$u || !password_verify($password, $u['password_hash']))
                    jsonResponse(['error' => 'Invalid username or password'], 401);

                $_SESSION['user_id'] = (int)$u['id'];
                $_SESSION['username'] = $u['username'];
                $_SESSION['role'] = $u['role'];

                jsonResponse(['success' => true, 'user' => [
                    'id' => (int)$u['id'], 'username' => $u['username'],
                    'email' => $u['email'], 'role' => $u['role']
                ]]);

            case 'me':
                if (empty($_SESSION['user_id'])) jsonResponse(['user' => null]);
                jsonResponse(['user' => [
                    'id' => (int)$_SESSION['user_id'],
                    'username' => $_SESSION['username'],
                    'role' => $_SESSION['role']
                ]]);

            case 'logout':
                session_unset();
                session_destroy();
                jsonResponse(['success' => true]);

            case 'delete_account':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $uid = requireAuth();
                $stmt = $db->prepare("DELETE FROM users WHERE id=?");
                $stmt->execute([$uid]);
                session_unset();
                session_destroy();
                jsonResponse(['success' => true]);

            case 'users_list':
                requireAdmin();
                $stmt = $db->query("SELECT id,username,email,role,created_at FROM users ORDER BY id DESC");
                jsonResponse(['users' => $stmt->fetchAll()]);

            case 'user_delete':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                if ($id === (int)$_SESSION['user_id']) jsonResponse(['error' => 'Cannot delete yourself'], 400);
                $stmt = $db->prepare("SELECT role FROM users WHERE id=?");
                $stmt->execute([$id]);
                $r = $stmt->fetch();
                if (!$r) jsonResponse(['error' => 'User not found'], 404);
                if ($r['role'] === 'admin') jsonResponse(['error' => 'Cannot delete admin'], 403);
                $stmt = $db->prepare("DELETE FROM users WHERE id=?");
                $stmt->execute([$id]);
                jsonResponse(['success' => true]);

            case 'user_set_role':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                $role = $_POST['role'] ?? '';
                if (!in_array($role, ['user','admin'], true)) jsonResponse(['error' => 'Invalid role'], 422);
                if ($id === (int)$_SESSION['user_id']) jsonResponse(['error' => 'Cannot change your own role'], 400);
                $stmt = $db->prepare("UPDATE users SET role=? WHERE id=?");
                $stmt->execute([$role, $id]);
                jsonResponse(['success' => true]);

            case 'products_list':
                $stmt = $db->query("SELECT p.*, c.name AS category_name FROM products p JOIN categories c ON c.id=p.category_id ORDER BY p.id ASC");
                $products = [];
                foreach ($stmt->fetchAll() as $r) {
                    $products[] = [
                        'id' => (int)$r['id'],
                        'name' => $r['name'],
                        'category' => $r['category_name'],
                        'price' => (float)$r['price'],
                        'image' => $r['image'],
                        'stock' => (int)$r['stock'],
                        'sold' => (int)$r['sold'],
                        'size' => $r['size'],
                        'origin' => $r['origin'],
                        'mfg' => $r['mfg'],
                        'exp' => $r['exp'],
                        'description' => $r['description'],
                        'details' => json_decode($r['details'] ?: '[]', true) ?: [],
                        'directions' => json_decode($r['directions'] ?: '[]', true) ?: [],
                        'ingredients' => $r['ingredients'],
                        'precautions' => json_decode($r['precautions'] ?: '[]', true) ?: []
                    ];
                }
                $cats = $db->query("SELECT name FROM categories ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
                jsonResponse(['products' => $products, 'categories' => $cats]);

            case 'product_add':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);

                $name = trim($_POST['name'] ?? '');
                $category = trim($_POST['category'] ?? '');
                $price = (float)($_POST['price'] ?? 0);
                $stock = (int)($_POST['stock'] ?? 0);
                $image = trim($_POST['image'] ?? '');
                $description = trim($_POST['description'] ?? '');
                $details = json_decode($_POST['details'] ?? '[]', true) ?: [];
                $directions = json_decode($_POST['directions'] ?? '[]', true) ?: [];
                $ingredients = trim($_POST['ingredients'] ?? '');
                $precautions = json_decode($_POST['precautions'] ?? '[]', true) ?: [];
                $size = trim($_POST['size'] ?? '');
                $origin = trim($_POST['origin'] ?? 'Syria');
                $mfg = trim($_POST['mfg'] ?? '');
                $exp = trim($_POST['exp'] ?? '');

                if (strlen($name) < 2) jsonResponse(['error' => 'Invalid product name'], 422);
                if ($price <= 0) jsonResponse(['error' => 'Invalid price'], 422);
                if (strlen($description) < 10) jsonResponse(['error' => 'Description too short'], 422);

                $stmt = $db->prepare("SELECT id FROM categories WHERE name=?");
                $stmt->execute([$category]);
                $catId = $stmt->fetchColumn();
                if (!$catId) {
                    $stmt = $db->prepare("INSERT INTO categories (name) VALUES (?)");
                    $stmt->execute([$category]);
                    $catId = $db->lastInsertId();
                }

                $stmt = $db->prepare("INSERT INTO products
                    (name,category_id,price,image,stock,sold,size,origin,mfg,exp,description,details,directions,ingredients,precautions)
                    VALUES (?,?,?,?,?,0,?,?,?,?,?,?,?,?,?)");
                $stmt->execute([
                    $name, $catId, $price, $image, $stock, $size, $origin, $mfg, $exp,
                    $description,
                    json_encode($details, JSON_UNESCAPED_UNICODE),
                    json_encode($directions, JSON_UNESCAPED_UNICODE),
                    $ingredients,
                    json_encode($precautions, JSON_UNESCAPED_UNICODE)
                ]);
                $newId = (int)$db->lastInsertId();

                $monthNames = ["January","February","March","April","May","June","July","August","September","October","November","December"];
                $now = new DateTime();
                $dateStr = $monthNames[(int)$now->format('n') - 1] . ' ' . $now->format('Y');
                $stmt = $db->prepare("INSERT INTO news (title,type,description,date_label) VALUES (?, 'Product', ?, ?)");
                $stmt->execute([
                    "New: $name",
                    shortText("$name is now available in our $category collection. $description", 200),
                    $dateStr
                ]);

                jsonResponse(['success' => true, 'id' => $newId]);

            case 'product_update':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                if ($id <= 0) jsonResponse(['error' => 'Invalid id'], 422);

                $name = trim($_POST['name'] ?? '');
                $category = trim($_POST['category'] ?? '');
                $price = (float)($_POST['price'] ?? 0);
                $stock = (int)($_POST['stock'] ?? 0);
                $image = trim($_POST['image'] ?? '');
                $description = trim($_POST['description'] ?? '');
                $details = json_decode($_POST['details'] ?? '[]', true) ?: [];
                $directions = json_decode($_POST['directions'] ?? '[]', true) ?: [];
                $ingredients = trim($_POST['ingredients'] ?? '');
                $precautions = json_decode($_POST['precautions'] ?? '[]', true) ?: [];
                $size = trim($_POST['size'] ?? '');
                $origin = trim($_POST['origin'] ?? '');
                $mfg = trim($_POST['mfg'] ?? '');
                $exp = trim($_POST['exp'] ?? '');

                $stmt = $db->prepare("SELECT id FROM categories WHERE name=?");
                $stmt->execute([$category]);
                $catId = $stmt->fetchColumn();
                if (!$catId) {
                    $stmt = $db->prepare("INSERT INTO categories (name) VALUES (?)");
                    $stmt->execute([$category]);
                    $catId = $db->lastInsertId();
                }

                $stmt = $db->prepare("UPDATE products SET
                    name=?,category_id=?,price=?,image=?,stock=?,size=?,origin=?,mfg=?,exp=?,
                    description=?,details=?,directions=?,ingredients=?,precautions=?
                    WHERE id=?");
                $stmt->execute([
                    $name, $catId, $price, $image, $stock, $size, $origin, $mfg, $exp,
                    $description,
                    json_encode($details, JSON_UNESCAPED_UNICODE),
                    json_encode($directions, JSON_UNESCAPED_UNICODE),
                    $ingredients,
                    json_encode($precautions, JSON_UNESCAPED_UNICODE),
                    $id
                ]);
                jsonResponse(['success' => true]);

            case 'product_delete':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                $stmt = $db->prepare("DELETE FROM products WHERE id=?");
                $stmt->execute([$id]);
                jsonResponse(['success' => true]);

            case 'product_add_stock':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                $amount = (int)($_POST['amount'] ?? 0);
                if ($id <= 0 || $amount <= 0) jsonResponse(['error' => 'Invalid input'], 422);
                $stmt = $db->prepare("UPDATE products SET stock = stock + ? WHERE id=?");
                $stmt->execute([$amount, $id]);
                jsonResponse(['success' => true]);

            case 'news_list':
                $stmt = $db->query("SELECT id,title,type,description,date_label FROM news ORDER BY id DESC");
                jsonResponse(['news' => $stmt->fetchAll()]);

            case 'news_add':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $title = trim($_POST['title'] ?? '');
                $type = $_POST['type'] ?? 'News';
                $description = trim($_POST['description'] ?? '');
                if (!in_array($type, ['Announcement','News','Product'], true)) $type = 'News';
                if (strlen($title) < 3 || strlen($description) < 5)
                    jsonResponse(['error' => 'Invalid input'], 422);

                $monthNames = ["January","February","March","April","May","June","July","August","September","October","November","December"];
                $now = new DateTime();
                $dateStr = $monthNames[(int)$now->format('n') - 1] . ' ' . $now->format('Y');

                $stmt = $db->prepare("INSERT INTO news (title,type,description,date_label) VALUES (?,?,?,?)");
                $stmt->execute([$title, $type, $description, $dateStr]);
                jsonResponse(['success' => true, 'id' => (int)$db->lastInsertId()]);

            case 'news_delete':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                $stmt = $db->prepare("DELETE FROM news WHERE id=?");
                $stmt->execute([$id]);
                jsonResponse(['success' => true]);

            // -------- REVIEWS --------
            case 'reviews_list':
                $stmt = $db->query("SELECT id, user_id, username, stars, review_text, created_at FROM reviews ORDER BY id DESC");
                $rows = $stmt->fetchAll();
                $total = count($rows);
                $sum = 0;
                foreach ($rows as &$r) {
                    $sum += (int)$r['stars'];
                    $r['id'] = (int)$r['id'];
                    $r['user_id'] = (int)$r['user_id'];
                    $r['stars'] = (int)$r['stars'];
                }
                unset($r);
                $avg = $total > 0 ? round($sum / $total, 1) : 0;
                jsonResponse(['reviews' => $rows, 'total' => $total, 'average' => $avg]);

            case 'review_add':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $uid = requireAuth();
                $stars = isset($_POST['stars']) ? (int)$_POST['stars'] : -1;
                $text = trim($_POST['text'] ?? '');
                if ($stars < 0 || $stars > 5) jsonResponse(['error' => 'Please choose a rating between 0 and 5 stars'], 422);
                if (strlen($text) < 3) jsonResponse(['error' => 'Review text too short'], 422);

                $stmt = $db->prepare("SELECT username FROM users WHERE id=?");
                $stmt->execute([$uid]);
                $username = $stmt->fetchColumn();
                if (!$username) jsonResponse(['error' => 'User not found'], 404);

                $stmt = $db->prepare("INSERT INTO reviews (user_id, username, stars, review_text) VALUES (?,?,?,?)");
                $stmt->execute([$uid, $username, $stars, $text]);
                jsonResponse(['success' => true, 'id' => (int)$db->lastInsertId()]);

            case 'review_delete':
                requireAdmin();
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') jsonResponse(['error' => 'Method not allowed'], 405);
                $id = (int)($_POST['id'] ?? 0);
                $stmt = $db->prepare("DELETE FROM reviews WHERE id=?");
                $stmt->execute([$id]);
                jsonResponse(['success' => true]);

            default:
                jsonResponse(['error' => 'Unknown API action'], 400);
        }
    } catch (Throwable $e) {
        jsonResponse(['error' => 'Server error: ' . $e->getMessage()], 500);
    }
}

// ========================================================
// SETUP ADMIN
// ========================================================
if (isset($_GET['setup'])) {
    $db = getDB();
    $hash = password_hash('admin123', PASSWORD_DEFAULT);
    $stmt = $db->prepare("SELECT id FROM users WHERE username='admin'");
    $stmt->execute();
    if ($stmt->fetch()) {
        $stmt = $db->prepare("UPDATE users SET password_hash=?, role='admin' WHERE username='admin'");
        $stmt->execute([$hash]);
        $msg = "Admin updated. Username: admin / Password: admin123";
    } else {
        $stmt = $db->prepare("INSERT INTO users (username,email,password_hash,role) VALUES ('admin','admin@daoderma.com',?,'admin')");
        $stmt->execute([$hash]);
        $msg = "Admin created. Username: admin / Password: admin123";
    }
    while (ob_get_level() > 0) ob_end_clean();
    echo $msg . ' <br><a href="index.php">Go to site</a>';
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dao Derma | Natural Cosmetics</title>
    <link rel="icon" type="image/jpeg" href="Photos/Logo.jpeg?v=3">
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --brand-red:#7b1113; --brand-light:#a82023; --brand-soft:#fdf5f5;
            --bg-body:#fcfafa; --bg-card:#ffffff; --text-main:#2b2b2b; --text-muted:#6e6e6e;
            --border:#eadcdc; --success:#7b1113; --success-soft:#fdf5f5; --danger:#c62828; --warning:#ed6c02;
            --shadow:0 10px 30px rgba(123,17,19,0.07); --radius:14px; --transition:all 0.3s ease;
        }
        *{margin:0;padding:0;box-sizing:border-box}
        html{scroll-behavior:smooth}
        body{font-family:'Poppins',sans-serif;background:var(--bg-body);color:var(--text-main);line-height:1.6;overflow-x:hidden}
        h1,h2,h3,h4,h5,h6,.logo-font{font-family:'Poppins',sans-serif;font-style:normal}
        em,i{font-style:normal}
        a{text-decoration:none;color:inherit}
        ul{list-style:none}
        button{font-family:inherit;cursor:pointer}
        .page{display:none}.page.active{display:block}

        header{background:rgba(255,255,255,0.95);backdrop-filter:blur(10px);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:1000;box-shadow:0 2px 15px rgba(0,0,0,0.03)}
        .nav-container{max-width:1250px;margin:0 auto;padding:12px 25px;display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap}
        .logo-box img{height:68px;width:auto;display:block;object-fit:contain;background:#fff}
        nav ul{display:flex;gap:24px;align-items:center;flex-wrap:wrap}
        nav a{font-weight:500;font-size:0.95rem;color:var(--text-main);transition:var(--transition);position:relative;cursor:pointer}
        nav a::after{content:'';position:absolute;bottom:-4px;left:0;width:0;height:2px;background:var(--brand-red);transition:var(--transition)}
        nav a:hover{color:var(--brand-red)}
        nav a:hover::after{width:100%}

        .header-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
        .cart-btn{background:var(--brand-soft);color:var(--brand-red);border:1px solid var(--border);padding:8px 16px;border-radius:30px;font-weight:600;display:flex;align-items:center;gap:8px;transition:var(--transition)}
        .cart-btn:hover{background:var(--brand-red);color:#fff}
        .cart-count{background:var(--brand-red);color:#fff;font-size:0.75rem;padding:2px 7px;border-radius:50%}
        .cart-btn:hover .cart-count{background:#fff;color:var(--brand-red)}
        .login-btn{background:var(--brand-red);color:#fff;border:none;padding:9px 20px;border-radius:30px;font-weight:500;transition:var(--transition)}
        .login-btn:hover{background:var(--brand-light)}
        .signin-btn{background:transparent;color:var(--brand-red);border:2px solid var(--brand-red);padding:7px 18px;border-radius:30px;font-weight:600;transition:var(--transition)}
        .signin-btn:hover{background:var(--brand-red);color:#fff}
        .user-pill{font-size:0.9rem;color:var(--brand-red);font-weight:600;background:var(--brand-soft);padding:6px 14px;border-radius:20px}

        .admin-header-link {
            background: var(--brand-soft);
            color: var(--brand-red);
            border: 2px solid var(--brand-red);
            padding: 7px 18px;
            border-radius: 30px;
            font-weight: 600;
            font-size: 0.95rem;
            cursor: pointer;
            transition: var(--transition);
            text-decoration: none;
            display: inline-block;
        }
        .admin-header-link:hover {
            background: var(--brand-red);
            color: #fff;
            transform: translateY(-1px);
        }
        .admin-header-link.active-nav {
            background: var(--brand-red);
            color: #fff;
        }

        .hero-slider{position:relative;width:100%;height:78vh;min-height:520px;max-height:820px;overflow:hidden;background:#2b0708}
        .hero-slider .slide{position:absolute;inset:0;background-size:cover;background-position:center;opacity:0;transform:scale(1.06);transition:opacity 1.2s ease, transform 6s ease}
        .hero-slider .slide.active{opacity:1;transform:scale(1)}
        .hero-slider::after{content:'';position:absolute;inset:0;background:linear-gradient(to bottom, rgba(43,7,8,0.45), rgba(43,7,8,0.55));z-index:2}
        .hero-content{position:absolute;inset:0;z-index:3;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:0 25px;color:#fff}
        .hero-content .eyebrow{display:inline-block;background:rgba(255,255,255,0.18);backdrop-filter:blur(6px);border:1px solid rgba(255,255,255,0.35);color:#fff;font-size:0.78rem;font-weight:600;letter-spacing:2px;text-transform:uppercase;padding:8px 20px;border-radius:30px;margin-bottom:22px}
        .hero-content h1{font-size:3.8rem;font-weight:700;line-height:1.15;margin-bottom:18px;text-shadow:0 6px 30px rgba(0,0,0,0.45);max-width:900px}
        .hero-content p{font-size:1.1rem;max-width:650px;margin-bottom:32px;color:rgba(255,255,255,0.92);text-shadow:0 3px 18px rgba(0,0,0,0.5)}
        .hero-content .hero-buttons{display:flex;gap:15px;flex-wrap:wrap;justify-content:center}
        .hero-content .btn-primary{background:#fff;color:var(--brand-red)}
        .hero-content .btn-outline{color:#fff;border-color:#fff}
        .hero-content .btn-outline:hover{background:#fff;color:var(--brand-red)}
        .slider-dots{position:absolute;bottom:26px;left:50%;transform:translateX(-50%);z-index:4;display:flex;gap:10px}
        .slider-dots button{width:10px;height:10px;border-radius:50%;border:none;background:rgba(255,255,255,0.45);transition:var(--transition)}
        .slider-dots button.active{background:#fff;width:30px;border-radius:10px}

        .btn-primary{background:var(--brand-red);color:#fff;padding:13px 32px;border-radius:30px;border:none;font-weight:600;transition:var(--transition);display:inline-block;cursor:pointer}
        .btn-primary:hover{background:var(--brand-light);transform:translateY(-2px);box-shadow:0 8px 20px rgba(123,17,19,0.25)}
        .btn-outline{background:transparent;color:var(--brand-red);border:2px solid var(--brand-red);padding:11px 28px;border-radius:30px;font-weight:600;transition:var(--transition);display:inline-block}
        .btn-outline:hover{background:var(--brand-red);color:#fff}

        .features-strip{max-width:1250px;margin:60px auto;padding:0 25px;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:20px}
        .feature-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:25px;text-align:center;box-shadow:var(--shadow);transition:var(--transition)}
        .feature-card:hover{transform:translateY(-5px)}
        .feature-icon{font-size:2rem;margin-bottom:10px;color:var(--brand-red)}
        .feature-card h3{font-size:1.15rem;font-weight:700;margin-bottom:6px}
        .feature-card p{font-size:0.88rem;color:var(--text-muted)}

        .news-section{max-width:1250px;margin:60px auto;padding:0 25px}
        .news-header{display:flex;justify-content:space-between;align-items:flex-end;flex-wrap:wrap;gap:16px;margin-bottom:28px}
        .news-header h2{color:var(--brand-red);font-size:2rem;font-weight:700}
        .news-header p{color:var(--text-muted);font-size:0.95rem}
        .news-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:24px}
        .news-card{background:#fff;border:1px solid var(--border);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow);transition:var(--transition);display:flex;flex-direction:column;gap:10px;position:relative;overflow:hidden}
        .news-card::before{content:'';position:absolute;top:0;left:0;width:5px;height:100%;background:var(--brand-red)}
        .news-card:hover{transform:translateY(-5px);box-shadow:0 16px 35px rgba(123,17,19,0.12)}
        .news-badge{display:inline-block;align-self:flex-start;font-size:0.72rem;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;padding:4px 12px;border-radius:20px}
        .news-badge.announcement{background:var(--success-soft);color:var(--success)}
        .news-badge.news{background:var(--brand-soft);color:var(--brand-red)}
        .news-badge.product{background:#fff3e0;color:var(--warning)}
        .news-card h3{font-size:1.12rem;font-weight:600;line-height:1.4}
        .news-card p{font-size:0.9rem;color:var(--text-muted);line-height:1.7;flex:1}
        .news-date{font-size:0.78rem;color:var(--text-muted);border-top:1px solid var(--border);padding-top:10px;margin-top:auto}
        .news-empty{grid-column:1/-1;text-align:center;padding:40px;color:var(--text-muted);background:#fff;border:1px dashed var(--border);border-radius:var(--radius)}
        .admin-news-list{display:flex;flex-direction:column;gap:12px;margin-top:20px}
        .admin-news-item{display:flex;justify-content:space-between;align-items:center;gap:14px;background:var(--brand-soft);border:1px solid var(--border);border-radius:10px;padding:14px 18px;flex-wrap:wrap}
        .admin-news-item .news-info{flex:1;min-width:200px}
        .admin-news-item .news-info h4{font-size:0.95rem;font-weight:600;margin-bottom:4px}
        .admin-news-item .news-info span{font-size:0.78rem;color:var(--text-muted)}

        .tracker-section{max-width:1250px;margin:80px auto;padding:0 25px;display:grid;grid-template-columns:1fr 1fr;align-items:center;gap:55px}
        .tracker-image-box img{width:100%;border-radius:24px;box-shadow:var(--shadow);border:4px solid #fff;background:#fff;display:block}
        .tracker-text .eyebrow{display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;padding:6px 16px;border-radius:20px;margin-bottom:16px}
        .tracker-text h2{font-size:2rem;font-weight:700;color:var(--brand-red);margin-bottom:18px;line-height:1.3}
        .tracker-text p{color:var(--text-muted);font-size:1rem;margin-bottom:16px}
        .tracker-text .highlight{color:var(--brand-red);font-weight:600}
        .download-btn{display:inline-flex;align-items:center;gap:10px;background:var(--brand-red);color:#fff;padding:15px 34px;border-radius:30px;border:none;font-weight:600;font-size:1rem;transition:var(--transition);margin-top:10px;box-shadow:0 8px 20px rgba(123,17,19,0.22)}
        .download-btn:hover{background:var(--brand-light);transform:translateY(-2px)}

        .section-wrapper{max-width:1250px;margin:60px auto;padding:0 25px}
        .section-top{display:flex;justify-content:space-between;align-items:flex-end;flex-wrap:wrap;gap:20px;margin-bottom:35px}
        .section-top h2{font-size:2rem;font-weight:700;color:var(--brand-red)}
        .filter-select{padding:10px 18px;border-radius:10px;border:1px solid var(--border);background:#fff;font-size:0.95rem;color:var(--text-main);outline:none}
        .product-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:28px}
        .product-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;box-shadow:var(--shadow);transition:var(--transition);display:flex;flex-direction:column;position:relative}
        .product-card:hover{transform:translateY(-7px);box-shadow:0 16px 35px rgba(123,17,19,0.12)}
        .product-img-wrap{position:relative;height:220px;overflow:hidden;background:#fff;display:flex;align-items:center;justify-content:center}
        .product-img-wrap img{width:100%;height:100%;object-fit:contain;padding:10px;background:#fff;transition:transform 0.5s ease}
        .product-card:hover .product-img-wrap img{transform:scale(1.06)}
        .category-badge{position:absolute;top:12px;left:12px;background:rgba(255,255,255,0.92);color:var(--brand-red);font-size:0.75rem;font-weight:600;padding:4px 12px;border-radius:20px;z-index:2}
        .card-content{padding:20px;display:flex;flex-direction:column;flex:1}
        .card-content h3{font-size:1.15rem;font-weight:600;margin-bottom:8px}
        .card-content p{font-size:0.88rem;color:var(--text-muted);margin-bottom:16px;flex:1}
        .price-action{display:flex;justify-content:space-between;align-items:center;padding-top:14px;border-top:1px solid var(--border);gap:10px}
        .price{font-size:1.25rem;font-weight:700;color:var(--brand-red)}
        .card-btns{display:flex;gap:8px;flex-wrap:wrap}
        .btn-add-cart{background:var(--brand-red);color:#fff;border:none;padding:8px 14px;border-radius:8px;font-size:0.82rem;font-weight:600;transition:var(--transition)}
        .btn-add-cart:hover{background:var(--brand-light)}
        .btn-view{background:var(--brand-soft);color:var(--brand-red);border:1px solid var(--border);padding:8px 12px;border-radius:8px;font-size:0.82rem;font-weight:600}
        .btn-delete{background:#ffebee;color:var(--danger);border:none;padding:8px 12px;border-radius:8px;font-size:0.82rem;font-weight:600}
        .btn-delete:hover{background:var(--danger);color:#fff}
        .btn-edit{background:#fff3e0;color:var(--warning);border:none;padding:8px 12px;border-radius:8px;font-size:0.82rem;font-weight:600}
        .btn-edit:hover{background:var(--warning);color:#fff}

        .reviews-section{max-width:1250px;margin:40px auto 70px;padding:0 25px}
        .reviews-header{text-align:center;margin-bottom:30px}
        .reviews-header h2{color:var(--brand-red);font-size:2rem;font-weight:700;margin-bottom:10px}
        .reviews-header p{color:var(--text-muted);max-width:600px;margin:0 auto 8px}
        .reviews-summary{display:inline-flex;align-items:center;gap:10px;background:var(--brand-soft);border:1px solid var(--border);padding:8px 20px;border-radius:30px;margin-top:14px;font-weight:600;color:var(--brand-red)}
        .reviews-summary .stars{color:#f5a623;letter-spacing:2px}
        .reviews-toggle-btn{display:inline-flex;align-items:center;gap:10px;background:var(--brand-red);color:#fff;border:none;padding:13px 30px;border-radius:30px;font-weight:600;font-size:0.95rem;transition:var(--transition);box-shadow:0 8px 20px rgba(123,17,19,0.22)}
        .reviews-grid{display:none;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:24px;margin-top:30px}
        .reviews-grid.open{display:grid}
        .review-card{background:#fff;border:1px solid var(--border);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px}
        .review-top{display:flex;align-items:center;gap:12px}
        .review-avatar{width:46px;height:46px;border-radius:50%;background:var(--brand-red);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:1.1rem;flex-shrink:0}
        .review-name{font-weight:600;font-size:0.98rem}
        .review-date{font-size:0.78rem;color:var(--text-muted)}
        .review-stars{color:#f5a623;font-size:0.95rem;letter-spacing:2px}
        .review-text{font-size:0.92rem;color:var(--text-muted);line-height:1.7;flex:1}
        .review-product{display:inline-block;align-self:flex-start;background:var(--brand-soft);color:var(--brand-red);font-size:0.76rem;font-weight:600;padding:5px 12px;border-radius:20px;border:1px solid var(--border)}

        .rating-picker{display:flex;gap:6px;font-size:1.9rem;cursor:pointer;user-select:none}
        .rating-picker span{color:#d9d9d9;transition:transform 0.15s ease, color 0.15s ease}
        .rating-picker span.active{color:#f5a623}
        .rating-picker span:hover{transform:scale(1.15)}

        /* LOCATION */
        .location-section{max-width:1250px;margin:80px auto;padding:0 25px;scroll-margin-top:100px}
        .location-header{text-align:center;margin-bottom:36px}
        .location-header .eyebrow{display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:700;letter-spacing:2px;text-transform:uppercase;padding:7px 18px;border-radius:20px;margin-bottom:20px}
        .location-header h2{font-size:2.4rem;font-weight:800;color:var(--brand-red);line-height:1.2;margin-bottom:16px}
        .location-header p{font-size:1.06rem;color:var(--text-muted);max-width:680px;margin:0 auto;line-height:1.9}
        .location-map-wrap{position:relative;border-radius:24px;overflow:hidden;box-shadow:0 20px 50px rgba(123,17,19,0.15);border:1px solid var(--border);background:#fff;padding:10px}
        .location-map-wrap iframe{display:block;width:100%;height:480px;border:0;border-radius:16px}
        .location-info-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:20px;margin-top:28px}
        .location-info-card{background:#fff;border:1px solid var(--border);border-radius:var(--radius);padding:24px;text-align:center;box-shadow:var(--shadow);border-top:4px solid var(--brand-red)}
        .location-info-card .lbl{font-size:0.72rem;letter-spacing:0.6px;text-transform:uppercase;color:var(--text-muted);display:block;margin-bottom:8px;font-weight:600}
        .location-info-card .val{font-weight:700;color:var(--brand-red);font-size:1rem;line-height:1.5}
        .location-open-btn{display:inline-flex;align-items:center;gap:10px;background:var(--brand-red);color:#fff;padding:14px 32px;border-radius:30px;font-weight:600;font-size:0.98rem;transition:var(--transition);margin-top:26px;box-shadow:0 8px 20px rgba(123,17,19,0.22)}
        .location-open-btn:hover{background:var(--brand-light);transform:translateY(-2px);box-shadow:0 12px 26px rgba(123,17,19,0.32)}
        .location-open-wrap{text-align:center}

        @media (max-width:650px){
            .location-map-wrap iframe{height:340px}
            .location-header h2{font-size:1.7rem}
        }

        /* AUTH PAGES */
        .auth-page-wrapper{max-width:620px;margin:60px auto 90px;padding:0 25px}
        .auth-hero{text-align:center;margin-bottom:40px}
        .auth-hero .eyebrow{display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:700;letter-spacing:2px;text-transform:uppercase;padding:7px 18px;border-radius:20px;margin-bottom:20px}
        .auth-hero h1{font-size:2.6rem;font-weight:800;color:var(--brand-red);line-height:1.2;margin-bottom:14px}
        .auth-hero p{font-size:1.04rem;color:var(--text-muted);max-width:480px;margin:0 auto;line-height:1.85}
        .auth-card{background:#fff;border:1px solid var(--border);border-radius:20px;padding:42px 38px 36px;box-shadow:0 18px 45px rgba(123,17,19,0.10);position:relative;overflow:hidden}
        .auth-card::before{content:'';position:absolute;top:0;left:0;width:6px;height:100%;background:linear-gradient(180deg,var(--brand-red),var(--brand-light))}
        .auth-card::after{content:'';position:absolute;top:-60px;right:-60px;width:200px;height:200px;background:var(--brand-soft);border-radius:50%;opacity:0.55}
        .auth-card-content{position:relative;z-index:2}
        .auth-card h2{color:var(--brand-red);font-size:1.5rem;font-weight:700;margin-bottom:8px;text-align:center}
        .auth-card .auth-sub{text-align:center;color:var(--text-muted);font-size:0.9rem;margin-bottom:28px}
        .auth-card .form-group{margin-bottom:18px}
        .auth-card .form-group label{display:block;font-size:0.85rem;font-weight:600;margin-bottom:6px;color:var(--text-main)}
        .auth-card .form-group input{width:100%;padding:13px 16px;border:1.5px solid var(--border);border-radius:10px;font-family:inherit;font-size:0.95rem;background:#fff;transition:var(--transition)}
        .auth-card .form-group input:focus{outline:none;border-color:var(--brand-red);box-shadow:0 0 0 4px rgba(123,17,19,0.08)}
        .auth-card .btn-primary{width:100%;padding:14px;margin-top:6px;font-size:1rem;border-radius:12px}
        .auth-card .form-error{color:var(--danger);font-size:0.82rem;margin-top:6px;display:none}
        .auth-card .form-error.show{display:block}
        .auth-switch{text-align:center;margin-top:24px;font-size:0.9rem;color:var(--text-muted)}
        .auth-switch a{color:var(--brand-red);font-weight:700;cursor:pointer;margin-left:4px;transition:var(--transition)}
        .auth-switch a:hover{text-decoration:underline}

        @media (max-width:650px){
            .auth-page-wrapper{margin:40px auto 70px}
            .auth-card{padding:30px 22px 26px}
            .auth-hero h1{font-size:1.9rem}
        }

        /* ==================== CUSTOM CONFIRM CARD ==================== */
        .confirm-overlay {
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.55);
            display: none;
            justify-content: center;
            align-items: center;
            z-index: 3000;
            padding: 20px;
            animation: fadeInOverlay 0.2s ease;
        }
        .confirm-overlay.active { display: flex; }
        @keyframes fadeInOverlay { from { opacity: 0; } to { opacity: 1; } }

        .confirm-card {
            background: #fff;
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 34px 32px 28px;
            box-shadow: 0 25px 60px rgba(0,0,0,0.25);
            position: relative;
            overflow: hidden;
            width: 100%;
            max-width: 440px;
            animation: popInConfirm 0.25s ease;
        }
        @keyframes popInConfirm {
            from { transform: scale(0.9); opacity: 0; }
            to   { transform: scale(1); opacity: 1; }
        }
        .confirm-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            width: 6px;
            height: 100%;
            background: linear-gradient(180deg, var(--brand-red), var(--brand-light));
        }
        .confirm-card::after {
            content: '';
            position: absolute;
            top: -50px;
            right: -50px;
            width: 160px;
            height: 160px;
            background: var(--brand-soft);
            border-radius: 50%;
            opacity: 0.55;
            pointer-events: none;
        }
        .confirm-card-content {
            position: relative;
            z-index: 2;
        }
        .confirm-icon {
            width: 54px;
            height: 54px;
            border-radius: 50%;
            background: #ffebee;
            color: var(--danger);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.7rem;
            margin: 0 auto 14px;
            font-weight: 800;
        }
        .confirm-title {
            color: var(--brand-red);
            font-size: 1.35rem;
            font-weight: 700;
            text-align: center;
            margin-bottom: 10px;
        }
        .confirm-message {
            color: var(--text-muted);
            font-size: 0.94rem;
            line-height: 1.7;
            text-align: center;
            margin-bottom: 24px;
        }
        .confirm-message b { color: var(--text-main); }
        .confirm-actions {
            display: flex;
            gap: 10px;
            justify-content: center;
            flex-wrap: wrap;
        }
        .confirm-btn {
            border: none;
            border-radius: 30px;
            padding: 12px 28px;
            font-weight: 600;
            font-size: 0.94rem;
            cursor: pointer;
            transition: var(--transition);
            min-width: 130px;
        }
        .confirm-btn-cancel {
            background: var(--brand-soft);
            color: var(--brand-red);
            border: 2px solid var(--border);
        }
        .confirm-btn-cancel:hover {
            background: #fff;
            border-color: var(--brand-red);
        }
        .confirm-btn-danger {
            background: var(--danger);
            color: #fff;
            box-shadow: 0 8px 20px rgba(198, 40, 40, 0.28);
        }
        .confirm-btn-danger:hover {
            background: #a81f1f;
            transform: translateY(-1px);
            box-shadow: 0 10px 22px rgba(198, 40, 40, 0.35);
        }
        .confirm-btn-ok {
            background: var(--brand-red);
            color: #fff;
            box-shadow: 0 8px 20px rgba(123, 17, 19, 0.25);
        }
        .confirm-btn-ok:hover {
            background: var(--brand-light);
            transform: translateY(-1px);
        }

        .about-section-new{max-width:1100px;margin:80px auto;padding:0 25px}
        .about-frame{background:#fff;border:1px solid var(--border);border-radius:24px;box-shadow:var(--shadow);padding:60px 55px;position:relative;overflow:hidden}
        .about-frame::before{content:'';position:absolute;top:0;left:0;width:6px;height:100%;background:linear-gradient(180deg,var(--brand-red),var(--brand-light))}
        .about-frame::after{content:'';position:absolute;top:-80px;right:-80px;width:260px;height:260px;background:var(--brand-soft);border-radius:50%;opacity:0.7}
        .about-frame-content{position:relative;z-index:2;max-width:820px;margin:0 auto;text-align:center}
        .about-frame .eyebrow{display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:700;letter-spacing:2px;text-transform:uppercase;padding:7px 18px;border-radius:20px;margin-bottom:22px}
        .about-frame h2{font-size:2.6rem;font-weight:800;color:var(--brand-red);line-height:1.2;margin-bottom:24px}
        .about-divider{width:70px;height:3px;background:var(--brand-red);border-radius:2px;margin:0 auto 32px}
        .about-frame p{font-size:1.04rem;line-height:1.95;color:var(--text-muted);margin-bottom:18px}
        .about-frame p strong{color:var(--brand-red);font-weight:700}
        .about-frame .closing{font-size:1.15rem;font-weight:700;color:var(--brand-red);margin-top:30px;line-height:1.7}

        .why-page-wrapper{max-width:980px;margin:60px auto 90px;padding:0 25px}
        .why-hero{text-align:center;margin-bottom:50px}
        .why-hero .eyebrow{display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:700;letter-spacing:2px;text-transform:uppercase;padding:7px 18px;border-radius:20px;margin-bottom:20px}
        .why-hero h1{font-size:2.8rem;font-weight:800;color:var(--brand-red);line-height:1.2;margin-bottom:18px}
        .why-hero p{font-size:1.06rem;color:var(--text-muted);max-width:700px;margin:0 auto;line-height:1.9}
        .why-block{background:#fff;border:1px solid var(--border);border-left:5px solid var(--brand-red);border-radius:var(--radius);padding:34px 38px;margin-bottom:24px;box-shadow:var(--shadow)}
        .why-block h3{color:var(--brand-red);font-size:1.4rem;font-weight:700;margin-bottom:14px}
        .why-block p{color:var(--text-muted);font-size:1rem;line-height:1.95;margin-bottom:12px}
        .why-block p strong{color:var(--brand-red);font-weight:700}
        .why-quote{text-align:center;padding:44px 24px 10px;margin-top:40px}
        .why-quote .line{width:60px;height:3px;background:var(--brand-red);border-radius:2px;margin:0 auto 22px}
        .why-quote p{font-size:1.35rem;font-weight:700;color:var(--brand-red);line-height:1.7;max-width:760px;margin:0 auto}

        .detail-page-wrapper{max-width:1150px;margin:40px auto 90px;padding:0 25px}
        .back-btn{display:inline-flex;align-items:center;gap:8px;background:var(--brand-soft);color:var(--brand-red);border:1px solid var(--border);padding:9px 20px;border-radius:30px;font-weight:600;font-size:0.9rem;margin-bottom:28px;transition:var(--transition)}
        .back-btn:hover{background:var(--brand-red);color:#fff}
        .detail-hero{display:grid;grid-template-columns:1fr 1fr;gap:45px;align-items:center;margin-bottom:50px}
        .detail-image-box{background:#fff;border:1px solid var(--border);border-radius:20px;padding:24px;box-shadow:var(--shadow);display:flex;align-items:center;justify-content:center;min-height:380px}
        .detail-image-box img{max-width:100%;max-height:420px;object-fit:contain}
        .detail-hero-info .category-badge{position:static;display:inline-block;background:var(--brand-soft);color:var(--brand-red);font-size:0.78rem;font-weight:600;padding:6px 14px;border-radius:20px;margin-bottom:14px;border:1px solid var(--border)}
        .detail-hero-info h1{font-size:2.2rem;font-weight:800;color:var(--brand-red);line-height:1.25;margin-bottom:16px}
        .detail-hero-info .detail-desc{font-size:1rem;color:var(--text-muted);line-height:1.85;margin-bottom:22px}
        .detail-hero-info .detail-price{font-size:2rem;font-weight:800;color:var(--brand-red);margin-bottom:24px}
        .detail-section{background:#fff;border:1px solid var(--border);border-radius:var(--radius);padding:30px 34px;margin-bottom:22px;box-shadow:var(--shadow)}
        .detail-section h3{color:var(--brand-red);font-size:1.3rem;font-weight:700;margin-bottom:16px;display:flex;align-items:center;gap:10px}
        .detail-section h3::before{content:'';width:24px;height:3px;background:var(--brand-red);border-radius:2px}
        .detail-section ul li{font-size:0.96rem;padding:8px 0 8px 26px;position:relative;line-height:1.75;border-bottom:1px dashed var(--border)}
        .detail-section ul li:last-child{border-bottom:none}
        .detail-section ul li::before{content:'✓';position:absolute;left:0;color:var(--brand-red);font-weight:700}
        .detail-section p{font-size:0.96rem;color:var(--text-muted);line-height:1.9}
        .detail-section.warning{border-left:5px solid var(--warning)}
        .detail-section.warning h3::before{background:var(--warning)}
        .detail-section.warning ul li::before{content:'!';color:var(--warning)}
        .detail-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px}
        .detail-meta-box{background:var(--brand-soft);border:1px solid var(--border);border-radius:10px;padding:16px;text-align:center}
        .detail-meta-box .lbl{font-size:0.72rem;letter-spacing:0.6px;text-transform:uppercase;color:var(--text-muted);display:block;margin-bottom:4px;font-weight:600}
        .detail-meta-box .val{font-weight:700;color:var(--brand-red);font-size:0.95rem}

        .admin-page-wrapper{max-width:1250px;margin:40px auto 70px;padding:0 25px}
        .admin-page-title{color:var(--brand-red);font-size:2rem;font-weight:800;margin-bottom:6px}
        .admin-page-sub{color:var(--text-muted);margin-bottom:30px}
        .admin-stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:20px;margin-bottom:40px}
        .admin-stat-card{background:#fff;border:1px solid var(--border);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow);text-align:center;border-top:4px solid var(--brand-red)}
        .admin-stat-card .stat-num{font-size:1.9rem;font-weight:800;color:var(--brand-red);display:block;line-height:1.1}
        .admin-stat-card .stat-lbl{font-size:0.82rem;color:var(--text-muted);margin-top:6px}
        .admin-table-wrap{background:#fff;border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);overflow-x:auto}
        .admin-table-head{display:flex;justify-content:space-between;align-items:center;padding:20px 24px;border-bottom:1px solid var(--border);flex-wrap:wrap;gap:14px}
        .admin-table-head h3{color:var(--brand-red);font-size:1.3rem;font-weight:700}
        .admin-sort-select{padding:9px 14px;border-radius:8px;border:1px solid var(--border);background:#fff;font-family:inherit;font-size:0.88rem;outline:none}
        table.admin-table{width:100%;border-collapse:collapse;min-width:780px}
        table.admin-table th{text-align:left;padding:14px 18px;font-size:0.78rem;text-transform:uppercase;letter-spacing:0.6px;color:var(--text-muted);background:var(--brand-soft);border-bottom:1px solid var(--border);white-space:nowrap}
        table.admin-table td{padding:14px 18px;border-bottom:1px solid var(--border);font-size:0.9rem;vertical-align:middle}
        table.admin-table tr:hover td{background:#fdf8f8}
        .admin-thumb{width:52px;height:52px;border-radius:10px;object-fit:contain;background:#fff;border:1px solid var(--border);padding:4px}
        .admin-prod-name{font-weight:600;font-size:0.92rem}
        .admin-prod-cat{font-size:0.76rem;color:var(--text-muted)}
        .stock-badge{display:inline-block;padding:4px 10px;border-radius:20px;font-size:0.78rem;font-weight:600}
        .stock-ok{background:var(--success-soft);color:var(--success)}
        .stock-low{background:#fff3e0;color:var(--warning)}
        .stock-out{background:#ffebee;color:var(--danger)}
        .admin-actions{display:flex;gap:6px;flex-wrap:wrap}
        .admin-actions button{padding:6px 11px;border-radius:7px;font-size:0.76rem;font-weight:600;border:none}
        .admin-actions .btn-edit{background:#fff3e0;color:var(--warning)}
        .admin-actions .btn-delete{background:#ffebee;color:var(--danger)}
        .admin-actions .btn-stock{background:var(--success-soft);color:var(--success)}
        .admin-empty{text-align:center;padding:40px;color:var(--text-muted)}

        .edit-modal-box{background:#fff;padding:32px 28px;border-radius:18px;width:100%;max-width:520px;position:relative;max-height:90vh;overflow-y:auto}
        .edit-modal-box h2{color:var(--brand-red);margin-bottom:18px;font-size:1.4rem;font-weight:700}
        .edit-modal-box .form-group{margin-bottom:14px}
        .edit-modal-box label{display:block;font-size:0.84rem;font-weight:600;margin-bottom:5px}
        .edit-modal-box input,.edit-modal-box select,.edit-modal-box textarea{width:100%;padding:10px 13px;border:1px solid var(--border);border-radius:8px;font-family:inherit;font-size:0.92rem;background:#fff}
        .edit-modal-box textarea{resize:vertical;min-height:80px}
        .edit-modal-row{display:grid;grid-template-columns:1fr 1fr;gap:12px}

        .cart-drawer{position:fixed;top:0;right:-420px;width:100%;max-width:400px;height:100vh;background:#fff;box-shadow:-10px 0 30px rgba(0,0,0,0.15);z-index:2500;transition:right 0.35s ease;display:flex;flex-direction:column}
        .cart-drawer.open{right:0}
        .cart-header{padding:20px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center}
        .cart-items{padding:20px;flex:1;overflow-y:auto;display:flex;flex-direction:column;gap:15px}
        .cart-item{display:flex;gap:12px;align-items:center;border-bottom:1px dashed var(--border);padding-bottom:12px}
        .cart-item img{width:60px;height:60px;border-radius:8px;object-fit:contain;background:#fff;padding:2px;border:1px solid var(--border)}
        .cart-item-info{flex:1}
        .cart-item-info h4{font-size:0.9rem;font-weight:600}
        .cart-item-info span{font-size:0.85rem;color:var(--brand-red);font-weight:600}
        .qty-controls{display:flex;align-items:center;gap:6px}
        .qty-controls button{width:24px;height:24px;border-radius:6px;border:1px solid var(--border);background:#fff}
        .cart-footer{padding:20px;border-top:1px solid var(--border);background:var(--brand-soft)}
        .cart-total{display:flex;justify-content:space-between;font-weight:700;font-size:1.1rem;margin-bottom:15px;color:var(--brand-red)}

        .admin-section{max-width:1250px;margin:0 0 40px 0;padding:30px;background:#fff;border:2px solid var(--brand-red);border-radius:18px;box-shadow:var(--shadow)}
        .admin-section h2{color:var(--brand-red);margin-bottom:20px;font-size:1.4rem;font-weight:700}
        .admin-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
        .admin-form input,.admin-form select,.admin-form textarea{padding:11px 14px;border:1px solid var(--border);border-radius:8px;font-family:inherit;background:#fff;font-size:0.92rem}
        .admin-form textarea{grid-column:1/-1;min-height:80px;resize:vertical}
        .admin-form button{background:var(--brand-red);color:#fff;border:none;border-radius:8px;font-weight:600;padding:11px}
        .admin-form button:hover{background:var(--brand-light)}

        .modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,0.55);display:none;justify-content:center;align-items:center;z-index:2000;padding:20px}
        .modal-overlay.active{display:flex}
        .modal-close{position:absolute;top:15px;right:18px;background:#fff;border:1px solid var(--border);width:36px;height:36px;border-radius:50%;font-size:1rem;z-index:10}

        .scroll-top-btn{position:fixed;bottom:26px;right:24px;width:52px;height:52px;border-radius:50%;background:var(--brand-red);color:#fff;border:none;display:flex;align-items:center;justify-content:center;box-shadow:0 8px 22px rgba(123,17,19,0.3);transition:var(--transition);z-index:1500;opacity:0;pointer-events:none;transform:translateY(10px)}
        .scroll-top-btn.show{opacity:1;pointer-events:auto;transform:translateY(0)}
        .scroll-top-btn svg{width:24px;height:24px;fill:#fff}

        footer{background:#2b0708;color:#f3e5e5;margin-top:80px;padding:50px 25px 25px}
        .footer-inner{max-width:1250px;margin:0 auto;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:35px;margin-bottom:30px}
        .footer-col h4{color:#fff;margin-bottom:14px;font-size:1.05rem;font-weight:700}
        .footer-col p,.footer-col li{font-size:0.88rem;color:#d7c3c3;margin-bottom:10px}
        .social-links{display:flex;flex-direction:column;gap:10px}
        .social-links a{display:inline-flex;align-items:center;gap:10px;color:#f3e5e5;font-size:0.9rem;transition:var(--transition);cursor:pointer}
        .social-links a:hover{color:#fff;transform:translateX(4px)}
        .social-links svg{width:20px;height:20px;fill:currentColor}
        .footer-bottom{text-align:center;border-top:1px solid rgba(255,255,255,0.12);padding-top:20px;font-size:0.85rem;color:#bfa5a5}

        @media (max-width:900px){
            .hero-content h1{font-size:2.5rem}
            .tracker-section{grid-template-columns:1fr}
            .detail-hero{grid-template-columns:1fr}
        }
        @media (max-width:650px){
            .nav-container{flex-direction:column}
            nav ul{flex-wrap:wrap;justify-content:center;gap:15px}
            .hero-content h1{font-size:2rem}
            .news-grid,.reviews-grid{grid-template-columns:1fr}
            .edit-modal-row{grid-template-columns:1fr}
            .about-frame{padding:36px 24px}
        }
    </style>
</head>
<body>

<header>
    <div class="nav-container">
        <div class="logo-box">
            <img src="Photos/Logo.jpeg" alt="Dao Derma" onerror="this.src='https://via.placeholder.com/220x68/ffffff/7b1113?text=Dao+Derma'">
        </div>
        <nav>
            <ul>
                <li><a onclick="showPage('home')" id="navHome">Home</a></li>
                <li><a onclick="showPage('products')" id="navProducts">Products</a></li>
                <li><a onclick="showPage('why')">Why Us</a></li>
                <li><a onclick="showPage('home'); setTimeout(()=>document.getElementById('news').scrollIntoView({behavior:'smooth'}),100)">News</a></li>
                <li><a onclick="showPage('home'); setTimeout(()=>document.getElementById('location').scrollIntoView({behavior:'smooth'}),100)">Our Location</a></li>
                <li><a onclick="showPage('home'); setTimeout(()=>document.getElementById('about').scrollIntoView({behavior:'smooth'}),100)">About</a></li>
            </ul>
        </nav>
        <div class="header-actions">
            <span id="userPill" class="user-pill" style="display:none;"></span>
            <button id="deleteAccountBtn" class="signin-btn" onclick="deleteMyAccount()" style="display:none;">Delete Account</button>
            <a onclick="showPage('admin')" id="navAdmin" class="admin-header-link" style="display:none;">Admin Dashboard</a>
            <button class="cart-btn" onclick="toggleCart()">Cart <span id="cartCount" class="cart-count">0</span></button>
            <button id="signinBtn" class="signin-btn" onclick="openSignupModal()">Sign Up</button>
            <button id="authBtn" class="login-btn" onclick="openLoginModal()">Login</button>
        </div>
    </div>
</header>

<!-- HOME -->
<div class="page active" id="page-home">
    <section class="hero-slider" id="heroSlider">
        <div class="slide active" style="background-image:url('Photos/hero1.jpeg');"></div>
        <div class="slide" style="background-image:url('Photos/hero2.jpeg');"></div>
        <div class="slide" style="background-image:url('Photos/hero3.jpeg');"></div>
        <div class="hero-content">
            <span class="eyebrow">Natural Cosmetics · Paris Inspired</span>
            <h1>Natural Radiance for Every Skin</h1>
            <p>Dao Derma combines pure botanical extracts with modern dermatological science to give your skin the care it truly deserves.</p>
            <div class="hero-buttons">
                <a onclick="showPage('products')" class="btn-primary">Explore Products</a>
                <a onclick="showPage('why')" class="btn-outline">Why Dao Derma</a>
            </div>
        </div>
        <div class="slider-dots" id="sliderDots"></div>
    </section>

    <section class="features-strip" id="features">
        <div class="feature-card"><div class="feature-icon">🌿</div><h3>100% Natural</h3><p>Plant-based ingredients free from harsh chemicals.</p></div>
        <div class="feature-card"><div class="feature-icon">💧</div><h3>Deep Hydration</h3><p>Locks in moisture for a smooth, glowing complexion.</p></div>
        <div class="feature-card"><div class="feature-icon">🐰</div><h3>Cruelty-Free</h3><p>Never tested on animals, always safe for daily use.</p></div>
        <div class="feature-card"><div class="feature-icon">✨</div><h3>Dermatologist Tested</h3><p>Clinically proven gentle formulas for sensitive skin.</p></div>
    </section>

    <section class="news-section" id="news">
        <div class="news-header">
            <div>
                <h2>Latest News &amp; Announcements</h2>
                <p>Stay updated with our newest products, offers, and news.</p>
            </div>
        </div>
        <div class="news-grid" id="newsGrid"></div>
    </section>

    <section class="tracker-section" id="tracker">
        <div class="tracker-text">
            <span class="eyebrow">Free Gift · PDF Download</span>
            <h2>Your Free Habit &amp; Skincare Tracker</h2>
            <p>We are gifting a <span class="highlight">free Habit &amp; Skincare Tracker</span> to everyone who wants to build consistency.</p>
            <p>Track your habits, skin routine, and daily wins in one beautiful visual guide. <span class="highlight">Small habits, healthy skin, happy you.</span></p>
            <button class="download-btn" onclick="downloadTracker()">Download Your Free Tracker</button>
        </div>
        <div class="tracker-image-box">
            <img src="Photos/tracker.jpg" alt="Tracker" onerror="this.src='https://via.placeholder.com/700x700/ffffff/7b1113?text=Your+Skincare+Tracker'">
        </div>
    </section>

    <section class="reviews-section" id="reviewsSection">
        <div class="reviews-header">
            <h2>Customer Reviews</h2>
            <p>Share your experience with Dao Derma. Rate us from 0 to 5 stars.</p>
            <div class="reviews-summary" id="reviewsSummary" style="display:none;">
                <span class="stars" id="reviewsSummaryStars"></span>
                <span id="reviewsSummaryText"></span>
            </div>
            <div style="margin-top:22px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap;">
                <button class="reviews-toggle-btn" id="reviewsToggleBtn" onclick="toggleReviews()">Show Reviews</button>
                <button class="reviews-toggle-btn" onclick="openReviewModal()">Write a Review</button>
            </div>
        </div>
        <div class="reviews-grid" id="reviewsGrid"></div>
    </section>

    <!-- OUR LOCATION -->
    <section class="location-section" id="location">
        <div class="location-header">
            <span class="eyebrow">Visit Us</span>
            <h2>Our Location</h2>
            <p>Come and discover Dao Derma in person. Our team will be happy to welcome you, answer your questions, and help you find the perfect skincare ritual for your skin.</p>
        </div>

        <div class="location-map-wrap">
            <iframe id="locationMapIframe" src="about:blank" loading="lazy" allowfullscreen referrerpolicy="no-referrer-when-downgrade" title="Dao Derma Location"></iframe>
        </div>

        <div class="location-info-grid">
            <div class="location-info-card">
                <span class="lbl">Address</span>
                <span class="val" id="locAddress">Cham City Centre, Damascus, Syria</span>
            </div>
            <div class="location-info-card">
                <span class="lbl">Working Hours</span>
                <span class="val" id="locHours">Sat – Thu · 10:00 – 20:00</span>
            </div>
            <div class="location-info-card">
                <span class="lbl">Phone</span>
                <span class="val" id="locPhone">+963 950 547 644</span>
            </div>
        </div>

        <div class="location-open-wrap">
            <a id="locOpenLink" href="#" target="_blank" rel="noopener" class="location-open-btn">
                Open in Google Maps
            </a>
        </div>
    </section>

    <section class="about-section-new" id="about">
        <div class="about-frame">
            <div class="about-frame-content">
                <span class="eyebrow">Our Story</span>
                <h2>About Dao Derma</h2>
                <div class="about-divider"></div>
                <p><strong>Dao Derma</strong> was born from a simple, quiet belief that true beauty begins with skin that is respected, nourished, and loved.</p>
                <p>Our story found its soul in <strong>Paris</strong>, where timeless elegance meets modern skincare science. We rebuilt it around <strong>natural, plant-based ingredients</strong> that work gently yet visibly on real skin.</p>
                <p>Every jar is blended in <strong>small, mindful batches</strong> with shea butter, coconut oil, and softening vitamins from trusted suppliers.</p>
                <p class="closing">Small habits, healthy skin, happy you.</p>
            </div>
        </div>
    </section>
</div>

<!-- WHY -->
<div class="page" id="page-why">
    <div class="why-page-wrapper">
        <div class="why-hero">
            <span class="eyebrow">Why Choose Us</span>
            <h1>Why Dao Derma</h1>
            <p>Because your skin deserves more than just a product. It deserves a promise.</p>
        </div>
        <div class="why-block"><h3>100% Natural Ingredients</h3><p>We source <strong>shea butter, coconut oil, sweet almond oil, argan oil, and softening vitamins</strong> from trusted suppliers, never harsh chemicals, never shortcuts.</p></div>
        <div class="why-block"><h3>Deep, Long-Lasting Hydration</h3><p>Our formulas are designed to <strong>lock in moisture for up to 12 hours</strong>, leaving your skin soft, supple, and refreshed all day long.</p></div>
        <div class="why-block"><h3>Cruelty-Free and Dermatologist Tested</h3><p>We never test on animals, and every formula is <strong>dermatologist-tested</strong> and gentle enough for sensitive skin.</p></div>
        <div class="why-block"><h3>Paris-Inspired Philosophy</h3><p>Our approach draws from the <strong>Parisian way of skincare</strong>, a quiet, sacred moment of self-respect rather than a daily chore.</p></div>
        <div class="why-block"><h3>Made in Syria with Care</h3><p>Every Dao Derma product is proudly <strong>made in Syria</strong>, crafted with the same love and attention you would expect from a family recipe.</p></div>
        <div class="why-quote"><div class="line"></div><p>Every jar is a small promise, that your skin deserves patience, kindness, and the purest ingredients nature can offer.</p></div>
    </div>
</div>

<!-- PRODUCTS -->
<div class="page" id="page-products">
    <section class="section-wrapper">
        <div class="section-top">
            <div>
                <h2>Our Skincare Collection</h2>
                <p style="color:var(--text-muted);">Handpicked formulas for body oil, lotion, body butter, wash and scrub.</p>
            </div>
            <select class="filter-select" id="categoryFilter" onchange="renderProducts()"></select>
        </div>
        <div class="product-grid" id="productGrid"></div>
    </section>
</div>

<!-- DETAIL -->
<div class="page" id="page-detail">
    <div class="detail-page-wrapper">
        <button class="back-btn" onclick="showPage('products')">&larr; Back to Products</button>
        <div class="detail-hero">
            <div class="detail-image-box"><img id="dpImg" src="" alt="Product"></div>
            <div class="detail-hero-info">
                <span class="category-badge" id="dpCategory"></span>
                <h1 id="dpName"></h1>
                <p class="detail-desc" id="dpDesc"></p>
                <div class="detail-price" id="dpPrice"></div>
                <button class="btn-primary" id="dpAddBtn">Add to Cart</button>
            </div>
        </div>
        <div class="detail-section"><h3>Key Benefits</h3><ul id="dpDetails"></ul></div>
        <div class="detail-section"><h3>Directions for Use</h3><ul id="dpDirections"></ul></div>
        <div class="detail-section"><h3>Ingredients</h3><p id="dpIngredients"></p></div>
        <div class="detail-section warning"><h3>Precautions</h3><ul id="dpPrecautions"></ul></div>
        <div class="detail-section"><h3>Product Details</h3><div class="detail-meta" id="dpMeta"></div></div>
    </div>
</div>

<!-- LOGIN PAGE -->
<div class="page" id="page-login">
    <div class="auth-page-wrapper">
        <div class="auth-hero">
            <span class="eyebrow">Welcome Back</span>
            <h1>Login to Your Account</h1>
            <p>Sign in to manage your orders, track your skincare routine, and enjoy a more personal Dao Derma experience.</p>
        </div>

        <div class="auth-card">
            <div class="auth-card-content">
                <h2>Sign In</h2>
                <p class="auth-sub">Enter your credentials below</p>
                <form onsubmit="handleLogin(event)" novalidate>
                    <div class="form-group">
                        <label>Username</label>
                        <input type="text" id="loginUser" placeholder="Enter username" autocomplete="username">
                        <div class="form-error" id="loginUserError">Username required (at least 3 characters)</div>
                    </div>
                    <div class="form-group">
                        <label>Password</label>
                        <input type="password" id="loginPass" placeholder="Enter password" autocomplete="current-password">
                        <div class="form-error" id="loginPassError">Password required (at least 4 characters)</div>
                    </div>
                    <button type="submit" class="btn-primary">Sign In</button>
                </form>
                <p class="auth-switch">
                    Don't have an account?
                    <a onclick="showPage('signup')">Create one now</a>
                </p>
            </div>
        </div>
    </div>
</div>

<!-- SIGN UP PAGE -->
<div class="page" id="page-signup">
    <div class="auth-page-wrapper">
        <div class="auth-hero">
            <span class="eyebrow">Join Us</span>
            <h1>Create Your Account</h1>
            <p>Join Dao Derma and enjoy a more personal skincare experience — save your favorites, track your orders, and be the first to know about new arrivals.</p>
        </div>

        <div class="auth-card">
            <div class="auth-card-content">
                <h2>Sign Up</h2>
                <p class="auth-sub">Fill in the details below to get started</p>
                <form onsubmit="handleSignup(event)" novalidate>
                    <div class="form-group">
                        <label>Username</label>
                        <input type="text" id="signupUser" placeholder="Choose username" autocomplete="username">
                        <div class="form-error" id="signupUserError">Username must be at least 3 characters</div>
                    </div>
                    <div class="form-group">
                        <label>Email</label>
                        <input type="email" id="signupEmail" placeholder="you@example.com" autocomplete="email">
                        <div class="form-error" id="signupEmailError">Please enter a valid email address</div>
                    </div>
                    <div class="form-group">
                        <label>Password</label>
                        <input type="password" id="signupPass" placeholder="At least 6 characters" autocomplete="new-password">
                        <div class="form-error" id="signupPassError">Password must be at least 6 characters</div>
                    </div>
                    <div class="form-group">
                        <label>Confirm Password</label>
                        <input type="password" id="signupConfirm" placeholder="Re-enter password" autocomplete="new-password">
                        <div class="form-error" id="signupConfirmError">Passwords do not match</div>
                    </div>
                    <button type="submit" class="btn-primary">Create Account</button>
                </form>
                <p class="auth-switch">
                    Already have an account?
                    <a onclick="showPage('login')">Login here</a>
                </p>
            </div>
        </div>
    </div>
</div>

<!-- ADMIN -->
<div class="page" id="page-admin">
    <div class="admin-page-wrapper">
        <h2 class="admin-page-title">Admin Dashboard</h2>
        <p class="admin-page-sub">Full inventory overview, sales tracking, and management.</p>
        <div class="admin-stats-grid" id="adminStatsGrid"></div>

        <section class="admin-section">
            <h2>Add New Product</h2>
            <form class="admin-form" onsubmit="addNewProduct(event)">
                <input type="text" id="newName" placeholder="Product Name" required>
                <select id="newCategorySelect" onchange="handleNewCategoryChange()"></select>
                <input type="text" id="newCategoryText" placeholder="New category name" style="display:none;">
                <input type="number" id="newPrice" placeholder="Price ($)" min="0" step="0.01" required>
                <input type="number" id="newStock" placeholder="Initial Stock" min="0" value="20" required>
                <input type="text" id="newImage" placeholder="Image filename (e.g. Photos/New.jpeg)">
                <input type="text" id="newDesc" placeholder="Short Description" required>
                <textarea id="newDetails" placeholder="Key benefits, one per line"></textarea>
                <textarea id="newDirections" placeholder="Directions, one per line"></textarea>
                <textarea id="newIngredients" placeholder="Ingredients"></textarea>
                <textarea id="newPrecautions" placeholder="Precautions, one per line"></textarea>
                <input type="text" id="newSize" placeholder="Size (e.g. 300 ML)">
                <input type="text" id="newOrigin" placeholder="Made in" value="Syria">
                <input type="text" id="newMfg" placeholder="MFG (e.g. 2026 / 12)">
                <input type="text" id="newExp" placeholder="EXP">
                <button type="submit">+ Add Product</button>
            </form>
        </section>

        <section class="admin-section">
            <h2>Manage News</h2>
            <form class="admin-form" onsubmit="addNews(event)">
                <input type="text" id="newsTitle" placeholder="News Title" required>
                <select id="newsType" required>
                    <option value="Announcement">Announcement</option>
                    <option value="News">News</option>
                    <option value="Product">Product</option>
                </select>
                <input type="text" id="newsDesc" placeholder="Short Description" required>
                <button type="submit">+ Add News</button>
            </form>
            <div class="admin-news-list" id="adminNewsList"></div>
        </section>

        <section class="admin-section">
            <h2>Manage Users</h2>
            <div id="adminUsersList"></div>
        </section>

        <div class="admin-table-wrap">
            <div class="admin-table-head">
                <h3>Inventory and Sales</h3>
                <select class="admin-sort-select" id="adminSort" onchange="renderAdminDashboard()">
                    <option value="name">Sort by: Name</option>
                    <option value="price">Sort by: Price</option>
                    <option value="stock">Sort by: Stock</option>
                    <option value="sold">Sort by: Sold</option>
                </select>
            </div>
            <div id="adminTableContainer"></div>
        </div>
    </div>
</div>

<!-- EDIT MODAL -->
<div class="modal-overlay" id="editModal">
    <div class="edit-modal-box">
        <button class="modal-close" onclick="closeEditModal()">✕</button>
        <h2>Edit Product</h2>
        <form onsubmit="saveProductEdit(event)">
            <input type="hidden" id="editId">
            <div class="form-group"><label>Name</label><input type="text" id="editName" required></div>
            <div class="edit-modal-row">
                <div class="form-group"><label>Category</label><select id="editCategory" required></select></div>
                <div class="form-group"><label>Price ($)</label><input type="number" id="editPrice" min="0" step="0.01" required></div>
            </div>
            <div class="edit-modal-row">
                <div class="form-group"><label>Stock</label><input type="number" id="editStock" min="0" required></div>
                <div class="form-group"><label>Image Path</label><input type="text" id="editImage"></div>
            </div>
            <div class="form-group"><label>Description</label><textarea id="editDesc" required></textarea></div>
            <div class="form-group"><label>Key Benefits (one per line)</label><textarea id="editDetails"></textarea></div>
            <div class="form-group"><label>Directions (one per line)</label><textarea id="editDirections"></textarea></div>
            <div class="form-group"><label>Ingredients</label><textarea id="editIngredients"></textarea></div>
            <div class="form-group"><label>Precautions (one per line)</label><textarea id="editPrecautions"></textarea></div>
            <div class="edit-modal-row">
                <div class="form-group"><label>Size</label><input type="text" id="editSize"></div>
                <div class="form-group"><label>Made In</label><input type="text" id="editOrigin"></div>
            </div>
            <div class="edit-modal-row">
                <div class="form-group"><label>MFG</label><input type="text" id="editMfg"></div>
                <div class="form-group"><label>EXP</label><input type="text" id="editExp"></div>
            </div>
            <button type="submit" class="btn-primary" style="width:100%;">Save Changes</button>
        </form>
    </div>
</div>

<!-- CART -->
<aside class="cart-drawer" id="cartDrawer">
    <div class="cart-header">
        <h3>Your Cart</h3>
        <button onclick="toggleCart()" style="border:none;background:none;font-size:1.2rem;">✕</button>
    </div>
    <div class="cart-items" id="cartItems"></div>
    <div class="cart-footer">
        <div class="cart-total"><span>Total:</span><span id="cartTotal">$0</span></div>
        <button class="btn-primary" style="width:100%;" onclick="checkout()">Checkout via WhatsApp</button>
    </div>
</aside>

<!-- REVIEW MODAL -->
<div class="modal-overlay" id="reviewModal">
    <div class="login-modal-box" style="background:#fff;padding:35px 30px;border-radius:18px;width:100%;max-width:420px;position:relative;max-height:90vh;overflow-y:auto;">
        <button class="modal-close" onclick="closeReviewModal()">✕</button>
        <h2 style="color:var(--brand-red);margin-bottom:10px;font-weight:700;">Write a Review</h2>
        <p style="font-size:0.85rem;color:var(--text-muted);margin-bottom:16px;">Choose your rating, then write your review.</p>
        <form onsubmit="submitReview(event)" novalidate>
            <div class="form-group">
                <label>Your Rating</label>
                <div class="rating-picker" id="ratingPicker">
                    <span data-value="0" title="0 stars">☆</span>
                    <span data-value="1" title="1 star">★</span>
                    <span data-value="2" title="2 stars">★</span>
                    <span data-value="3" title="3 stars">★</span>
                    <span data-value="4" title="4 stars">★</span>
                    <span data-value="5" title="5 stars">★</span>
                </div>
                <div style="font-size:0.82rem;color:var(--text-muted);margin-top:6px;">Selected: <b id="ratingValue">0</b> / 5</div>
                <div class="form-error" id="reviewStarsError">Please choose a rating.</div>
            </div>
            <div class="form-group">
                <label>Your Review</label>
                <textarea id="reviewText" placeholder="Write your experience..." style="width:100%;padding:11px 14px;border:1px solid var(--border);border-radius:8px;font-family:inherit;min-height:100px;resize:vertical;"></textarea>
                <div class="form-error" id="reviewTextError">Review is too short.</div>
            </div>
            <button type="submit" class="btn-primary" style="width:100%;">Submit Review</button>
        </form>
    </div>
</div>

<!-- ==================== CUSTOM CONFIRM CARD ==================== -->
<div class="confirm-overlay" id="confirmOverlay">
    <div class="confirm-card" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
        <div class="confirm-card-content">
            <div class="confirm-icon" id="confirmIcon">⚠</div>
            <h3 class="confirm-title" id="confirmTitle">Are you sure?</h3>
            <p class="confirm-message" id="confirmMessage">This action cannot be undone.</p>
            <div class="confirm-actions">
                <button type="button" class="confirm-btn confirm-btn-cancel" id="confirmCancelBtn">Cancel</button>
                <button type="button" class="confirm-btn confirm-btn-danger" id="confirmOkBtn">Confirm</button>
            </div>
        </div>
    </div>
</div>

<button class="scroll-top-btn" id="scrollTopBtn" onclick="scrollToTop()" aria-label="Top">
    <svg viewBox="0 0 24 24"><path d="M12 4l-8 8h5v8h6v-8h5z"/></svg>
</button>

<footer>
    <div class="footer-inner">
        <div class="footer-col"><h4>Dao Derma</h4><p>Natural cosmetics crafted with love for healthy, glowing skin.</p></div>
        <div class="footer-col"><h4>Quick Links</h4><ul>
            <li><a onclick="showPage('home')">Home</a></li>
            <li><a onclick="showPage('products')">Products</a></li>
            <li><a onclick="showPage('why')">Why Us</a></li>
            <li><a onclick="showPage('home'); setTimeout(()=>document.getElementById('location').scrollIntoView({behavior:'smooth'}),100)">Our Location</a></li>
        </ul></div>
        <div class="footer-col"><h4>Get in Touch</h4>
            <div class="social-links">
                <a href="https://wa.me/+963950547644" target="_blank">WhatsApp Us</a>
                <a href="https://www.instagram.com/dao.derma" target="_blank">@daoderma</a>
            </div>
        </div>
        <div class="footer-col"><h4>Contact</h4><p>Email: DaoDerma@gmail.com</p><p>Phone: +963950547644</p></div>
    </div>
    <div class="footer-bottom">&copy; 2026 Dao Derma. All Rights Reserved.</div>
</footer>

<script>
const API_BASE = <?php echo json_encode(($_SERVER['SCRIPT_NAME'] ?? '/index.php') . '?api='); ?>;
const WHATSAPP_NUMBER = "963950547644";

const LOCATION_EMBED_URL = "https://www.google.com/maps/embed?pb=!1m18!1m12!1m3!1d3327.0280801203407!2d36.27168347627435!3d33.50064654665449!2m3!1f0!2f0!3f0!3m2!1i1024!2i768!4f13.1!3m3!1m2!1s0x1518e0bcb6b5ac05%3A0xaf66b67bc8eaddff!2sCham%20City%20Centre!5e0!3m2!1sen!2snl!4v1798718355002!5m2!1sen!2snl";
const LOCATION_OPEN_URL  = "https://maps.app.goo.gl/kFSJ8nHZ7A3U6fYk8";
const LOCATION_ADDRESS   = "Cham City Centre, Damascus, Syria";
const LOCATION_HOURS     = "Sat – Thu · 10:00 – 20:00";
const LOCATION_PHONE     = "+963 950 547 644";

let products = [];
let categories = [];
let newsList = [];
let reviewsList = [];
let reviewsAverage = 0;
let selectedStars = 0;
let currentUser = null;
let cart = JSON.parse(localStorage.getItem("daoCart")) || [];

// ==================== CUSTOM CONFIRM DIALOG ====================
// Returns a Promise<boolean>. Usage:
// const ok = await showConfirm({ title: '...', message: '...', confirmText: 'Delete', danger: true });
function showConfirm(opts = {}) {
    return new Promise(resolve => {
        const overlay    = document.getElementById('confirmOverlay');
        const titleEl    = document.getElementById('confirmTitle');
        const msgEl      = document.getElementById('confirmMessage');
        const okBtn      = document.getElementById('confirmOkBtn');
        const cancelBtn  = document.getElementById('confirmCancelBtn');
        const iconEl     = document.getElementById('confirmIcon');

        titleEl.textContent = opts.title || 'Are you sure?';
        msgEl.innerHTML     = opts.message || 'This action cannot be undone.';
        okBtn.textContent   = opts.confirmText || 'Confirm';
        cancelBtn.textContent = opts.cancelText || 'Cancel';

        // Style OK button (danger vs ok)
        okBtn.classList.remove('confirm-btn-danger', 'confirm-btn-ok');
        okBtn.classList.add(opts.danger === false ? 'confirm-btn-ok' : 'confirm-btn-danger');
        iconEl.textContent = opts.icon || '⚠';

        // Reset
        overlay.classList.add('active');

        function cleanup() {
            overlay.classList.remove('active');
            okBtn.removeEventListener('click', onOk);
            cancelBtn.removeEventListener('click', onCancel);
            overlay.removeEventListener('click', onOverlayClick);
            document.removeEventListener('keydown', onKeydown);
        }
        function onOk() { cleanup(); resolve(true); }
        function onCancel() { cleanup(); resolve(false); }
        function onOverlayClick(e) {
            if (e.target === overlay) { cleanup(); resolve(false); }
        }
        function onKeydown(e) {
            if (e.key === 'Escape') { cleanup(); resolve(false); }
        }

        okBtn.addEventListener('click', onOk);
        cancelBtn.addEventListener('click', onCancel);
        overlay.addEventListener('click', onOverlayClick);
        document.addEventListener('keydown', onKeydown);
    });
}
// ===============================================================

async function api(action, data = null) {
    const url = API_BASE + encodeURIComponent(action);
    const opts = { method: 'POST', credentials: 'same-origin', cache: 'no-store' };
    if (data instanceof FormData) {
        opts.body = data;
    } else if (data) {
        opts.body = new URLSearchParams(data);
        opts.headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    }
    let res;
    try {
        res = await fetch(url, opts);
    } catch (e) {
        console.error('Network error:', e);
        return { error: 'Network error. Check XAMPP.' };
    }
    const text = await res.text();
    try {
        return JSON.parse(text);
    } catch (e) {
        console.error('Non-JSON response for api=' + action + ':', text.slice(0, 1000));
        alert('Server error: ' + text.slice(0, 300));
        return { error: 'Invalid JSON response' };
    }
}

async function loadProducts() {
    const r = await api('products_list');
    if (r && r.error) { console.warn('loadProducts:', r.error); return; }
    products = r.products || [];
    categories = r.categories || [];
    renderCategoryFilter();
    renderProducts();
    if (isAdmin()) renderAdminDashboard();
}

async function loadNews() {
    const r = await api('news_list');
    if (r && r.error) { console.warn('loadNews:', r.error); return; }
    newsList = r.news || [];
    renderNews();
    if (isAdmin()) renderAdminNews();
}

async function loadReviews() {
    const r = await api('reviews_list');
    if (r && r.error) { console.warn('loadReviews:', r.error); return; }
    reviewsList = r.reviews || [];
    reviewsAverage = r.average || 0;
    renderReviewsSummary();
    renderReviews();
}

async function loadMe() {
    const r = await api('me');
    currentUser = (r && r.user) ? r.user : null;
    updateAuthUI();
}

function isAdmin() { return currentUser && currentUser.role === 'admin'; }

function updateAuthUI() {
    const pill = document.getElementById('userPill');
    const authBtn = document.getElementById('authBtn');
    const signinBtn = document.getElementById('signinBtn');
    const adminNav = document.getElementById('navAdmin');
    const delBtn = document.getElementById('deleteAccountBtn');

    if (currentUser) {
        pill.style.display = 'inline-block';
        pill.textContent = 'Hi, ' + currentUser.username;
        authBtn.textContent = 'Logout';
        authBtn.onclick = logout;
        signinBtn.style.display = 'none';
        if (delBtn) delBtn.style.display = 'inline-block';

        if (isAdmin()) {
            if (adminNav) adminNav.style.display = 'inline-block';
        } else {
            if (adminNav) adminNav.style.display = 'none';
        }
    } else {
        pill.style.display = 'none';
        authBtn.textContent = 'Login';
        authBtn.onclick = openLoginModal;
        signinBtn.style.display = 'inline-block';
        if (delBtn) delBtn.style.display = 'none';
        if (adminNav) adminNav.style.display = 'none';
    }
    renderProducts();
    renderReviews();
}

function openLoginModal() { showPage('login'); }
function closeLoginModal() { showPage('home'); }
function openSignupModal() { showPage('signup'); }
function closeSignupModal() { showPage('home'); }

async function handleLogin(e) {
    e.preventDefault();
    const user = document.getElementById('loginUser').value.trim();
    const pass = document.getElementById('loginPass').value.trim();
    let valid = true;
    if (user.length < 3) { document.getElementById('loginUserError').classList.add('show'); valid = false; }
    else document.getElementById('loginUserError').classList.remove('show');
    if (pass.length < 4) { document.getElementById('loginPassError').classList.add('show'); valid = false; }
    else document.getElementById('loginPassError').classList.remove('show');
    if (!valid) return;

    const r = await api('login', { username: user, password: pass });
    if (r.error) { alert(r.error); return; }
    currentUser = r.user;
    updateAuthUI();
    await loadProducts();
    showPage('home');
}

async function handleSignup(e) {
    e.preventDefault();
    const user = document.getElementById('signupUser').value.trim();
    const email = document.getElementById('signupEmail').value.trim();
    const pass = document.getElementById('signupPass').value.trim();
    const confirm = document.getElementById('signupConfirm').value.trim();
    let valid = true;
    const setErr = (id, show) => {
        const el = document.getElementById(id); if (!el) return;
        el.classList.toggle('show', !!show);
    };
    if (user.length < 3) { setErr('signupUserError', true); valid = false; } else setErr('signupUserError', false);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { setErr('signupEmailError', true); valid = false; } else setErr('signupEmailError', false);
    if (pass.length < 6) { setErr('signupPassError', true); valid = false; } else setErr('signupPassError', false);
    if (confirm !== pass) { setErr('signupConfirmError', true); valid = false; } else setErr('signupConfirmError', false);
    if (!valid) return;

    const r = await api('register', { username: user, email: email, password: pass, confirm: confirm });
    if (r.error) { alert(r.error); return; }
    currentUser = r.user;
    updateAuthUI();
    alert('Welcome, ' + currentUser.username + '! Your account has been created.');
    showPage('home');
}

async function logout() {
    await api('logout');
    currentUser = null;
    updateAuthUI();
    showPage('home');
}

// ==================== DELETE ACCOUNT (custom confirm) ====================
async function deleteMyAccount() {
    const ok = await showConfirm({
        title: 'Delete Your Account?',
        message: 'This will <b>permanently</b> delete your account and all your data.<br>This action cannot be undone.',
        confirmText: 'Delete Account',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('delete_account');
    if (r.error) { alert(r.error); return; }
    currentUser = null;
    updateAuthUI();
    showPage('home');
    alert('Your account has been deleted.');
}

function showPage(page) {
    if (page === 'admin' && !isAdmin()) page = 'home';
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    const el = document.getElementById('page-' + page);
    if (el) el.classList.add('active');
    const navHome = document.getElementById('navHome');
    const navProducts = document.getElementById('navProducts');
    const navAdmin = document.getElementById('navAdmin');
    if (navHome) navHome.style.color = page === 'home' ? 'var(--brand-red)' : '';
    if (navProducts) navProducts.style.color = page === 'products' ? 'var(--brand-red)' : '';
    if (navAdmin) navAdmin.classList.toggle('active-nav', page === 'admin');
    window.scrollTo({ top: 0, behavior:'smooth' });
    if (page === 'products') renderProducts();
    if (page === 'admin') { renderAdminDashboard(); renderAdminNews(); renderAdminUsers(); }
    if (page === 'login') {
        ['loginUserError','loginPassError'].forEach(id => {
            const el = document.getElementById(id); if (el) el.classList.remove('show');
        });
    }
    if (page === 'signup') {
        ['signupUserError','signupEmailError','signupPassError','signupConfirmError'].forEach(id => {
            const el = document.getElementById(id); if (el) el.classList.remove('show');
        });
    }
}

let slideIndex = 0, slideTimer = null;
function initSlider() {
    const slides = document.querySelectorAll('.hero-slider .slide');
    const dotsContainer = document.getElementById('sliderDots');
    if (!slides.length || !dotsContainer) return;
    dotsContainer.innerHTML = '';
    slides.forEach((_, i) => {
        const b = document.createElement('button');
        b.onclick = () => goToSlide(i);
        if (i === 0) b.classList.add('active');
        dotsContainer.appendChild(b);
    });
    slideTimer = setInterval(() => goToSlide(slideIndex + 1), 3000);
}
function goToSlide(i) {
    const slides = document.querySelectorAll('.hero-slider .slide');
    const dots = document.querySelectorAll('.slider-dots button');
    if (!slides.length) return;
    slideIndex = (i + slides.length) % slides.length;
    slides.forEach((s, idx) => s.classList.toggle('active', idx === slideIndex));
    dots.forEach((d, idx) => d.classList.toggle('active', idx === slideIndex));
}

function renderNews() {
    const grid = document.getElementById('newsGrid');
    if (!grid) return;
    if (!newsList.length) {
        grid.innerHTML = '<div class="news-empty">No news yet.</div>';
        return;
    }
    const typeClass = { "Announcement":"announcement", "News":"news", "Product":"product" };
    grid.innerHTML = newsList.map(n => `
        <div class="news-card">
            <span class="news-badge ${typeClass[n.type] || 'news'}">${esc(n.type)}</span>
            <h3>${esc(n.title)}</h3>
            <p>${esc(n.description)}</p>
            <div class="news-date">${esc(n.date_label || 'Just now')}</div>
        </div>
    `).join('');
}
function renderAdminNews() {
    const list = document.getElementById('adminNewsList');
    if (!list) return;
    if (!newsList.length) { list.innerHTML = '<div class="admin-empty">No news.</div>'; return; }
    list.innerHTML = newsList.map(n => `
        <div class="admin-news-item">
            <div class="news-info">
                <h4>${esc(n.title)} <small style="color:var(--brand-red);">(${esc(n.type)})</small></h4>
                <span>${esc(n.date_label || '')} — ${esc(String(n.description || '').slice(0,60))}...</span>
            </div>
            <div class="admin-actions">
                <button class="btn-delete" onclick="deleteNews(${n.id})">Delete</button>
            </div>
        </div>
    `).join('');
}
async function addNews(e) {
    e.preventDefault();
    const r = await api('news_add', {
        title: document.getElementById('newsTitle').value.trim(),
        type: document.getElementById('newsType').value,
        description: document.getElementById('newsDesc').value.trim()
    });
    if (r.error) { alert(r.error); return; }
    e.target.reset();
    await loadNews();
}

// ==================== DELETE NEWS (custom confirm) ====================
async function deleteNews(id) {
    const n = newsList.find(x => x.id === id);
    const title = n ? n.title : 'this news item';
    const ok = await showConfirm({
        title: 'Delete News Item?',
        message: `You are about to permanently delete:<br><b>"${esc(title)}"</b><br><br>This action cannot be undone.`,
        confirmText: 'Delete',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('news_delete', { id });
    if (r.error) { alert(r.error); return; }
    await loadNews();
}

function renderCategoryFilter() {
    const sel = document.getElementById('categoryFilter');
    if (!sel) return;
    sel.innerHTML = '<option value="All">All Categories</option>' +
        categories.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
}

function renderProducts() {
    const grid = document.getElementById('productGrid');
    if (!grid) return;
    const filter = (document.getElementById('categoryFilter')?.value) || 'All';
    const list = filter === 'All' ? products : products.filter(p => p.category === filter);
    if (!list.length) { grid.innerHTML = '<div class="news-empty">No products yet. Add products from Admin Dashboard.</div>'; return; }
    grid.innerHTML = list.map(p => {
        const d = String(p.description || '');
        const teaser = d.length > 110 ? d.slice(0,110) + '…' : d;
        return `
        <div class="product-card">
            <div class="product-img-wrap">
                <span class="category-badge">${esc(p.category)}</span>
                <img src="${esc(p.image)}" alt="${esc(p.name)}" onerror="this.src='https://via.placeholder.com/400x300/ffffff/7b1113?text=Product'">
            </div>
            <div class="card-content">
                <h3>${esc(p.name)}</h3>
                <p>${esc(teaser)}</p>
                <div class="price-action">
                    <span class="price">$${Number(p.price).toFixed(2)}</span>
                    <div class="card-btns">
                        <button class="btn-view" onclick="openDetail(${p.id})">Details</button>
                        <button class="btn-add-cart" onclick="addToCart(${p.id})">+ Cart</button>
                    </div>
                </div>
            </div>
        </div>`;
    }).join('');
}

function openDetail(id) {
    const p = products.find(x => x.id === id);
    if (!p) return;
    document.getElementById('dpImg').src = p.image || '';
    document.getElementById('dpCategory').textContent = p.category;
    document.getElementById('dpName').textContent = p.name;
    document.getElementById('dpDesc').textContent = p.description;
    document.getElementById('dpPrice').textContent = '$' + Number(p.price).toFixed(2);
    document.getElementById('dpDetails').innerHTML = (p.details||[]).map(d => `<li>${esc(d)}</li>`).join('');
    document.getElementById('dpDirections').innerHTML = (p.directions||[]).map(d => `<li>${esc(d)}</li>`).join('');
    document.getElementById('dpIngredients').textContent = p.ingredients || '';
    document.getElementById('dpPrecautions').innerHTML = (p.precautions||[]).map(d => `<li>${esc(d)}</li>`).join('');
    document.getElementById('dpMeta').innerHTML = `
        <div class="detail-meta-box"><span class="lbl">Size</span><span class="val">${esc(p.size||'-')}</span></div>
        <div class="detail-meta-box"><span class="lbl">Origin</span><span class="val">${esc(p.origin||'-')}</span></div>
        <div class="detail-meta-box"><span class="lbl">MFG</span><span class="val">${esc(p.mfg||'-')}</span></div>
        <div class="detail-meta-box"><span class="lbl">EXP</span><span class="val">${esc(p.exp||'-')}</span></div>
    `;
    document.getElementById('dpAddBtn').onclick = () => { addToCart(p.id); showPage('products'); };
    showPage('detail');
}

function handleNewCategoryChange() {
    const sel = document.getElementById('newCategorySelect');
    const txt = document.getElementById('newCategoryText');
    if (!sel || !txt) return;
    txt.style.display = sel.value === '__NEW__' ? 'block' : 'none';
}

function fillCategorySelects() {
    const newSel = document.getElementById('newCategorySelect');
    const editSel = document.getElementById('editCategory');
    if (newSel) {
        newSel.innerHTML = categories.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('') +
            '<option value="__NEW__">+ Add new category</option>';
    }
    if (editSel) {
        editSel.innerHTML = categories.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    }
}

function renderAdminDashboard() {
    if (!isAdmin()) return;
    const totalProducts = products.length;
    const totalStock = products.reduce((s,p)=>s+Number(p.stock||0),0);
    const totalSold = products.reduce((s,p)=>s+Number(p.sold||0),0);
    const totalRevenue = products.reduce((s,p)=>s+Number(p.sold||0)*Number(p.price||0),0);
    const avgPrice = totalProducts ? products.reduce((s,p)=>s+Number(p.price||0),0)/totalProducts : 0;

    document.getElementById('adminStatsGrid').innerHTML = `
        <div class="admin-stat-card"><span class="stat-num">${totalProducts}</span><span class="stat-lbl">Products</span></div>
        <div class="admin-stat-card"><span class="stat-num">${totalStock}</span><span class="stat-lbl">In Stock</span></div>
        <div class="admin-stat-card"><span class="stat-num">${totalSold}</span><span class="stat-lbl">Sold</span></div>
        <div class="admin-stat-card"><span class="stat-num">$${totalRevenue.toFixed(2)}</span><span class="stat-lbl">Revenue</span></div>
        <div class="admin-stat-card"><span class="stat-num">$${avgPrice.toFixed(2)}</span><span class="stat-lbl">Avg Price</span></div>
    `;
    fillCategorySelects();

    const sortBy = document.getElementById('adminSort').value;
    const sorted = [...products].sort((a,b) => {
        if (sortBy === 'name') return String(a.name).localeCompare(String(b.name));
        if (sortBy === 'price') return Number(a.price) - Number(b.price);
        if (sortBy === 'stock') return Number(a.stock||0)-Number(b.stock||0);
        if (sortBy === 'sold') return Number(a.sold||0)-Number(b.sold||0);
        return 0;
    });

    const container = document.getElementById('adminTableContainer');
    if (!sorted.length) { container.innerHTML = '<div class="admin-empty">No products.</div>'; return; }

    const rows = sorted.map(p => {
        const stock = Number(p.stock||0);
        let sc = 'stock-ok'; if (stock === 0) sc = 'stock-out'; else if (stock <= 10) sc = 'stock-low';
        return `<tr>
            <td><img class="admin-thumb" src="${esc(p.image)}" onerror="this.src='https://via.placeholder.com/60x60/ffffff/7b1113?text=IMG'"></td>
            <td><div class="admin-prod-name">${esc(p.name)}</div><div class="admin-prod-cat">${esc(p.category)}</div></td>
            <td>$${Number(p.price).toFixed(2)}</td>
            <td><span class="stock-badge ${sc}">${stock} units</span></td>
            <td>${Number(p.sold||0)}</td>
            <td>$${(Number(p.sold||0)*Number(p.price||0)).toFixed(2)}</td>
            <td><div class="admin-actions">
                <button class="btn-edit" onclick="openEditModal(${p.id})">Edit</button>
                <button class="btn-stock" onclick="addStock(${p.id})">+Stock</button>
                <button class="btn-delete" onclick="deleteProduct(${p.id})">Delete</button>
            </div></td>
        </tr>`;
    }).join('');

    container.innerHTML = `<table class="admin-table"><thead><tr>
        <th>Image</th><th>Product</th><th>Price</th><th>Stock</th><th>Sold</th><th>Revenue</th><th>Actions</th>
    </tr></thead><tbody>${rows}</tbody></table>`;
}

async function addNewProduct(e) {
    e.preventDefault();
    const catSelect = document.getElementById('newCategorySelect').value;
    const category = catSelect === '__NEW__'
        ? document.getElementById('newCategoryText').value.trim()
        : catSelect;
    if (!category) { alert('Category required'); return; }

    const details = document.getElementById('newDetails').value.split('\n').map(s=>s.trim()).filter(Boolean);
    const directions = document.getElementById('newDirections').value.split('\n').map(s=>s.trim()).filter(Boolean);
    const precautions = document.getElementById('newPrecautions').value.split('\n').map(s=>s.trim()).filter(Boolean);

    const r = await api('product_add', {
        name: document.getElementById('newName').value.trim(),
        category: category,
        price: document.getElementById('newPrice').value,
        stock: document.getElementById('newStock').value,
        image: document.getElementById('newImage').value.trim(),
        description: document.getElementById('newDesc').value.trim(),
        details: JSON.stringify(details),
        directions: JSON.stringify(directions),
        ingredients: document.getElementById('newIngredients').value.trim(),
        precautions: JSON.stringify(precautions),
        size: document.getElementById('newSize').value.trim(),
        origin: document.getElementById('newOrigin').value.trim(),
        mfg: document.getElementById('newMfg').value.trim(),
        exp: document.getElementById('newExp').value.trim()
    });
    if (r.error) { alert(r.error); return; }
    e.target.reset();
    await loadProducts();
    await loadNews();
    alert('Product added + news announcement created!');
}

function openEditModal(id) {
    const p = products.find(x => x.id === id);
    if (!p) return;
    document.getElementById('editId').value = p.id;
    document.getElementById('editName').value = p.name;
    document.getElementById('editCategory').value = p.category;
    document.getElementById('editPrice').value = p.price;
    document.getElementById('editStock').value = p.stock;
    document.getElementById('editImage').value = p.image || '';
    document.getElementById('editDesc').value = p.description || '';
    document.getElementById('editDetails').value = (p.details||[]).join('\n');
    document.getElementById('editDirections').value = (p.directions||[]).join('\n');
    document.getElementById('editIngredients').value = p.ingredients || '';
    document.getElementById('editPrecautions').value = (p.precautions||[]).join('\n');
    document.getElementById('editSize').value = p.size || '';
    document.getElementById('editOrigin').value = p.origin || '';
    document.getElementById('editMfg').value = p.mfg || '';
    document.getElementById('editExp').value = p.exp || '';
    document.getElementById('editModal').classList.add('active');
}
function closeEditModal() { document.getElementById('editModal').classList.remove('active'); }

async function saveProductEdit(e) {
    e.preventDefault();
    const details = document.getElementById('editDetails').value.split('\n').map(s=>s.trim()).filter(Boolean);
    const directions = document.getElementById('editDirections').value.split('\n').map(s=>s.trim()).filter(Boolean);
    const precautions = document.getElementById('editPrecautions').value.split('\n').map(s=>s.trim()).filter(Boolean);

    const r = await api('product_update', {
        id: document.getElementById('editId').value,
        name: document.getElementById('editName').value.trim(),
        category: document.getElementById('editCategory').value,
        price: document.getElementById('editPrice').value,
        stock: document.getElementById('editStock').value,
        image: document.getElementById('editImage').value.trim(),
        description: document.getElementById('editDesc').value.trim(),
        details: JSON.stringify(details),
        directions: JSON.stringify(directions),
        ingredients: document.getElementById('editIngredients').value.trim(),
        precautions: JSON.stringify(precautions),
        size: document.getElementById('editSize').value.trim(),
        origin: document.getElementById('editOrigin').value.trim(),
        mfg: document.getElementById('editMfg').value.trim(),
        exp: document.getElementById('editExp').value.trim()
    });
    if (r.error) { alert(r.error); return; }
    closeEditModal();
    await loadProducts();
    alert('Product updated!');
}

// ==================== DELETE PRODUCT (custom confirm) ====================
async function deleteProduct(id) {
    const p = products.find(x => x.id === id);
    const name = p ? p.name : 'this product';
    const ok = await showConfirm({
        title: 'Delete Product?',
        message: `You are about to permanently delete:<br><b>"${esc(name)}"</b><br><br>This will remove it from the store and cannot be undone.`,
        confirmText: 'Delete',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('product_delete', { id });
    if (r.error) { alert(r.error); return; }
    await loadProducts();
}

async function addStock(id) {
    const amount = prompt('Add how many units?', '10');
    if (!amount) return;
    const n = parseInt(amount, 10);
    if (isNaN(n) || n <= 0) { alert('Invalid number'); return; }
    const r = await api('product_add_stock', { id, amount: n });
    if (r.error) { alert(r.error); return; }
    await loadProducts();
}

async function renderAdminUsers() {
    if (!isAdmin()) return;
    const container = document.getElementById('adminUsersList');
    if (!container) return;
    const r = await api('users_list');
    if (r.error) { container.innerHTML = `<div class="admin-empty">${esc(r.error)}</div>`; return; }
    const users = r.users || [];
    if (!users.length) { container.innerHTML = '<div class="admin-empty">No users.</div>'; return; }
    container.innerHTML = `<table class="admin-table"><thead><tr>
        <th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Created</th><th>Actions</th>
    </tr></thead><tbody>${users.map(u => {
        const isSelf = currentUser && u.id === currentUser.id;
        const isAdm = u.role === 'admin';
        let actions = '<em style="color:var(--text-muted);">—</em>';
        if (!isSelf) {
            actions = '';
            if (!isAdm) {
                actions += `<button class="btn-edit" onclick="makeAdmin(${u.id})">Make Admin</button> `;
                actions += `<button class="btn-delete" onclick="deleteUser(${u.id})">Delete</button>`;
            } else {
                actions += `<button class="btn-delete" onclick="makeUser(${u.id})">Make User</button>`;
            }
        }
        return `<tr>
            <td>${u.id}</td>
            <td>${esc(u.username)}${isSelf ? ' <small style="color:var(--brand-red);">(you)</small>' : ''}</td>
            <td>${esc(u.email)}</td>
            <td><span class="stock-badge ${isAdm?'stock-low':'stock-ok'}">${esc(u.role)}</span></td>
            <td>${esc(u.created_at)}</td>
            <td><div class="admin-actions">${actions}</div></td>
        </tr>`;
    }).join('')}</tbody></table>`;
}

// ==================== DELETE USER (custom confirm) ====================
async function deleteUser(id) {
    const ok = await showConfirm({
        title: 'Delete User Account?',
        message: 'You are about to permanently delete this user.<br>All their data will be removed.<br><br>This action cannot be undone.',
        confirmText: 'Delete',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('user_delete', { id });
    if (r.error) { alert(r.error); return; }
    renderAdminUsers();
}

// ==================== MAKE ADMIN (custom confirm) ====================
async function makeAdmin(id) {
    const ok = await showConfirm({
        title: 'Grant Admin Access?',
        message: 'This user will get <b>full access</b> to the Admin Dashboard.<br>Make sure you trust them.',
        confirmText: 'Make Admin',
        cancelText: 'Cancel',
        danger: false
    });
    if (!ok) return;
    const r = await api('user_set_role', { id, role: 'admin' });
    if (r.error) { alert(r.error); return; }
    renderAdminUsers();
}

// ==================== MAKE USER (custom confirm) ====================
async function makeUser(id) {
    const ok = await showConfirm({
        title: 'Remove Admin Privileges?',
        message: 'This user will <b>no longer</b> have access to the Admin Dashboard.',
        confirmText: 'Make User',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('user_set_role', { id, role: 'user' });
    if (r.error) { alert(r.error); return; }
    renderAdminUsers();
}

function addToCart(id) {
    const existing = cart.find(i => i.id === id);
    if (existing) existing.qty++;
    else cart.push({ id, qty: 1 });
    localStorage.setItem('daoCart', JSON.stringify(cart));
    updateCartUI();
}
function changeQty(id, delta) {
    const item = cart.find(i => i.id === id);
    if (!item) return;
    item.qty += delta;
    if (item.qty <= 0) cart = cart.filter(i => i.id !== id);
    localStorage.setItem('daoCart', JSON.stringify(cart));
    updateCartUI();
}
function updateCartUI() {
    const container = document.getElementById('cartItems');
    const countEl = document.getElementById('cartCount');
    const totalEl = document.getElementById('cartTotal');
    let totalItems = 0, totalPrice = 0;
    container.innerHTML = '';
    cart.forEach(item => {
        const p = products.find(x => x.id === item.id);
        if (!p) return;
        totalItems += item.qty;
        totalPrice += Number(p.price) * item.qty;
        container.innerHTML += `
            <div class="cart-item">
                <img src="${esc(p.image)}">
                <div class="cart-item-info"><h4>${esc(p.name)}</h4><span>$${Number(p.price).toFixed(2)} × ${item.qty}</span></div>
                <div class="qty-controls">
                    <button onclick="changeQty(${p.id},-1)">-</button>
                    <button onclick="changeQty(${p.id},1)">+</button>
                </div>
            </div>`;
    });
    countEl.textContent = totalItems;
    totalEl.textContent = '$' + totalPrice.toFixed(2);
}
function toggleCart() { document.getElementById('cartDrawer').classList.toggle('open'); }
function checkout() {
    if (!cart.length) { alert('Cart is empty!'); return; }
    let total = 0, lines = [];
    cart.forEach((item, i) => {
        const p = products.find(x => x.id === item.id);
        if (!p) return;
        const sub = Number(p.price) * item.qty;
        total += sub;
        lines.push(`${i+1}) ${p.name}\n   Qty: ${item.qty} × $${Number(p.price).toFixed(2)} = $${sub.toFixed(2)}`);
    });
    const msg = 'New Order — Dao Derma\n────────\n' + lines.join('\n\n') + `\n────────\nTotal: $${total.toFixed(2)}`;
    window.open('https://wa.me/' + WHATSAPP_NUMBER + '?text=' + encodeURIComponent(msg), '_blank');
    cart = [];
    localStorage.removeItem('daoCart');
    updateCartUI();
    toggleCart();
}

// ==================== REVIEWS ====================
function renderReviewsSummary() {
    const summary = document.getElementById('reviewsSummary');
    const starsEl = document.getElementById('reviewsSummaryStars');
    const textEl = document.getElementById('reviewsSummaryText');
    if (!summary || !starsEl || !textEl) return;
    if (!reviewsList.length) { summary.style.display = 'none'; return; }
    summary.style.display = 'inline-flex';
    const rounded = Math.round(reviewsAverage);
    starsEl.textContent = '★'.repeat(rounded) + '☆'.repeat(5 - rounded);
    textEl.textContent = `${reviewsAverage.toFixed(1)} / 5 · Based on ${reviewsList.length} review${reviewsList.length===1?'':'s'}`;
}

function renderReviews() {
    const grid = document.getElementById('reviewsGrid');
    if (!grid) return;
    if (!reviewsList.length) {
        grid.innerHTML = '<div class="news-empty">No reviews yet. Be the first to write one!</div>';
        return;
    }
    grid.innerHTML = reviewsList.map(r => {
        const initials = String(r.username||'?').split(' ').map(w=>w[0]).slice(0,2).join('').toUpperCase();
        const stars = '★'.repeat(r.stars) + '☆'.repeat(5-r.stars);
        const dateStr = r.created_at ? String(r.created_at).slice(0,10) : '';
        const isAdm = currentUser && currentUser.role === 'admin';
        return `<div class="review-card">
            <div class="review-top">
                <div class="review-avatar">${initials}</div>
                <div>
                    <div class="review-name">${esc(r.username)}</div>
                    <div class="review-date">${esc(dateStr)}</div>
                </div>
            </div>
            <div class="review-stars">${stars} <span style="color:var(--text-muted);font-size:0.78rem;">(${r.stars}/5)</span></div>
            <p class="review-text">${esc(r.review_text)}</p>
            ${isAdm ? `<div style="margin-top:6px;"><button class="btn-delete" onclick="deleteReview(${r.id})">Delete</button></div>` : ''}
        </div>`;
    }).join('');
}

function toggleReviews() {
    const grid = document.getElementById('reviewsGrid');
    const btn = document.getElementById('reviewsToggleBtn');
    const open = grid.classList.toggle('open');
    if (open) {
        renderReviews();
        btn.innerHTML = 'Hide Reviews';
    } else btn.innerHTML = 'Show Reviews';
}

function openReviewModal() {
    if (!currentUser) {
        alert('Please login first to write a review.');
        showPage('login');
        return;
    }
    selectedStars = 0;
    document.getElementById('ratingValue').textContent = '0';
    document.getElementById('reviewText').value = '';
    document.getElementById('reviewStarsError').classList.remove('show');
    document.getElementById('reviewTextError').classList.remove('show');
    document.querySelectorAll('#ratingPicker span').forEach(s => s.classList.remove('active'));
    document.getElementById('reviewModal').classList.add('active');
}
function closeReviewModal() { document.getElementById('reviewModal').classList.remove('active'); }

document.addEventListener('click', function(e) {
    const item = e.target.closest('#ratingPicker span[data-value]');
    if (!item) return;
    selectedStars = parseInt(item.dataset.value, 10);
    document.getElementById('ratingValue').textContent = selectedStars;
    document.querySelectorAll('#ratingPicker span').forEach(s => {
        const v = parseInt(s.dataset.value, 10);
        s.classList.toggle('active', v <= selectedStars && v > 0);
    });
});

async function submitReview(e) {
    e.preventDefault();
    if (!currentUser) { alert('Please login first.'); showPage('login'); return; }
    const text = document.getElementById('reviewText').value.trim();
    let valid = true;
    if (selectedStars < 0 || selectedStars > 5) {
        document.getElementById('reviewStarsError').classList.add('show'); valid = false;
    } else document.getElementById('reviewStarsError').classList.remove('show');
    if (text.length < 3) {
        document.getElementById('reviewTextError').classList.add('show'); valid = false;
    } else document.getElementById('reviewTextError').classList.remove('show');
    if (!valid) return;

    const r = await api('review_add', { stars: selectedStars, text: text });
    if (r.error) { alert(r.error); return; }
    closeReviewModal();
    await loadReviews();
    const grid = document.getElementById('reviewsGrid');
    if (grid && !grid.classList.contains('open')) toggleReviews();
    alert('Thank you for your review!');
}

// ==================== DELETE REVIEW (custom confirm) ====================
async function deleteReview(id) {
    const ok = await showConfirm({
        title: 'Delete Review?',
        message: 'You are about to permanently delete this review.<br><br>This action cannot be undone.',
        confirmText: 'Delete',
        cancelText: 'Cancel',
        danger: true
    });
    if (!ok) return;
    const r = await api('review_delete', { id });
    if (r.error) { alert(r.error); return; }
    await loadReviews();
}

function downloadTracker() {
    const a = document.createElement('a');
    a.href = 'tracker.pdf';
    a.download = 'Dao-Derma-Tracker.pdf';
    a.click();
}
function scrollToTop() { window.scrollTo({top:0, behavior:'smooth'}); }
window.addEventListener('scroll', () => {
    document.getElementById('scrollTopBtn').classList.toggle('show', window.scrollY > 300);
});
function esc(s) { return String(s==null?'':s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function initLocation() {
    const iframe = document.getElementById('locationMapIframe');
    const openLink = document.getElementById('locOpenLink');
    const addrEl = document.getElementById('locAddress');
    const hoursEl = document.getElementById('locHours');
    const phoneEl = document.getElementById('locPhone');

    if (iframe) iframe.src = LOCATION_EMBED_URL;
    if (openLink) openLink.href = LOCATION_OPEN_URL;
    if (addrEl) addrEl.textContent = LOCATION_ADDRESS;
    if (hoursEl) hoursEl.textContent = LOCATION_HOURS;
    if (phoneEl) phoneEl.textContent = LOCATION_PHONE;
}

window.addEventListener('DOMContentLoaded', async function () {
    initLocation();
    await loadMe();
    await loadProducts();
    await loadNews();
    await loadReviews();
    initSlider();
    updateCartUI();
    updateAuthUI();
});
</script>
</body>
</html>