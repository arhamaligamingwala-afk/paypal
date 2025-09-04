<?php
// ---------------- CONFIG ----------------
define('DB_HOST','127.0.0.1');
define('DB_NAME','dboyj9kusn8tjx');
define('DB_USER','ui2l7qdzubiqm');
define('DB_PASS','da0yqxeahvvr');

define('APP_ENC_KEY','change_me_to_random_key_32_chars');
define('SITE_NAME','MiniPay');
define('FROM_EMAIL','no-reply@example.com');

session_start();

// ---------------- DB ----------------
function pdo(){
    static $pdo;
    if(!$pdo){
        $pdo=new PDO("mysql:host=".DB_HOST.";dbname=".DB_NAME.";charset=utf8mb4",
            DB_USER,DB_PASS,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    }
    return $pdo;
}

// ---------------- HELPERS ----------------
function safe($s){ return htmlspecialchars($s??'',ENT_QUOTES,'UTF-8'); }
function flash($msg,$type='info'){ $_SESSION['flash']=[$msg,$type]; }
function flash_show(){
    if(!empty($_SESSION['flash'])){
        [$m,$t]=$_SESSION['flash']; unset($_SESSION['flash']);
        $color = $t=="green"?"#28a745":($t=="red"?"#dc3545":"#17a2b8");
        echo "<div class='alert' style='background:$color;'>".safe($m)."</div>";
    }
}
function csrf_token(){ if(empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(16)); return $_SESSION['csrf']; }
function check_csrf($t){ return isset($_SESSION['csrf']) && hash_equals($_SESSION['csrf'],$t); }
function encrypt_data($txt){
    $key=substr(hash('sha256',APP_ENC_KEY,true),0,32);
    $iv=random_bytes(16);
    $cipher=openssl_encrypt($txt,'AES-256-CBC',$key,OPENSSL_RAW_DATA,$iv);
    return base64_encode($iv.$cipher);
}
function decrypt_data($blob){
    if(!$blob) return "0";
    $d=base64_decode($blob);
    $iv=substr($d,0,16); $c=substr($d,16);
    $key=substr(hash('sha256',APP_ENC_KEY,true),0,32);
    $plain=openssl_decrypt($c,'AES-256-CBC',$key,OPENSSL_RAW_DATA,$iv);
    return $plain===false?"0":$plain;
}
function current_user(){
    if(empty($_SESSION['uid'])) return null;
    $st=pdo()->prepare("SELECT * FROM users WHERE id=?");
    $st->execute([$_SESSION['uid']]);
    return $st->fetch(PDO::FETCH_ASSOC);
}

// ---------------- ACTIONS ----------------
$act=$_GET['action']??'home';

// --- SIGNUP
if($act=='signup' && $_SERVER['REQUEST_METHOD']=='POST'){
    if(!check_csrf($_POST['csrf']??'')){ flash('Bad CSRF','red'); header("Location:?action=register"); exit; }
    $email=strtolower(trim($_POST['email']));
    $user=trim($_POST['username']);
    $pass=$_POST['password'];
    if(strlen($pass)<6){ flash('Password too short','red'); header("Location:?action=register"); exit; }
    $st=pdo()->prepare("SELECT id FROM users WHERE email=? OR username=?");
    $st->execute([$email,$user]);
    if($st->fetch()){ flash('Email/Username exists','red'); header("Location:?action=register"); exit; }
    $h=password_hash($pass,PASSWORD_DEFAULT);
    $bal=encrypt_data("0");
    $st=pdo()->prepare("INSERT INTO users(email,username,password_hash,full_name,balance_encrypted) VALUES (?,?,?,?,?)");
    $st->execute([$email,$user,$h,$_POST['full_name'],$bal]);
    flash("Account created, login now","green");
    header("Location:?action=login"); exit;
}

// --- LOGIN
if($act=='login' && $_SERVER['REQUEST_METHOD']=='POST'){
    if(!check_csrf($_POST['csrf']??'')){ flash('Bad CSRF','red'); header("Location:?action=login"); exit; }
    $id=$_POST['email'];
    $st=pdo()->prepare("SELECT * FROM users WHERE email=? OR username=?");
    $st->execute([$id,$id]);
    $u=$st->fetch(PDO::FETCH_ASSOC);
    if(!$u || !password_verify($_POST['password'],$u['password_hash'])){
        flash("Invalid login","red"); header("Location:?action=login"); exit;
    }
    $_SESSION['uid']=$u['id'];
    flash("Welcome ".$u['username'],"green");
    header("Location:?action=dashboard"); exit;
}

// --- LOGOUT
if($act=='logout'){ session_destroy(); header("Location:?action=login"); exit; }

// --- ADD FUNDS
if($act=='add' && $_SERVER['REQUEST_METHOD']=='POST'){
    $u=current_user(); if(!$u){ header("Location:?action=login"); exit; }
    if(!check_csrf($_POST['csrf']??'')){ flash("Bad CSRF","red"); header("Location:?action=dashboard"); exit; }
    $amt=(float)$_POST['amount']; if($amt<=0){ flash("Bad amount","red"); header("Location:?action=dashboard"); exit; }
    $pdo=pdo(); $pdo->beginTransaction();
    $bal=(float)decrypt_data($u['balance_encrypted']); $bal+=$amt;
    $st=$pdo->prepare("UPDATE users SET balance_encrypted=? WHERE id=?");
    $st->execute([encrypt_data((string)$bal),$u['id']]);
    $st=$pdo->prepare("INSERT INTO transactions(user_to,amount,meta,status) VALUES (?,?,?,?)");
    $st->execute([$u['id'],$amt,encrypt_data("add_funds"),'completed']);
    $pdo->commit();
    flash("Funds added","green"); header("Location:?action=dashboard"); exit;
}

// --- SEND MONEY
if($act=='send' && $_SERVER['REQUEST_METHOD']=='POST'){
    $u=current_user(); if(!$u){ header("Location:?action=login"); exit; }
    if(!check_csrf($_POST['csrf']??'')){ flash("Bad CSRF","red"); header("Location:?action=dashboard"); exit; }
    $to=$_POST['to']; $amt=(float)$_POST['amount'];
    if($amt<=0){ flash("Bad amount","red"); header("Location:?action=dashboard"); exit; }
    $st=pdo()->prepare("SELECT * FROM users WHERE email=? OR username=?");
    $st->execute([$to,$to]); $rec=$st->fetch(PDO::FETCH_ASSOC);
    if(!$rec){ flash("Recipient not found","red"); header("Location:?action=dashboard"); exit; }
    $pdo=pdo(); $pdo->beginTransaction();
    $bal=(float)decrypt_data($u['balance_encrypted']);
    if($bal<$amt){ $pdo->rollBack(); flash("Insufficient funds","red"); header("Location:?action=dashboard"); exit; }
    // deduct sender
    $newbal=$bal-$amt;
    $st=$pdo->prepare("UPDATE users SET balance_encrypted=? WHERE id=?");
    $st->execute([encrypt_data((string)$newbal),$u['id']]);
    // add receiver
    $rb=(float)decrypt_data($rec['balance_encrypted']); $rb+=$amt;
    $st=$pdo->prepare("UPDATE users SET balance_encrypted=? WHERE id=?");
    $st->execute([encrypt_data((string)$rb),$rec['id']]);
    // log tx
    $meta=encrypt_data("transfer");
    $st=$pdo->prepare("INSERT INTO transactions(user_from,user_to,amount,meta,status) VALUES (?,?,?,?,?)");
    $st->execute([$u['id'],$rec['id'],$amt,$meta,'completed']);
    $pdo->commit();
    flash("Sent $".$amt." to ".$rec['username'],"green");
    header("Location:?action=dashboard"); exit;
}

// ---------------- VIEWS ----------------
function header_html($title){
    echo "<!DOCTYPE html><html><head><title>".safe($title)."</title>
    <style>
    body{font-family:'Segoe UI',sans-serif;background:#f4f7fa;margin:0;padding:0;}
    .container{max-width:800px;margin:50px auto;background:#fff;padding:25px;border-radius:10px;
        box-shadow:0 4px 15px rgba(0,0,0,0.1);}
    h1,h2,h3{color:#333;}
    input,button{padding:10px;margin:6px 0;width:100%;border:1px solid #ccc;border-radius:6px;}
    button{background:#0070ba;color:#fff;font-weight:bold;cursor:pointer;border:none;}
    button:hover{background:#005c97;}
    a{color:#0070ba;text-decoration:none;}
    a:hover{text-decoration:underline;}
    .alert{color:#fff;padding:10px;margin:10px 0;border-radius:6px;}
    table{width:100%;border-collapse:collapse;margin-top:15px;}
    th,td{padding:10px;border-bottom:1px solid #eee;text-align:left;}
    th{background:#0070ba;color:#fff;}
    </style></head><body><div class='container'>";
    flash_show();
}
function footer_html(){ echo "</div></body></html>"; }

$u=current_user();

if($act=='home'){
    header_html("Welcome");
    echo "<h1>".SITE_NAME."</h1><p>Welcome to <b>".SITE_NAME."</b>, a secure demo payment platform.</p>";
    echo "<p><a href='?action=register'>Create Account</a> | <a href='?action=login'>Login</a></p>";
    footer_html();
}

elseif($act=='register'){
    header_html("Register");
    echo "<h2>Create Account</h2>
    <form method='post' action='?action=signup'>
    <input name='full_name' placeholder='Full name'><br>
    <input name='username' placeholder='Username' required><br>
    <input type='email' name='email' placeholder='Email' required><br>
    <input type='password' name='password' placeholder='Password' required><br>
    <input type='hidden' name='csrf' value='".csrf_token()."'>
    <button>Register</button></form>
    <p>Already have an account? <a href='?action=login'>Login</a></p>";
    footer_html();
}

elseif($act=='login'){
    header_html("Login");
    echo "<h2>Login</h2>
    <form method='post'>
    <input name='email' placeholder='Email or Username'><br>
    <input type='password' name='password' placeholder='Password'><br>
    <input type='hidden' name='csrf' value='".csrf_token()."'>
    <button>Login</button></form>";
    footer_html();
}

elseif($act=='dashboard'){
    if(!$u){ header("Location:?action=login"); exit; }
    header_html("Dashboard");
    $bal=decrypt_data($u['balance_encrypted']);
    echo "<h2>Hello, ".safe($u['username'])."</h2>
    <p>Your balance: <b style='color:#0070ba;'>$".safe($bal)."</b></p>";
    echo "<h3>Add Funds</h3>
    <form method='post' action='?action=add'>
        <input type='number' step='0.01' name='amount' placeholder='Amount'>
        <input type='hidden' name='csrf' value='".csrf_token()."'>
        <button>Add Funds</button></form>";
    echo "<h3>Send Money</h3>
        <form method='post' action='?action=send'>
        <input name='to' placeholder='Recipient email/username'>
        <input type='number' step='0.01' name='amount' placeholder='Amount'>
        <input type='hidden' name='csrf' value='".csrf_token()."'>
        <button>Send</button></form>";
    echo "<h3>Recent Transactions</h3>";
    $st=pdo()->prepare("SELECT * FROM transactions WHERE user_from=? OR user_to=? ORDER BY id DESC LIMIT 10");
    $st->execute([$u['id'],$u['id']]);
    echo "<table><tr><th>ID</th><th>From</th><th>To</th><th>Amount</th><th>Status</th><th>Date</th></tr>";
    foreach($st as $row){
        echo "<tr><td>".$row['id']."</td><td>".safe($row['user_from'])."</td>
        <td>".safe($row['user_to'])."</td><td>$".safe($row['amount'])."</td>
        <td>".safe($row['status'])."</td><td>".$row['created_at']."</td></tr>";
    }
    echo "</table>";
    echo "<p><a href='?action=logout'>Logout</a></p>";
    footer_html();
}
?>
