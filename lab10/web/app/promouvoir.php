<?php
require 'inc.php';
exiger_connexion();

// ✅ CORRIGÉ (A01 - forced browsing) : action réservée aux administrateurs.
//    On vérifie le RÔLE côté serveur avant toute modification.
if (!est_admin()) {
    http_response_code(403);
    entete('Accès refusé');
    echo '<h1>403 — Accès refusé</h1><p class="err">Action réservée aux administrateurs.</p>';
    pied();
    exit;
}

$u = $_GET['user'] ?? $_SESSION['user'];

$c  = db();
$st = mysqli_prepare($c, "UPDATE utilisateurs SET role = 'admin' WHERE username = ?");
mysqli_stmt_bind_param($st, 's', $u);
mysqli_stmt_execute($st);

if ($u === $_SESSION['user']) $_SESSION['role'] = 'admin';  // effet immédiat

entete('Promotion');
echo '<h1>Promotion</h1>';
echo '<div class="card"><p class="ok">L\'utilisateur <strong>' . htmlspecialchars($u) .
     '</strong> est désormais administrateur.</p>';
echo '<p><a href="admin.php">→ Accéder à la console d\'administration</a></p></div>';
pied();
