<?php
// Fichiers communs : session, connexion DB, en-tête/pied de page.
session_start();

// ✅ CORRIGÉ (A05) : en-têtes de sécurité HTTP posés sur chaque réponse.
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header_remove('X-Powered-By');

require __DIR__ . '/config.php';

function db() {
    global $DB_HOST, $DB_USER, $DB_PASS, $DB_NAME;   // compte applicatif sur-privilégié
    $c = @mysqli_connect($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
    if (!$c) die('Erreur de connexion à la base : ' . mysqli_connect_error());
    mysqli_set_charset($c, 'utf8mb4');
    return $c;
}

function est_connecte() { return isset($_SESSION['user']); }
function est_admin()    { return est_connecte() && $_SESSION['role'] === 'admin'; }

// Toutes les fonctionnalités sont derrière l'authentification.
function exiger_connexion() {
    if (!est_connecte()) { header('Location: login.php'); exit; }
}

function entete($titre) {
    echo '<!doctype html><html lang="fr"><head><meta charset="utf-8">';
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>' . $titre . ' — ShopLab</title>';
    echo '<link rel="stylesheet" href="style.css"></head><body>';
    echo '<header><a class="logo" href="accueil.php">🛒 ShopLab</a><nav>';
    if (est_connecte()) {
        echo '<a href="accueil.php">Accueil</a>';
        echo '<a href="recherche.php">Recherche</a>';
        echo '<a href="commentaires.php">Livre d\'or</a>';
        echo '<a href="diag.php">Diagnostic</a>';
        echo '<a href="facture.php">Mes factures</a>';
        echo '<a href="profil.php">Mon profil</a>';
        echo '<a href="import.php">Importer</a>';
        if (est_admin()) echo '<a href="admin.php">Admin</a>';
        echo '<span class="me">' . htmlspecialchars($_SESSION['user']) . '</span>';
        echo '<a href="logout.php">Déconnexion</a>';
    }
    echo '</nav></header><main>';
}

function pied() { echo '</main><footer>ShopLab — lab pédagogique, ne pas exposer sur Internet.</footer></body></html>'; }
