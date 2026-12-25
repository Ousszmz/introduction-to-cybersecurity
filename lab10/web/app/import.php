<?php
require 'inc.php';
exiger_connexion();

// ✅ CORRIGÉ (A10 - SSRF) : liste blanche. On n'accepte que http/https vers
//    une IP PUBLIQUE ; on rejette les plages privées/réservées (donc "interne",
//    127.0.0.1, 169.254.x, 10/172.16/192.168…).
function url_autorisee($url) {
    $p = parse_url($url);
    if (!$p || empty($p['scheme']) || empty($p['host'])) return false;
    if (!in_array(strtolower($p['scheme']), ['http', 'https'], true)) return false;
    $ip = gethostbyname($p['host']);                 // résolution DNS
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
    return (bool) filter_var($ip, FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
}

$url = $_POST['url'] ?? '';
$contenu = null;
$erreur = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $url !== '') {
    if (!url_autorisee($url)) {
        $erreur = 'URL refusée : seules les adresses externes (http/https publiques) sont autorisées.';
    } else {
        $contenu = @file_get_contents($url);
        if ($contenu === false) $erreur = 'Impossible de récupérer cette URL.';
    }
}

entete('Importer une image');
?>
<h1>Importer une image produit depuis une URL</h1>
<p>Indiquez l'adresse d'une image à importer dans le catalogue.</p>
<form method="post" class="recherche">
  <input type="text" name="url" value="<?= htmlspecialchars($url) ?>" placeholder="https://exemple.com/photo.jpg" autofocus>
  <button type="submit">Importer</button>
</form>
<?php if ($erreur): ?><p class="err"><?= htmlspecialchars($erreur) ?></p><?php endif; ?>
<?php if ($contenu !== null && $erreur === null): ?>
  <p class="label-sql">Contenu récupéré par le serveur :</p>
  <pre class="sql"><?= htmlspecialchars(substr($contenu, 0, 4000)) ?></pre>
<?php endif; ?>
<?php pied(); ?>
