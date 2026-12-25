<?php
require 'inc.php';
exiger_connexion();
$q = $_GET['q'] ?? '';
$sql = null;
$lignes = [];
$erreur = null;

if ($q !== '') {
    // ⚠️ VULNÉRABLE : paramètre concaténé dans la requête -> injection SQL (UNION).
    //    2 colonnes affichées (nom, description).
    $sql = "SELECT nom, description FROM produits WHERE nom LIKE '%$q%'";
    $c   = db();
    $res = mysqli_query($c, $sql);
    if ($res === false) {
        $erreur = 'Erreur SQL : ' . mysqli_error($c);
    } else {
        while ($r = mysqli_fetch_row($res)) $lignes[] = $r;
    }
}
entete('Recherche');
?>
<h1>Recherche de produits</h1>
<form method="get" class="recherche">
  <input type="text" name="q" value="<?= htmlspecialchars($q) ?>" placeholder="ex. clavier" autofocus>
  <button type="submit">Rechercher</button>
</form>

<?php if ($sql !== null): ?>
  <p class="label-sql">Requête exécutée :</p>
  <pre class="sql"><?= htmlspecialchars($sql) ?></pre>
<?php endif; ?>

<?php if ($erreur): ?><p class="err"><?= $erreur ?></p><?php endif; ?>
<?php if ($q !== '' && !$erreur): ?>
  <table>
    <tr><th>Nom</th><th>Description</th></tr>
    <?php foreach ($lignes as $l): ?>
      <tr><td><?= htmlspecialchars($l[0]) ?></td><td><?= htmlspecialchars($l[1]) ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$lignes): ?><tr><td colspan="2">Aucun résultat.</td></tr><?php endif; ?>
  </table>
<?php endif; ?>
<?php pied(); ?>
