<?php
require 'inc.php';
exiger_connexion();          // page interne : réservée aux utilisateurs connectés
entete('Accueil');
?>
<h1>Espace membre</h1>
<p class="ok">Connecté en tant que <strong><?= htmlspecialchars($_SESSION['user']) ?></strong>
   (rôle : <?= htmlspecialchars($_SESSION['role']) ?>).</p>
<div class="card">
  <p>Fonctionnalités disponibles :</p>
  <ul>
    <li><a href="recherche.php">Recherche</a> de produits</li>
    <li><a href="commentaires.php">Livre d'or</a> — laissez un message</li>
    <li><a href="diag.php">Diagnostic</a> — tester la connectivité d'une machine</li>
    <li><a href="facture.php">Mes factures</a> — consulter vos factures</li>
    <li><a href="profil.php">Mon profil</a> — téléverser votre photo</li>
    <li><a href="import.php">Importer</a> — importer une image depuis une URL</li>
    <?php if (est_admin()): ?><li><a href="admin.php">Console d'administration</a></li><?php endif; ?>
  </ul>
</div>
<?php pied(); ?>
