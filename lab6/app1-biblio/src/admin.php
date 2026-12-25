<?php
/* ÉTAPE 2 : la gestion des comptes a quitté l'application.
 * Il ne reste qu'une vue en lecture seule des profils provisionnés. */
require __DIR__ . '/inc/bootstrap.php';
require_role('admin');

$users = db()->query('SELECT id, sub, username, email, role, created_at, last_login FROM users ORDER BY id')->fetchAll();
render_header('Utilisateurs');
?>
<div class="card">
  <h2>Profils connus de BiblioGI</h2>
  <div class="alert ok">Les comptes, mots de passe et rôles sont désormais gérés dans
    <a href="http://localhost:8080/admin/master/console/#/gi4-lab/users" target="_blank" rel="noopener">la console Keycloak</a>.
    Un profil apparaît ici au premier login (provisioning Just-In-Time).</div>
  <table>
    <tr><th>#</th><th>Utilisateur</th><th>sub (Keycloak)</th><th>E-mail</th><th>Rôle</th><th>Dernière connexion</th></tr>
    <?php foreach ($users as $x): ?>
    <tr><td><?= (int) $x['id'] ?></td><td><?= e($x['username']) ?></td><td><code style="font-size:.75em"><?= e($x['sub']) ?></code></td>
        <td><?= e($x['email']) ?></td><td><span class="badge"><?= e($x['role']) ?></span></td><td class="muted"><?= e($x['last_login']) ?></td></tr>
    <?php endforeach; ?>
  </table>
</div>
<?php render_footer();