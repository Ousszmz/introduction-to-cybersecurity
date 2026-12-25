<?php
/* ÉTAPE 2 : BiblioGI ne voit PLUS jamais le mot de passe.
 * Elle redirige le navigateur vers Keycloak (flux Authorization Code + PKCE). */
require __DIR__ . '/inc/bootstrap.php';

if (isset($_GET['go'])) {
    header('Location: ' . oidc_authorize_url());
    exit;
}
render_header('Connexion');
?>
<div class="card">
  <h2>Connexion à BiblioGI</h2>
  <p>L'authentification est assurée par le fournisseur d'identité de l'école (<b>Keycloak</b>, realm <code>gi4-lab</code>).</p>
  <p><a class="btn" href="/login.php?go=1">🔐 Se connecter avec Keycloak GI4</a></p>
  <p class="muted">Plus de formulaire ni d'inscription locale : comptes et rôles sont gérés dans Keycloak.</p>
</div>
<?php render_footer();