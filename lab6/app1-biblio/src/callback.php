<?php
/* Retour de Keycloak : validation des jetons, contrôle du rôle, profil local "Just-In-Time" */
require __DIR__ . '/inc/bootstrap.php';

try {
    $result = oidc_handle_callback();
} catch (Throwable $ex) {
    http_response_code(401);
    render_header('Échec de connexion');
    echo '<div class="alert err">Connexion refusée : ' . e($ex->getMessage()) . '</div><p><a href="/login.php">Réessayer</a></p>';
    render_footer(); exit;
}
$c = $result['claims'];

// AUTORISATION : être authentifié ne suffit pas, il faut un rôle BiblioGI
$role = oidc_app_role($c);
if ($role === null) {
    http_response_code(403);
    render_header('Accès refusé');
    echo '<div class="alert err">Bonjour ' . e($c['preferred_username'] ?? '?') . ' : vous êtes bien authentifié(e) par Keycloak, '
       . 'mais aucun rôle (etudiant, enseignant, admin) ne vous autorise à utiliser BiblioGI.</div>';
    echo '<p><a href="' . e(oidc_logout_url($result['id_token'])) . '">Se déconnecter de Keycloak</a></p>';
    render_footer(); exit;
}

// Provisioning JIT : on crée / met à jour le profil local, rattaché au "sub" Keycloak.
// Un compte de l'étape 1 portant le même nom d'utilisateur est RATTACHÉ (ses emprunts sont conservés).
db()->prepare('INSERT INTO users (sub, username, email, role, last_login) VALUES (?,?,?,?,NOW()) AS new
               ON DUPLICATE KEY UPDATE sub=new.sub, username=new.username, email=new.email,
                                       role=new.role, last_login=NOW()')
    ->execute([$c['sub'], $c['preferred_username'] ?? $c['sub'], $c['email'] ?? '', $role]);
$st = db()->prepare('SELECT id FROM users WHERE sub = ?');
$st->execute([$c['sub']]);

session_regenerate_id(true);
$_SESSION['user'] = ['id' => (int) $st->fetchColumn(), 'username' => $c['preferred_username'] ?? $c['sub'], 'role' => $role];
$_SESSION['id_token'] = $result['id_token'];          // utile pour la déconnexion
$_SESSION['access_token'] = $result['access_token'];  // affiché sur /token.php (pédagogie)
flash('Bienvenue ' . ($c['given_name'] ?? $_SESSION['user']['username']) . ' ! (authentifié par Keycloak)');
header('Location: /');