<?php
/* Page pédagogique : que contiennent les jetons émis par Keycloak ?
 * (Ne JAMAIS exposer les jetons ainsi dans une application réelle.) */
require __DIR__ . '/inc/bootstrap.php';
require_login();
render_header('Mon jeton');
$flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
foreach (['id_token' => 'ID Token (qui êtes-vous ?)', 'access_token' => 'Access Token (que pouvez-vous faire ?)'] as $k => $label) {
    [$h, $p] = jwt_peek($_SESSION[$k] ?? '');
    echo '<div class="card"><h3>' . e($label) . '</h3>';
    echo '<p class="muted">En-tête</p><pre>' . e(json_encode($h, $flags)) . '</pre>';
    echo '<p class="muted">Charge utile (claims)</p><pre>' . e(json_encode($p, $flags)) . '</pre></div>';
}
render_footer();