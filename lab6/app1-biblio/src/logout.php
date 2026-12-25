<?php
/* Déconnexion : session locale + session SSO Keycloak (RP-initiated logout) */
require __DIR__ . '/inc/bootstrap.php';
$idToken = $_SESSION['id_token'] ?? null;
$_SESSION = [];
session_destroy();
setcookie(session_name(), '', ['expires' => time() - 3600, 'path' => '/']);
header('Location: ' . ($idToken ? oidc_logout_url($idToken) : '/'));