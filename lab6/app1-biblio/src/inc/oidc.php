<?php
/* =====================================================================
 *  Client OpenID Connect minimaliste - SANS bibliothèque, pour voir
 *  chaque étape du flux "Authorization Code + PKCE".
 *
 *   Navigateur          BiblioGI (PHP)                 Keycloak
 *      |  GET /login.php      |                             |
 *      |--------------------->| 1. génère state, nonce, PKCE|
 *      |<---- 302 /auth?... --|                             |
 *      |------------------- GET /auth?client_id=biblio... ->|
 *      |<------------- page de login Keycloak --------------|
 *      |-------------------- POST identifiants ------------>|
 *      |<--- 302 /callback.php?code=XYZ&state=... ----------|
 *      |--------------------->| 2. POST /token (code+secret+verifier)
 *      |                      |---------------------------->|
 *      |                      |<---- id_token, access_token-|
 *      |                      | 3. vérifie signature + claims
 *      |<--- session ouverte -|                             |
 * ===================================================================== */
declare(strict_types=1);

function oidc_cfg(string $key): string {
    $v = getenv($key);
    if ($v === false || $v === '') throw new RuntimeException("Variable d'environnement $key manquante");
    return $v;
}
// URL vue par le NAVIGATEUR (et valeur attendue du claim "iss")
function oidc_issuer(): string   { return rtrim(oidc_cfg('KC_PUBLIC_URL'), '/') . '/realms/' . oidc_cfg('KC_REALM'); }
// URL vue par le SERVEUR PHP, à l'intérieur du réseau Docker
function oidc_backend(): string  { return rtrim(oidc_cfg('KC_INTERNAL_URL'), '/') . '/realms/' . oidc_cfg('KC_REALM') . '/protocol/openid-connect'; }
function oidc_redirect_uri(): string { return rtrim(oidc_cfg('APP_URL'), '/') . '/callback.php'; }

function b64url_encode(string $data): string { return rtrim(strtr(base64_encode($data), '+/', '-_'), '='); }
function b64url_decode(string $data): string {
    $d = base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - strlen($data) % 4) % 4), true);
    return $d === false ? '' : $d;
}

/* ---------- ÉTAPE 1 : redirection du navigateur vers Keycloak ---------- */
function oidc_authorize_url(): string {
    $state    = b64url_encode(random_bytes(16));   // anti-CSRF sur le retour
    $nonce    = b64url_encode(random_bytes(16));   // anti-rejeu de l'id_token
    $verifier = b64url_encode(random_bytes(32));   // PKCE : secret gardé côté serveur
    $_SESSION['oidc'] = ['state' => $state, 'nonce' => $nonce, 'verifier' => $verifier];

    return oidc_issuer() . '/protocol/openid-connect/auth?' . http_build_query([
        'response_type'         => 'code',
        'client_id'             => oidc_cfg('OIDC_CLIENT_ID'),
        'redirect_uri'          => oidc_redirect_uri(),
        'scope'                 => 'openid profile email',
        'state'                 => $state,
        'nonce'                 => $nonce,
        'code_challenge'        => b64url_encode(hash('sha256', $verifier, true)),
        'code_challenge_method' => 'S256',
    ]);
}

/* ---------- Petits utilitaires HTTP (back-channel) ---------- */
function http_request(string $url, ?array $form = null): array {
    $ch = curl_init($url);
    $opts = [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10];
    if ($form !== null) {
        $opts[CURLOPT_POST] = true;
        $opts[CURLOPT_POSTFIELDS] = http_build_query($form);
        $opts[CURLOPT_HTTPHEADER] = ['Content-Type: application/x-www-form-urlencoded'];
    }
    curl_setopt_array($ch, $opts);
    $body = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err  = curl_error($ch);
    curl_close($ch);
    if ($body === false) throw new RuntimeException("Keycloak injoignable ($url) : $err");
    $json = json_decode((string) $body, true);
    if ($code !== 200 || !is_array($json)) throw new RuntimeException("Réponse HTTP $code de Keycloak : " . substr((string) $body, 0, 300));
    return $json;
}

/* ---------- Vérification d'un JWT signé RS256 avec les clés publiques du realm ---------- */
function oidc_verify_jwt(string $jwt): array {
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) throw new RuntimeException('Jeton mal formé');
    [$h64, $p64, $s64] = $parts;
    $header = json_decode(b64url_decode($h64), true) ?: [];
    $claims = json_decode(b64url_decode($p64), true) ?: [];

    // On impose l'algorithme : jamais "none", jamais HS256 avec une clé publique !
    if (($header['alg'] ?? '') !== 'RS256') throw new RuntimeException('Algorithme de signature refusé : ' . ($header['alg'] ?? '?'));

    // Clés publiques du realm (JWKS) - on prend celle dont le "kid" correspond
    $jwks = http_request(oidc_backend() . '/certs');
    $cert = null;
    foreach ($jwks['keys'] ?? [] as $k) {
        if (($k['kid'] ?? null) === ($header['kid'] ?? '') && !empty($k['x5c'][0])) $cert = $k['x5c'][0];
    }
    if ($cert === null) throw new RuntimeException('Clé de signature inconnue (kid)');
    $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split($cert, 64, "\n") . "-----END CERTIFICATE-----\n";
    $pub = openssl_pkey_get_public($pem);
    if ($pub === false || openssl_verify("$h64.$p64", b64url_decode($s64), $pub, OPENSSL_ALGO_SHA256) !== 1) {
        throw new RuntimeException('Signature du jeton INVALIDE');
    }
    return $claims;
}

/* ---------- ÉTAPES 2 et 3 : retour de Keycloak sur /callback.php ---------- */
function oidc_handle_callback(): array {
    $saved = $_SESSION['oidc'] ?? null;
    unset($_SESSION['oidc']);                       // usage unique

    if (isset($_GET['error'])) throw new RuntimeException('Keycloak a refusé : ' . $_GET['error'] . ' - ' . ($_GET['error_description'] ?? ''));
    if (!$saved || !hash_equals($saved['state'], (string) ($_GET['state'] ?? ''))) {
        throw new RuntimeException('Paramètre "state" invalide (tentative de CSRF ?)');
    }

    // Échange du code contre les jetons (serveur -> Keycloak, jamais via le navigateur)
    $tokens = http_request(oidc_backend() . '/token', [
        'grant_type'    => 'authorization_code',
        'code'          => (string) ($_GET['code'] ?? ''),
        'redirect_uri'  => oidc_redirect_uri(),
        'client_id'     => oidc_cfg('OIDC_CLIENT_ID'),
        'client_secret' => oidc_cfg('OIDC_CLIENT_SECRET'),
        'code_verifier' => $saved['verifier'],
    ]);

    $claims = oidc_verify_jwt($tokens['id_token'] ?? '');

    // Validations imposées par OpenID Connect Core 1.0, §3.1.3.7
    if (($claims['iss'] ?? '') !== oidc_issuer())                                   throw new RuntimeException('Émetteur (iss) inattendu : ' . ($claims['iss'] ?? '?'));
    if (!in_array(oidc_cfg('OIDC_CLIENT_ID'), (array) ($claims['aud'] ?? []), true)) throw new RuntimeException('Jeton destiné à une autre application (aud)');
    if (($claims['exp'] ?? 0) < time() - 30)                                         throw new RuntimeException('Jeton expiré');
    if (!hash_equals($saved['nonce'], (string) ($claims['nonce'] ?? '')))            throw new RuntimeException('Nonce invalide (rejeu ?)');

    return ['claims' => $claims, 'id_token' => $tokens['id_token'], 'access_token' => $tokens['access_token'] ?? ''];
}

/* ---------- Déconnexion "RP-initiated" : on ferme aussi la session Keycloak ---------- */
function oidc_logout_url(string $idToken): string {
    return oidc_issuer() . '/protocol/openid-connect/logout?' . http_build_query([
        'id_token_hint'            => $idToken,
        'post_logout_redirect_uri' => rtrim(oidc_cfg('APP_URL'), '/') . '/',
        'client_id'                => oidc_cfg('OIDC_CLIENT_ID'),
    ]);
}

/* ---------- RBAC : rôle applicatif tiré du claim "roles" (mapper Keycloak) ---------- */
function oidc_app_role(array $claims): ?string {
    $roles = (array) ($claims['roles'] ?? []);
    foreach (['admin', 'enseignant', 'etudiant'] as $r) {     // du plus fort au plus faible
        if (in_array($r, $roles, true)) return $r;
    }
    return null;                                              // authentifié mais non autorisé
}

/* Décodage SANS vérification - uniquement pour l'affichage pédagogique */
function jwt_peek(string $jwt): array {
    $p = explode('.', $jwt);
    return [json_decode(b64url_decode($p[0] ?? ''), true), json_decode(b64url_decode($p[1] ?? ''), true)];
}