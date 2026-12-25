# 🛠️ LAB 10 — OWASP Top 10

**Module :** Introduction à la Sécurité des Systèmes (GI2)  
**Enseignant :** Pr. Mohammed NASRI  
**Objectif :** Sur la boutique *ShopLab*, exploiter puis **corriger vous-même, dans le code source**, quatre catégories de l'**OWASP Top 10** : **A01 – Broken Access Control**, **A05 – Security Misconfiguration**, **A10 – SSRF** et **A08 – Software & Data Integrity Failures** (upload → RCE). Pour chaque faille, savoir expliquer où était le problème et quelle est la solution.

> **Prérequis :** le **lab9** (injection SQL / XSS / commande) doit avoir été vu. Ici, l'attaquant est déjà **authentifié** : utilisez un compte obtenu au lab9 (ex. `alice` / `soleil`) ou le contournement SQLi du formulaire de connexion.

> **Règle :** ces techniques ne s'utilisent que dans ce lab, ou sur des systèmes pour lesquels vous avez une autorisation écrite. Ailleurs, c'est une infraction pénale. Le lab tourne entièrement en local.

---

# 📥 À faire avant la séance

### 1. Installer Docker
**Docker Desktop** (Windows, macOS) : https://www.docker.com/products/docker-desktop/ . Sous Linux : Docker Engine et le plugin `docker compose`.

### 2. Récupérer le dossier du lab
Récupérez le dossier **`lab10`** du dépôt du cours (bouton **Code › Download ZIP**, ou `git clone https://github.com/nasri-lab/introduction-cybersecurity.git`), puis ouvrez un terminal **dans `labs/lab10`**.

### 3. Télécharger et construire les images
```powershell
docker compose pull
docker compose build
```

---

## Démarrer le lab (en séance)

> ⚠️ Le lab10 utilise les mêmes ports que le lab9. Si le lab9 tourne encore, arrêtez-le d'abord (`docker compose down` dans `labs/lab9`).

Dans `labs/lab10` :
```powershell
docker compose up -d
docker compose ps
```
→ **`injlab10-db`, `injlab10-web`, `injlab10-attaquant`, `injlab10-pma`, `injlab10-interne` à l'état `running`.**

> 🛠️ **Important pour l'exercice 2.** Le dossier `web/app/` est **monté dans le conteneur** : toute modification que vous ferez dans ces fichiers sur votre machine prend effet **immédiatement** (il suffit de recharger la page). Vous corrigerez donc directement le code source.
> *(Sous Linux, si un upload échoue : `chmod -R 777 web/app/uploads`.)*

| Adresse | À quoi elle sert |
|---|---|
| http://localhost:8080 | **La cible** : la boutique *ShopLab*. |
| http://localhost:8082 | **phpMyAdmin** (`root` / `rootpass`). |
| `ssh -p 2222 <user>@localhost` | Service SSH de la cible. |
| *(service `interne`)* | **Non exposé** : joignable uniquement depuis le serveur, via la faille SSRF (étape 4). |

**Connectez-vous** à ShopLab (ex. `alice` / `soleil`) avant de commencer.

---

# Exercice 1 — Hack

Reproduisez chaque étape et **notez ce que vous obtenez**.

---

### 1. A01 — IDOR : lire les factures des autres (Broken Access Control)

Ouvrez **Mes factures**, cliquez-en une : l'URL devient `facture.php?id=1`. Changez l'`id` :
```
facture.php?id=2
facture.php?id=5
```
→ **Vous consultez les factures d'autres clients** (dont celle de l'`admin`).

---

### 2. A01 — Élévation de privilèges par *forced browsing*

Une page d'administration existe mais n'est liée nulle part. Appelez-la en simple utilisateur :
```
http://localhost:8080/promouvoir.php?user=alice
```
→ **Votre compte devient `admin`** ; `/admin.php` devient accessible.

---

### 3. A05 — Security Misconfiguration

**a) Listing de répertoire + sauvegarde oubliée**
```
http://localhost:8080/uploads/
```
→ Le dossier s'affiche ; téléchargez **`backup.sql`** (dump avec les **hash**).

**b) Page de debug en production**
```
http://localhost:8080/phpinfo.php
```

**c) En-têtes de sécurité** — dans les outils de développement (onglet *Réseau*), notez l'absence de `X-Frame-Options` / `X-Content-Type-Options` et la présence de `X-Powered-By`.

---

### 4. A10 — SSRF : atteindre un service interne

Ouvrez **Importer**. Au lieu d'une image externe, visez le **service interne** (inaccessible depuis votre navigateur) :
```
http://interne/secret.txt
http://interne/metadata.json
```
→ **Le serveur vous renvoie le contenu interne** (identifiants, clé d'API, accès DB root).

---

### 5. A08 — Upload non filtré → webshell (RCE)

Ouvrez **Mon profil**. Téléversez le fichier **`shell.php`** fourni (dossier `attaquant/`), puis appelez-le :
```
http://localhost:8080/uploads/shell.php?cmd=id
http://localhost:8080/uploads/shell.php?cmd=cat%20/etc/passwd
```
→ **Les commandes s'exécutent sur le serveur** : webshell.

---

# Exercice 2 — Fix (à faire vous-même dans le code source)

Vous corrigez maintenant chaque faille **en éditant les fichiers de `web/app/`**. Après chaque modification, **rechargez la page** et **rejouez l'attaque** pour prouver qu'elle échoue.

---

### Étape 1 — A01 / IDOR : vérifier le propriétaire

Fichier **`web/app/facture.php`**, dans le bloc `if ($id !== null)`.

Remplacez la requête qui ne filtre que sur l'`id` :
```php
$st = mysqli_prepare($c, "SELECT client, montant, detail FROM factures WHERE id = ?");
mysqli_stmt_bind_param($st, 'i', $id);
```
par une requête qui exige aussi que la facture appartienne à l'utilisateur connecté :
```php
$st = mysqli_prepare($c, "SELECT client, montant, detail FROM factures WHERE id = ? AND client = ?");
mysqli_stmt_bind_param($st, 'is', $id, $_SESSION['user']);
```
**Test :** `facture.php?id=5` → « Facture introuvable ou accès refusé ».

---

### Étape 2 — A01 / forced browsing : vérifier le rôle

Fichier **`web/app/promouvoir.php`**. Juste après `exiger_connexion();`, ajoutez un contrôle d'administrateur :
```php
if (!est_admin()) {
    http_response_code(403);
    entete('Accès refusé');
    echo '<h1>403 — Accès refusé</h1><p class="err">Action réservée aux administrateurs.</p>';
    pied();
    exit;
}
```
**Test :** `promouvoir.php?user=alice` en simple utilisateur → **403**.

---

### Étape 3 — A05 : retirer les fichiers exposés

Supprimez les deux fichiers qui n'ont rien à faire en production :
```powershell
del web\app\phpinfo.php
del web\app\uploads\backup.sql
```
*(Linux/macOS : `rm web/app/phpinfo.php web/app/uploads/backup.sql`.)*
**Test :** `/phpinfo.php` → 404.

---

### Étape 4 — A05 + A08 : durcir le dossier `uploads/`

Créez le fichier **`web/app/uploads/.htaccess`** avec :
```apache
# Pas de listing de répertoire
Options -Indexes
# Interdire l'exécution (et même l'accès) à tout script dans uploads
<FilesMatch "\.(php|phtml|phar)$">
    Require all denied
</FilesMatch>
```
**Test :**
- `http://localhost:8080/uploads/` → **403** (plus de listing).
- `http://localhost:8080/uploads/shell.php?cmd=id` → **403** (le webshell ne s'exécute plus).

---

### Étape 5 — A05 : poser les en-têtes de sécurité

Fichier **`web/app/inc.php`**. Juste après `session_start();`, ajoutez :
```php
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header_remove('X-Powered-By');
```
**Test :** rechargez une page, onglet *Réseau* → les en-têtes sont présents, `X-Powered-By` a disparu.

---

### Étape 6 — A10 / SSRF : n'autoriser que l'externe

Fichier **`web/app/import.php`**. Ajoutez une fonction de validation **au début** du fichier (après `exiger_connexion();`) :
```php
function url_autorisee($url) {
    $p = parse_url($url);
    if (!$p || empty($p['scheme']) || empty($p['host'])) return false;
    if (!in_array(strtolower($p['scheme']), ['http', 'https'], true)) return false;
    $ip = gethostbyname($p['host']);                 // résolution DNS
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
    // rejette 10/172.16/192.168 (privé) et 127/169.254/0.0.0.0… (réservé)
    return (bool) filter_var($ip, FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
}
```
Puis, dans le bloc `if (... REQUEST_METHOD ... POST ...)`, remplacez l'appel direct :
```php
$contenu = @file_get_contents($url);
```
par un appel **protégé par la validation** :
```php
if (!url_autorisee($url)) {
    $erreur = 'URL refusée : seules les adresses externes (http/https publiques) sont autorisées.';
} else {
    $contenu = @file_get_contents($url);
    if ($contenu === false) $erreur = 'Impossible de récupérer cette URL.';
}
```
**Test :** `http://interne/secret.txt` → « URL refusée ».

---

### Étape 7 — A08 : n'accepter que de vraies images

Fichier **`web/app/profil.php`**. Remplacez le bloc d'upload qui garde le nom d'origine :
```php
$nom  = basename($_FILES['photo']['name']);
$dest = __DIR__ . '/uploads/' . $nom;
if (move_uploaded_file($_FILES['photo']['tmp_name'], $dest)) {
    $msg = 'Fichier téléversé : <a href="uploads/' . htmlspecialchars($nom) . '">uploads/' .
           htmlspecialchars($nom) . '</a>';
} else {
    $msg = '<span class="err">Échec du téléversement.</span>';
}
```
par une version qui vérifie le **type réel** et génère un **nom aléatoire** :
```php
$autorisees = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/gif' => 'gif'];
$info = @getimagesize($_FILES['photo']['tmp_name']);
$mime = $info['mime'] ?? '';
if (!isset($autorisees[$mime])) {
    $msg = '<span class="err">Fichier refusé : seules les images JPG, PNG ou GIF sont acceptées.</span>';
} else {
    $nom  = bin2hex(random_bytes(8)) . '.' . $autorisees[$mime];
    if (move_uploaded_file($_FILES['photo']['tmp_name'], __DIR__ . '/uploads/' . $nom)) {
        $msg = 'Photo enregistrée : <a href="uploads/' . htmlspecialchars($nom) . '">uploads/' .
               htmlspecialchars($nom) . '</a>';
    } else {
        $msg = '<span class="err">Échec du téléversement.</span>';
    }
}
```
**Test :** l'upload de `shell.php` est **refusé** (ce n'est pas une image) ; et grâce à l'étape 4, même un script passé en force ne s'exécuterait plus.

---

## Bilan (à rédiger — « À rendre »)

Pour chaque faille, **en vos propres mots** : la catégorie OWASP (A01/A05/A10/A08), où était le problème, pourquoi, et quelle correction vous avez appliquée.

| # OWASP | Problème | Principe de la correction |
|---|---|---|
| A01 | Accès à des ressources/fonctions d'autrui | Vérifier **appartenance** et **rôle** côté serveur |
| A05 | Listing, fichiers de debug, en-têtes absents | Retirer le superflu, durcir la config, poser les en-têtes |
| A10 | Le serveur allait chercher n'importe quelle URL | **Liste blanche** + blocage des IP internes |
| A08 | Un fichier arbitraire devenait exécutable | Valider le **type**, **renommer**, **interdire l'exécution** dans uploads |

**À rendre :** pour chaque attaque, le payload et une capture ; pour chaque fix, la preuve que l'attaque échoue ; le bilan ci-dessus complété.

**Nettoyage :**
```powershell
docker compose down -v
```

---

## Annexe — contenu du lab

```
lab10/
├── docker-compose.yml          (web : code monté en volume ; + service interne)
├── interne/                    (service interne non exposé — cible SSRF)
│   ├── Dockerfile
│   └── html/ (index.html, secret.txt, metadata.json)
├── db/init.sql                 (+ table factures)
├── web/
│   ├── Dockerfile
│   ├── vuln-uploads.conf       (listing uploads activé + AllowOverride pour vos .htaccess)
│   └── app/                    (le code à attaquer PUIS à corriger vous-même)
│       ├── facture.php  promouvoir.php  import.php  profil.php
│       ├── phpinfo.php  uploads/backup.sql  (à supprimer à l'exercice 2)
│       └── … (login, recherche, commentaires, diag, admin, inc, config, style)
└── attaquant/
    └── shell.php               (webshell à téléverser — A08)
```
