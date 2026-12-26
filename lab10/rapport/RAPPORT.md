# Rapport — LAB 10 : OWASP Top 10 (ShopLab)

**Module :** Introduction à la Sécurité des Systèmes (GI2) — **Pr. Mohammed NASRI**
**Étudiant :** Oussama Habiballah
**Cible :** ShopLab (local) — `http://localhost:8080` — compte utilisé : `alice` / `soleil` (rôle *user*)
**Failles traitées :** A01 (Broken Access Control), A05 (Security Misconfiguration), A10 (SSRF), A08 (Software & Data Integrity Failures / upload → RCE)

> Tout le lab tourne **en local** (Docker). Les captures `rapport/captures/*.png` sont les preuves ; chaque attaque est aussi accompagnée de la réponse brute du serveur capturée avec `curl`.

---

# Exercice 1 — Hack

## Étape 1 — A01 : IDOR (lire les factures des autres)

**Payload :** `facture.php?id=2` puis `facture.php?id=5`
Connecté en tant que **alice**, je change l'`id` dans l'URL et j'obtiens les factures d'**autres clients**, dont celle de l'**admin**.

![IDOR — facture de bob](captures/e1_idor_id2.png)
![IDOR — facture de l'admin](captures/e1_idor_id5_admin.png)

**Preuve serveur :** `id=2` → *Client : bob — Souris sans fil — 280 MAD* ; `id=5` → *Client : admin — Commande groupée interne — 3500 MAD*.
**Pourquoi :** la requête ne filtre que sur l'`id`, jamais sur le propriétaire.

---

## Étape 2 — A01 : élévation de privilèges par *forced browsing*

**Payload :** `http://localhost:8080/promouvoir.php?user=alice`
Cette page d'admin n'est liée nulle part mais reste accessible à tout utilisateur connecté. Mon compte passe de **user → admin**, et `/admin.php` devient accessible (table des utilisateurs + hash MD5).

![Promotion réussie](captures/e2_promote.png)
![Console d'administration + hash](captures/e2_admin.png)

**Preuve serveur :** « L'utilisateur alice est désormais administrateur. » puis rôle = **admin** ; `/admin.php` → HTTP 200 avec la liste des hash.
**Pourquoi :** aucun contrôle `est_admin()` avant l'action.

---

## Étape 3 — A05 : Security Misconfiguration

**a) Listing de répertoire + sauvegarde oubliée** — `http://localhost:8080/uploads/`
Le dossier est listé ; `backup.sql` contient le **dump des utilisateurs avec leurs hash MD5**.

![Listing du dossier uploads](captures/e3a_uploads_listing.png)
![backup.sql — hash exposés](captures/e3a_backup_sql.png)

**b) Page de debug en production** — `http://localhost:8080/phpinfo.php` (PHP 8.2.37, OS, configuration complète).

![phpinfo.php exposé](captures/e3b_phpinfo.png)

**c) En-têtes de sécurité** — `X-Powered-By: PHP/8.2.37` présent ; `X-Frame-Options` et `X-Content-Type-Options` **absents**.

![En-têtes avant correction](captures/e3c_headers.png)

---

## Étape 4 — A10 : SSRF (atteindre un service interne)

**Payload :** page *Importer* → `url = http://interne/secret.txt` puis `http://interne/metadata.json`
Le service `interne` n'est pas exposé à mon navigateur, mais **le serveur** va le chercher pour moi et me renvoie son contenu.

![SSRF — secret.txt interne](captures/e4_ssrf_secret.png)
![SSRF — metadata.json interne](captures/e4_ssrf_metadata.png)

**Preuve serveur :** fuite de `admin_interne : S3rv1ce-Interne-2026!`, `cle_api : sk_demo_FACTICE…`, et dans le JSON `db_password : rootpass`.
**Pourquoi :** `file_get_contents($url)` suit n'importe quelle URL, y compris les adresses internes.

---

## Étape 5 — A08 : upload non filtré → webshell (RCE)

**Payload :** *Mon profil* → téléversement de `shell.php`, puis
`uploads/shell.php?cmd=id` et `uploads/shell.php?cmd=cat /etc/passwd`

![RCE — id (www-data)](captures/e5_rce_id.png)
![RCE — /etc/passwd](captures/e5_rce_passwd.png)

**Preuve serveur :** `uid=33(www-data) gid=33(www-data)` et le contenu de `/etc/passwd` → **exécution de commandes arbitraires sur le serveur**.
**Pourquoi :** le nom/extension d'origine est conservé, aucun contrôle de type, et le dossier `uploads/` exécute le PHP.

---

# Exercice 2 — Fix (corrigé dans le code source)

Chaque correction est faite dans `web/app/` (code monté en volume) puis l'attaque est **rejouée** pour prouver qu'elle échoue. Les tests post-fix utilisent le compte **bob** (rôle *user*).

## Fix 1 — A01 / IDOR : vérifier le propriétaire (`facture.php`)
Requête passée à `WHERE id = ? AND client = ?` liée à `$_SESSION['user']`.
**Test :** `facture.php?id=5` (bob) → **« Facture introuvable ou accès refusé. »**

![Fix IDOR — accès refusé](captures/fix1_idor_id5.png)

## Fix 2 — A01 / forced browsing : vérifier le rôle (`promouvoir.php`)
Ajout d'un contrôle `est_admin()` → sinon **403**.
**Test :** `promouvoir.php?user=bob` (user) → **HTTP 403**.

![Fix forced browsing — 403](captures/fix2_promote.png)

## Fix 3 — A05 : retirer les fichiers exposés
`rm web/app/phpinfo.php web/app/uploads/backup.sql`.
**Test :** `/phpinfo.php` → **404**, `/uploads/backup.sql` → **404**.

## Fix 4 — A05 + A08 : durcir `uploads/` (`.htaccess`)
`Options -Indexes` + `Require all denied` sur `.php/.phtml/.phar`.
**Test :** `/uploads/` → **403** (plus de listing) ; `/uploads/shell.php?cmd=id` → **403** (le webshell ne s'exécute plus).

![Fix uploads — listing 403](captures/fix4_uploads_listing.png)
![Fix uploads — webshell 403](captures/fix4_shell.png)

## Fix 5 — A05 : poser les en-têtes de sécurité (`inc.php`)
Ajout de `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` et `header_remove('X-Powered-By')`.
**Test :** en-têtes présents, `X-Powered-By` disparu.

![Fix en-têtes — après](captures/fix5_headers.png)

## Fix 6 — A10 / SSRF : liste blanche (`import.php`)
Fonction `url_autorisee()` : http/https uniquement + rejet des IP privées/réservées (`FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE`).
**Test :** `http://interne/secret.txt` → **« URL refusée… »**.

![Fix SSRF — URL refusée](captures/fix6_ssrf.png)

## Fix 7 — A08 : n'accepter que de vraies images (`profil.php`)
Vérification du **type réel** (`getimagesize`) + **nom aléatoire** (`random_bytes`).
**Test :** l'upload de `shell.php` est **refusé** (« seules les images JPG, PNG ou GIF sont acceptées »).

![Fix upload — refusé](captures/fix7_upload.png)

---

**Nettoyage :** `docker compose down -v`.
