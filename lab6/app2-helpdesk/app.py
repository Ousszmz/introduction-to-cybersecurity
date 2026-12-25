"""
HelpDesk - Application 2/3 du lab IAM (Python / Flask)
ÉTAPE 2 : authentification déléguée à Keycloak (OpenID Connect)
Le code OIDC est écrit "à la main" (requests + PyJWT) pour rendre chaque étape visible.
"""
import base64
import hashlib
import json
import os
import secrets
from functools import wraps
from urllib.parse import urlencode

import jwt                      # PyJWT : vérification de la signature des jetons
import pymysql
import requests
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET"],
    SESSION_COOKIE_NAME="HELPDESKSESSID",     # un cookie distinct par application
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,              # True en production (HTTPS)
)


# ---------------------------------------------------------------- base de données
def connect():
    return pymysql.connect(
        host=os.environ["DB_HOST"], user=os.environ["DB_USER"], password=os.environ["DB_PASS"],
        database=os.environ["DB_NAME"], charset="utf8mb4", autocommit=True,
        cursorclass=pymysql.cursors.DictCursor,
    )


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def query(sql, args=(), one=False):
    with db().cursor() as cur:
        cur.execute(sql, args)          # requêtes paramétrées : pas d'injection SQL
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows

# ---------------------------------------------------------------- configuration OIDC
CLIENT_ID = os.environ["OIDC_CLIENT_ID"]
CLIENT_SECRET = os.environ["OIDC_CLIENT_SECRET"]
APP_URL = os.environ["APP_URL"].rstrip("/")
REDIRECT_URI = f"{APP_URL}/callback"
# URL vue par le NAVIGATEUR et valeur attendue du claim "iss"
ISSUER = f"{os.environ['KC_PUBLIC_URL'].rstrip('/')}/realms/{os.environ['KC_REALM']}"
# URL vue par le SERVEUR Flask, dans le réseau Docker (back-channel)
BACKEND = f"{os.environ['KC_INTERNAL_URL'].rstrip('/')}/realms/{os.environ['KC_REALM']}/protocol/openid-connect"
JWKS = jwt.PyJWKClient(f"{BACKEND}/certs")       # clés publiques du realm (mises en cache)

# Les jetons sont gardés CÔTÉ SERVEUR (le cookie de session Flask est signé mais lisible,
# et deux JWT dépasseraient la taille maximale d'un cookie, ~4 Ko). Stockage mémoire = lab uniquement.
TOKEN_STORE = {}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def app_flags(claims):
    """RBAC : traduit les rôles Keycloak (claim "roles") vers le modèle interne du HelpDesk."""
    roles = set(claims.get("roles", []))
    if not roles & {"etudiant", "enseignant", "admin"}:
        return None                                  # authentifié mais non autorisé
    return {"is_admin": "admin" in roles, "is_staff": bool(roles & {"enseignant", "admin"})}


# ---------------------------------------------------------------- sécurité
def current_user():
    return session.get("user")


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not current_user():
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*a, **kw):
        if not current_user()["is_admin"]:
            abort(403)
        return view(*a, **kw)
    return wrapper


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(32))
    if request.method == "POST" and not secrets.compare_digest(
        session["csrf"], request.form.get("csrf", "")
    ):
        abort(400, "Jeton CSRF invalide")


@app.context_processor
def inject():
    return {"user": current_user(), "csrf": session.get("csrf", "")}


# ---------------------------------------------------------------- routes
@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    u = current_user()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "new":
            subject = request.form.get("subject", "").strip()
            body = request.form.get("body", "").strip()
            if subject and body:
                query("INSERT INTO tickets (author_id, subject, body) VALUES (%s,%s,%s)", (u["id"], subject, body))
                flash("Ticket créé.", "ok")
        elif action == "close" and (u["is_staff"] or u["is_admin"]):
            query("UPDATE tickets SET status='fermé' WHERE id=%s", (int(request.form["id"]),))
            flash("Ticket fermé.", "ok")
        return redirect(url_for("index"))

    # Contrôle d'accès : un utilisateur ne voit que SES tickets, le staff voit tout
    if u["is_staff"] or u["is_admin"]:
        tickets = query("SELECT t.*, u.login FROM tickets t JOIN users u ON u.id=t.author_id ORDER BY t.id DESC")
    else:
        tickets = query("SELECT t.*, u.login FROM tickets t JOIN users u ON u.id=t.author_id "
                        "WHERE t.author_id=%s ORDER BY t.id DESC", (u["id"],))
    return render_template("index.html", tickets=tickets)

@app.route("/login")
def login():
    if request.args.get("go"):
        # ÉTAPE 1 du flux : redirection vers Keycloak avec state, nonce et PKCE
        verifier = b64url(secrets.token_bytes(32))
        session["oidc"] = {"state": b64url(secrets.token_bytes(16)),
                           "nonce": b64url(secrets.token_bytes(16)), "verifier": verifier}
        params = {
            "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
            "scope": "openid profile email", "state": session["oidc"]["state"], "nonce": session["oidc"]["nonce"],
            "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
        }
        return redirect(f"{ISSUER}/protocol/openid-connect/auth?{urlencode(params)}")
    return render_template("login.html")


@app.route("/callback")
def callback():
    saved = session.pop("oidc", None)
    try:
        if "error" in request.args:
            raise ValueError(f"Keycloak a refusé : {request.args['error']}")
        if not saved or not secrets.compare_digest(saved["state"], request.args.get("state", "")):
            raise ValueError('Paramètre "state" invalide (tentative de CSRF ?)')

        # ÉTAPE 2 : échange du code contre les jetons (serveur -> Keycloak)
        resp = requests.post(f"{BACKEND}/token", timeout=10, data={
            "grant_type": "authorization_code", "code": request.args.get("code", ""),
            "redirect_uri": REDIRECT_URI, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
            "code_verifier": saved["verifier"],
        })
        if resp.status_code != 200:
            raise ValueError(f"Échange du code refusé ({resp.status_code}) : {resp.text[:300]}")
        tokens = resp.json()

        # ÉTAPE 3 : vérification de l'ID Token (signature RS256, iss, aud, exp) puis du nonce
        id_token = tokens["id_token"]
        key = JWKS.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(id_token, key.key, algorithms=["RS256"], audience=CLIENT_ID,
                            issuer=ISSUER, leeway=30)
        if not secrets.compare_digest(saved["nonce"], claims.get("nonce", "")):
            raise ValueError("Nonce invalide (rejeu ?)")
    except (ValueError, KeyError, jwt.PyJWTError, requests.RequestException) as exc:
        return render_template("base.html", content=f"Connexion refusée : {exc}"), 401

    flags = app_flags(claims)
    if flags is None:
        return render_template("base.html", content=(
            f"Bonjour {claims.get('preferred_username')} : vous êtes authentifié(e) par Keycloak, mais aucun rôle "
            "(etudiant, enseignant, admin) ne vous autorise à utiliser le HelpDesk.")), 403

    # Provisioning JIT du profil local, rattaché au "sub" Keycloak.
    # Un compte de l'étape 1 portant le même login est RATTACHÉ (ses tickets sont conservés).
    query("""INSERT INTO users (sub, login, full_name, is_admin, is_staff) VALUES (%s,%s,%s,%s,%s) AS new
             ON DUPLICATE KEY UPDATE sub=new.sub, login=new.login, full_name=new.full_name,
                                     is_admin=new.is_admin, is_staff=new.is_staff""",
          (claims["sub"], claims.get("preferred_username", claims["sub"]), claims.get("name", ""),
           int(flags["is_admin"]), int(flags["is_staff"])))
    row = query("SELECT id FROM users WHERE sub=%s", (claims["sub"],), one=True)

    csrf = session.get("csrf")
    session.clear()                                   # nouvelle session après authentification
    session["csrf"] = csrf
    session["user"] = {"id": row["id"], "login": claims.get("preferred_username"),
                       "name": claims.get("name", ""), **flags}
    # Jetons conservés côté serveur pour la déconnexion et la page pédagogique /token
    session["tok"] = secrets.token_urlsafe(16)
    TOKEN_STORE[session["tok"]] = {"id_token": id_token, "access_token": tokens.get("access_token", "")}
    flash(f"Bienvenue {claims.get('given_name', '')} ! (authentifié par Keycloak)", "ok")
    return redirect(url_for("index"))


@app.route("/logout")
def logout():
    stored = TOKEN_STORE.pop(session.get("tok", ""), {})
    session.clear()
    params = {"post_logout_redirect_uri": f"{APP_URL}/login", "client_id": CLIENT_ID}
    if stored.get("id_token"):
        params["id_token_hint"] = stored["id_token"]
    return redirect(f"{ISSUER}/protocol/openid-connect/logout?{urlencode(params)}")


def jwt_peek(token):
    """Décodage SANS vérification - uniquement pour l'affichage pédagogique."""
    try:
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return {}, {}
    return header, payload


@app.route("/token")
@login_required
def token():
    pretty = lambda d: json.dumps(d, indent=2, ensure_ascii=False)
    stored = TOKEN_STORE.get(session.get("tok", ""), {})
    tokens = [(label, *map(pretty, jwt_peek(stored.get(k, ""))))
              for k, label in [("id_token", "ID Token (qui êtes-vous ?)"),
                               ("access_token", "Access Token (que pouvez-vous faire ?)")]]
    return render_template("token.html", tokens=tokens)

@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():
    me = current_user()
    if request.method == "POST":
        uid = int(request.form["id"])
        if uid == me["id"]:
            flash("Impossible de modifier votre propre compte.", "err")
        elif request.form["action"] == "toggle_admin":
            query("UPDATE users SET is_admin = 1 - is_admin WHERE id=%s", (uid,))
            flash("Droit administrateur modifié.", "ok")
        elif request.form["action"] == "toggle_staff":
            query("UPDATE users SET is_staff = 1 - is_staff WHERE id=%s", (uid,))
            flash("Droit support modifié.", "ok")
        elif request.form["action"] == "delete":
            query("DELETE FROM users WHERE id=%s", (uid,))
            flash("Compte supprimé.", "ok")
        return redirect(url_for("admin_users"))
    users = query("SELECT id, login, full_name, is_admin, is_staff, created_at FROM users ORDER BY id")
    return render_template("admin.html", users=users)


@app.errorhandler(403)
def forbidden(_e):
    return render_template("base.html", content="403 - Accès réservé aux administrateurs."), 403


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
