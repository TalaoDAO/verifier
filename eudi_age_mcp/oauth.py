"""Dedicated OAuth authorization server. No Bridge imports, tokens or billing rights."""

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2.rfc6749 import ClientMixin, OAuth2Error
from authlib.oauth2.rfc6749.grants import AuthorizationCodeGrant, RefreshTokenGrant
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc9207 import IssuerParameter
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
)
from joserfc import jwt
from joserfc.jwk import RSAKey
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

PREFIX = "/oauth"
TTL = 600


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Client(ClientMixin):
    def __init__(self, value):
        self.value = value
        self.client_id = value["client_id"]

    def get_client_id(self):
        return self.client_id

    def get_default_redirect_uri(self):
        return None  # Exact explicit callback required.

    def check_redirect_uri(self, uri):
        return uri in self.value["redirect_uris"]

    def get_allowed_scope(self, scope):
        return (
            self.value["scope"]
            if not scope
            else " ".join(s for s in scope.split() if s == self.value["scope"])
        )

    def check_client_secret(self, secret):
        return bool(
            self.value.get("client_secret_hash")
            and check_password_hash(self.value["client_secret_hash"], secret)
        )

    def check_endpoint_auth_method(self, method, endpoint):
        return endpoint == "token" and method == self.value.get(
            "token_endpoint_auth_method", "none"
        )

    def check_response_type(self, response):
        return response == "code"

    def check_grant_type(self, grant):
        return grant in {"authorization_code", "refresh_token"}


class Code(SimpleNamespace):
    def get_redirect_uri(self):
        return self.redirect_uri

    def get_scope(self):
        return self.scope


class S256(CodeChallenge):
    SUPPORTED_CODE_CHALLENGE_METHOD = ("S256",)

    def validate_code_challenge(self, grant, redirect_uri):
        from authlib.oauth2.rfc6749.errors import InvalidRequestError

        data = grant.request.payload.data
        if data.get("code_challenge_method") != "S256" or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", data.get("code_challenge", "")
        ):
            raise InvalidRequestError("PKCE S256 is required.")
        return super().validate_code_challenge(grant, redirect_uri)


class Store:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_mode & 0o077:
            raise ValueError("OAuth state requires a private 0700 directory")
        self.path = self.directory / "oauth.sqlite3"
        if self.path.is_symlink() or (
            self.path.exists() and self.path.stat().st_mode & 0o077
        ):
            raise ValueError("OAuth database requires private permissions")
        if not self.path.exists():
            import os

            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        with sqlite3.connect(self.path) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, client TEXT, expires INTEGER, data TEXT);
                CREATE TABLE IF NOT EXISTS refresh (hash TEXT PRIMARY KEY, client TEXT, subject TEXT, scope TEXT, resource TEXT, family TEXT, expires INTEGER, used INTEGER);
                CREATE TABLE IF NOT EXISTS users (email_hash TEXT PRIMARY KEY, subject TEXT UNIQUE);
                CREATE TABLE IF NOT EXISTS challenges (browser TEXT PRIMARY KEY, email TEXT, otp TEXT, attempts INTEGER, expires INTEGER);
                CREATE TABLE IF NOT EXISTS limits (bucket TEXT PRIMARY KEY, count INTEGER, expires INTEGER);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            for table in ("codes", "challenges", "limits", "refresh"):
                db.execute("DELETE FROM " + table + " WHERE expires <= ?", (now,))
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def limited(self, name, maximum, window):
        with self.connect() as db:
            row = db.execute(
                "SELECT count FROM limits WHERE bucket=?", (name,)
            ).fetchone()
            if row and row[0] >= maximum:
                return True
            db.execute(
                "INSERT INTO limits VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=count+1",
                (name, int(time.time()) + window),
            )
        return False


PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Wallet Connectors</title>
<body><main><h1>Wallet Connectors</h1><h2>{{ title }}</h2><p>{{ message }}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
{% if step == 'email' %}<label>Email <input type="email" name="email" required maxlength="254" autocomplete="email"></label><button name="action" value="send">Recevoir un code</button>
{% elif step == 'code' %}<label>Code reçu par email <input name="code" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"></label><button name="action" value="verify">Se connecter</button><button name="action" value="restart" formnovalidate>Changer d’adresse</button>
{% else %}<p>Application : {{ client }}. Autorisation : {{ scope }}.</p><p>Cette connexion autorise les appels MCP. Toute présentation Wallet demande un accord distinct. Les quotas du service restent applicables.</p><button name="decision" value="allow">Autoriser</button><button name="decision" value="deny">Refuser</button>{% endif %}</form>
<p><a href="https://wallet-connectors.com/">Wallet Connectors</a> · <a href="https://wallet-connectors.com/privacy/?lang=fr">Confidentialité</a> · <a href="https://wallet-connectors.com/terms/?lang=fr">Conditions</a>{% if session.get("subject") %} · <a href="/oauth/account">Mes connexions MCP</a>{% endif %}</p></main></body></html>"""


def create_oauth_app(config, send_email):
    origin = config["public_origin"].rstrip("/")
    if (
        urlsplit(origin).scheme != "https"
        or urlsplit(origin).path
        or urlsplit(origin).query
        or urlsplit(origin).fragment
        or urlsplit(origin).username
    ):
        raise ValueError("Use an exact HTTPS public origin")
    issuer = origin + PREFIX
    key = RSAKey.import_key(config["signing_key"])
    if not key.is_private or key.raw_value.key_size < 2048:
        raise ValueError("Private RSA signing key required")
    kid = key.thumbprint()
    clients = {c["client_id"]: Client(c) for c in config["clients"]}
    if len(clients) != len(config["clients"]) or not clients:
        raise ValueError("Distinct clients required")
    for c in clients.values():
        if c.value["scope"] not in {"age:verify", "identity:verify"}:
            raise ValueError("Unknown scope")
        expected = origin + (
            "/age/mcp" if c.value["scope"] == "age:verify" else "/identity/mcp"
        )
        if c.value["resource"] != expected:
            raise ValueError("Unexpected resource")
        if c.value.get("token_endpoint_auth_method", "none") not in {
            "none",
            "client_secret_basic",
            "client_secret_post",
        }:
            raise ValueError("Unsupported token authentication")
        if c.value.get(
            "token_endpoint_auth_method", "none"
        ) != "none" and not c.value.get("client_secret_hash"):
            raise ValueError("Confidential client secret hash required")
        if not c.value["redirect_uris"]:
            raise ValueError("Exact callbacks required")
        for uri in c.value["redirect_uris"]:
            u = urlsplit(uri)
            if (
                not u.hostname
                or u.username
                or u.password
                or u.fragment
                or u.query
                or "*" in uri
                or u.hostname.endswith(".invalid")
                or any(ch.isspace() for ch in uri)
                or not (
                    u.scheme == "https"
                    or (
                        u.scheme == "http"
                        and u.hostname in {"localhost", "127.0.0.1"}
                        and u.port
                        and 1024 <= u.port <= 65535
                    )
                )
            ):
                raise ValueError("Invalid exact callback")
    secret = config["session_secret"]
    if not isinstance(secret, str) or len(secret) < 43:
        raise ValueError("Persistent random session secret required")
    store = Store(config["state_directory"])
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_proto=1, x_for=1
    )  # Only loopback launcher, fixed Host at Nginx.
    app.config.update(
        SECRET_KEY=secret,
        MAX_CONTENT_LENGTH=8192,
        SESSION_COOKIE_NAME="__Host-wallet-mcp-oauth",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=1800,
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    app.logger.disabled = True
    app.extensions["oauth_store"] = store

    def keyed(value):
        return hmac.new(secret.encode(), value.encode(), hashlib.sha256).hexdigest()

    def client_query(client_id):
        return clients.get(client_id)

    def token_generator(client, grant_type, user, scope):
        now = int(time.time())
        return jwt.encode(
            {"alg": "RS256", "typ": "at+jwt", "kid": kid},
            {
                "iss": issuer,
                "aud": client.value["resource"],
                "sub": user,
                "client_id": client.client_id,
                "scope": scope,
                "iat": now,
                "exp": now + TTL,
                "jti": secrets.token_urlsafe(24),
            },
            key,
        )

    app.config.update(
        OAUTH2_ACCESS_TOKEN_GENERATOR=token_generator,
        OAUTH2_REFRESH_TOKEN_GENERATOR=True,
        OAUTH2_TOKEN_EXPIRES_IN={"authorization_code": TTL, "refresh_token": TTL},
    )

    def save_token(token, req):
        prior = getattr(req, "refresh_token", None)
        family = prior.family if prior else secrets.token_urlsafe(32)
        expires = prior.expires if prior else int(time.time()) + 30 * 86400
        g.token_db.execute(
            "INSERT INTO refresh VALUES (?,?,?,?,?,?,?,0)",
            (
                digest(token["refresh_token"]),
                req.client.client_id,
                req.user,
                token["scope"],
                req.client.value["resource"],
                family,
                expires,
            ),
        )

    server = AuthorizationServer(app, query_client=client_query, save_token=save_token)

    class Grant(AuthorizationCodeGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = (
            "none",
            "client_secret_basic",
            "client_secret_post",
        )

        def save_authorization_code(self, code, req):
            data = {
                "redirect_uri": req.payload.redirect_uri,
                "scope": req.scope,
                "subject": req.user,
                "resource": req.client.value["resource"],
                "code_challenge": req.payload.data["code_challenge"],
                "code_challenge_method": "S256",
            }
            with store.connect() as db:
                db.execute(
                    "INSERT INTO codes VALUES (?,?,?,?)",
                    (
                        digest(code),
                        req.client.client_id,
                        int(time.time()) + 120,
                        json.dumps(data),
                    ),
                )

        def query_authorization_code(self, code, client):
            row = g.token_db.execute(
                "SELECT data FROM codes WHERE hash=? AND client=? AND expires>?",
                (digest(code), client.client_id, int(time.time())),
            ).fetchone()
            if not row:
                return None
            data = json.loads(row[0])
            if request.form.get("resource") != data["resource"]:
                return None
            return Code(hash=digest(code), **data)

        def delete_authorization_code(self, code):
            g.token_db.execute("DELETE FROM codes WHERE hash=?", (code.hash,))

        def authenticate_user(self, code):
            return code.subject

    class RefreshCredential(SimpleNamespace):
        def check_client(self, client):
            return self.client == client.client_id

        def get_scope(self):
            return self.scope

    class Refresh(RefreshTokenGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = Grant.TOKEN_ENDPOINT_AUTH_METHODS
        INCLUDE_NEW_REFRESH_TOKEN = True

        def authenticate_refresh_token(self, raw):
            row = g.token_db.execute(
                "SELECT client,subject,scope,resource,family,expires,used FROM refresh WHERE hash=? AND expires>?",
                (digest(raw), int(time.time())),
            ).fetchone()
            if not row:
                return None
            client, subject, scope, resource, family, expires, used = row
            if (
                client != self.request.client.client_id
                or request.form.get("resource") != resource
            ):
                return None
            if used:
                g.token_db.execute("DELETE FROM refresh WHERE family=?", (family,))
                return None
            return RefreshCredential(
                hash=digest(raw),
                client=client,
                subject=subject,
                scope=scope,
                resource=resource,
                family=family,
                expires=expires,
            )

        def authenticate_user(self, credential):
            return credential.subject

        def revoke_old_credential(self, credential):
            g.token_db.execute(
                "UPDATE refresh SET used=1 WHERE hash=?", (credential.hash,)
            )

    server.register_grant(Grant, [S256(required=True)])
    server.register_grant(Refresh)

    class Issuer(IssuerParameter):
        def get_issuer(self):
            return issuer

    server.register_extension(Issuer())

    @app.before_request
    def protect():
        if request.host != urlsplit(origin).netloc or not request.is_secure:
            abort(403)
        if (
            request.headers.get("Origin")
            and request.path not in {PREFIX + "/token"}
            and request.headers["Origin"] != origin
        ):
            abort(403)
        if request.path in {PREFIX + "/authorize", PREFIX + "/token"}:
            payload = request.args if request.method == "GET" else request.form
            if (
                not request.query_string.isascii()
                or len(request.query_string) > 2048
                or any(len(payload.getlist(k)) != 1 for k in payload)
                or any(len(request.args.getlist(k)) != 1 for k in request.args)
            ):
                abort(400)
        if request.path in {PREFIX + "/token", PREFIX + "/login"} and store.limited(
            "ip:" + keyed(request.remote_addr or ""), 60, 60
        ):
            abort(429)

    @app.after_request
    def headers(response):
        form_actions = "'self'"
        if getattr(g, "oauth_callback_origin", None):
            form_actions += " " + g.oauth_callback_origin
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "Referrer-Policy": "same-origin",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": f"default-src 'none'; form-action {form_actions}; base-uri 'none'; frame-ancestors 'none'",
            }
        )
        if request.path in {
            PREFIX + "/token",
            PREFIX + "/jwks.json",
            "/.well-known/oauth-authorization-server/oauth",
        }:
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = (
                "Content-Type, Authorization"
            )
        return response

    def csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        if request.method == "POST" and not secrets.compare_digest(
            session["csrf"], request.form.get("csrf", "")
        ):
            abort(403)
        return session["csrf"]

    def page(title, message="", step="email", **kw):
        return render_template_string(
            PAGE, title=title, message=message, step=step, csrf=csrf(), **kw
        )

    @app.get("/.well-known/oauth-authorization-server/oauth")
    @app.get(PREFIX + "/.well-known/oauth-authorization-server")
    def metadata():
        return jsonify(
            issuer=issuer,
            authorization_endpoint=issuer + "/authorize",
            token_endpoint=issuer + "/token",
            jwks_uri=issuer + "/jwks.json",
            response_types_supported=["code"],
            grant_types_supported=["authorization_code", "refresh_token"],
            token_endpoint_auth_methods_supported=sorted(
                {
                    c.value.get("token_endpoint_auth_method", "none")
                    for c in clients.values()
                }
            ),
            code_challenge_methods_supported=["S256"],
            scopes_supported=["age:verify", "identity:verify"],
            resource_indicators_supported=True,
            authorization_response_iss_parameter_supported=True,
        )

    @app.get(PREFIX + "/jwks.json")
    def jwks():
        return jsonify(
            keys=[
                key.as_dict(private=False) | {"kid": kid, "use": "sig", "alg": "RS256"}
            ]
        )

    @app.route(PREFIX + "/authorize", methods=["GET", "POST"])
    def authorize():
        data = (
            request.args
        )  # Keep OAuth parameters immutable in URL; form holds consent only.
        client = clients.get(data.get("client_id"))
        if (
            not client
            or data.get("resource") != client.value["resource"]
            or data.get("scope") != client.value["scope"]
            or data.get("code_challenge_method") != "S256"
            or not data.get("state")
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", data.get("code_challenge", ""))
        ):
            return jsonify(error="invalid_request"), 400
        try:
            # Always validate OAuth URL as a GET, even for the separate consent POST.
            from authlib.integrations.flask_oauth2.requests import FlaskOAuth2Request
            from flask import Request

            oauth_request = FlaskOAuth2Request(
                Request.from_values(
                    base_url=origin,
                    path=PREFIX + "/authorize",
                    query_string=request.query_string.decode("ascii"),
                )
            )
            grant = server.get_consent_grant(
                oauth_request, end_user=session.get("subject")
            )
        except OAuth2Error:
            return jsonify(error="invalid_request"), 400
        # Set only after Authlib has validated this client's exact callback.
        # Chromium also applies form-action to redirects after a form POST.
        callback = urlsplit(data["redirect_uri"])
        g.oauth_callback_origin = callback.scheme + "://" + callback.netloc
        if not session.get("subject") or session.get("login_until", 0) <= time.time():
            session["return_query"] = request.query_string.decode("ascii")
            return redirect(PREFIX + "/login", 303)
        if request.method == "GET":
            return page(
                "Autoriser la connexion MCP",
                step="consent",
                client=client.client_id,
                scope=client.value["scope"],
            )
        csrf()
        if request.form.get("decision") not in {"allow", "deny"}:
            abort(400)
        return server.create_authorization_response(
            oauth_request,
            grant_user=session["subject"]
            if request.form["decision"] == "allow"
            else None,
            grant=grant,
        )

    @app.route(PREFIX + "/token", methods=["POST"])
    def token():
        if request.mimetype != "application/x-www-form-urlencoded":
            return jsonify(error="invalid_request"), 400
        # Serialize validation, token creation and code deletion: concurrent replays cannot succeed.
        with store.connect() as db:
            g.token_db = db
            return server.create_token_response()

    @app.route(PREFIX + "/login", methods=["GET", "POST"])
    def login():
        csrf()
        if not session.get("return_query"):
            return "Commencez la connexion depuis votre agent MCP.", 400
        browser = session.setdefault("browser", secrets.token_urlsafe(32))
        if request.method == "POST" and request.form.get("action") == "restart":
            with store.connect() as db:
                db.execute("DELETE FROM challenges WHERE browser=?", (digest(browser),))
            return redirect(PREFIX + "/login", 303)
        if request.method == "POST" and request.form.get("action") == "send":
            email = request.form.get("email", "").strip().lower()
            if (
                not re.fullmatch(r"[^\s@]{1,64}@[^\s@.]+(?:\.[^\s@.]+)+", email)
                or len(email) > 254
            ):
                abort(400)
            email_hash = keyed("email:" + email)
            if store.limited("email:" + email_hash, 3, 600):
                abort(429)
            code = str(secrets.randbelow(1000000)).zfill(6)
            with store.connect() as db:
                db.execute(
                    "INSERT OR REPLACE INTO challenges VALUES (?,?,?,0,?)",
                    (
                        digest(browser),
                        email_hash,
                        keyed(browser + ":" + code),
                        int(time.time()) + 600,
                    ),
                )
            try:
                send_email(email, code)
            except Exception:  # noqa: BLE001 — never expose SMTP credentials/errors to the browser.
                with store.connect() as db:
                    db.execute(
                        "DELETE FROM challenges WHERE browser=?", (digest(browser),)
                    )
                return "Envoi indisponible. Réessayez plus tard.", 503
        if request.method == "POST" and request.form.get("action") == "verify":
            with store.connect() as db:
                row = db.execute(
                    "SELECT email,otp,attempts FROM challenges WHERE browser=?",
                    (digest(browser),),
                ).fetchone()
                if (
                    row
                    and row[2] < 5
                    and secrets.compare_digest(
                        row[1], keyed(browser + ":" + request.form.get("code", ""))
                    )
                ):
                    user = db.execute(
                        "SELECT subject FROM users WHERE email_hash=?", (row[0],)
                    ).fetchone()
                    subject = user[0] if user else secrets.token_urlsafe(32)
                    db.execute(
                        "INSERT OR IGNORE INTO users VALUES (?,?)", (row[0], subject)
                    )
                    db.execute(
                        "DELETE FROM challenges WHERE browser=?", (digest(browser),)
                    )
                    query = session["return_query"]
                    session.clear()
                    session.update(
                        subject=subject,
                        login_until=int(time.time()) + 1800,
                    )
                    session.permanent = True
                    return redirect(PREFIX + "/authorize?" + query, 303)
                if row:
                    db.execute(
                        "UPDATE challenges SET attempts=attempts+1 WHERE browser=?",
                        (digest(browser),),
                    )
            return page("Code incorrect ou expiré", step="code"), 400
        with store.connect() as db:
            pending = db.execute(
                "SELECT 1 FROM challenges WHERE browser=?", (digest(browser),)
            ).fetchone()
        return page(
            "Connexion au service MCP",
            "Un code permet de confirmer votre adresse email. Cela ne vérifie ni votre âge ni votre identité.",
            step="code" if pending else "email",
        )

    @app.get(PREFIX + "/account")
    def account():
        if not session.get("subject") or session.get("login_until", 0) <= time.time():
            return "Commencez la connexion depuis votre agent MCP.", 401
        return render_template_string(
            """<!doctype html><html lang="fr"><meta charset="utf-8"><title>Mes connexions MCP</title><h1>Mes connexions MCP</h1><p>La révocation arrête le renouvellement des connexions. Les jetons déjà émis expirent après dix minutes.</p><form method="post" action="/oauth/disconnect"><input type="hidden" name="csrf" value="{{ csrf }}"><button>Révoquer toutes mes connexions MCP</button></form><form method="post" action="/oauth/logout"><input type="hidden" name="csrf" value="{{ csrf }}"><button>Fermer ma session navigateur</button></form></html>""",
            csrf=csrf(),
        )

    @app.post(PREFIX + "/disconnect")
    def disconnect():
        csrf()
        if session.get("subject"):
            with store.connect() as db:
                db.execute("DELETE FROM refresh WHERE subject=?", (session["subject"],))
        session.clear()
        return "Connexions révoquées. Les jetons déjà émis expirent après dix minutes."

    @app.post(PREFIX + "/logout")
    def logout():
        csrf()
        session.clear()
        return "Déconnecté. Les jetons déjà émis expirent après dix minutes."

    return app
