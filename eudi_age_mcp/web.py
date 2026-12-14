"""Loopback browser companion, not an HTTP MCP endpoint."""
import secrets

from flask import Flask, abort, jsonify, redirect, render_template, request
from werkzeug.serving import WSGIRequestHandler, make_server

from .oidc import ServiceError


class QuietHandler(WSGIRequestHandler):
    def log(self, *args, **kwargs):
        pass  # Callback URLs contain codes and state. Never log them.


def create_app(service):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=1024, PROPAGATE_EXCEPTIONS=False)
    app.logger.disabled = True
    host = f'127.0.0.1:{service.config["browser_port"]}'
    origin = 'http://' + host
    cookie = 'eudi_age_browser_' + str(service.config['browser_port'])

    @app.before_request
    def protect():
        if request.host != host or (request.headers.get('Origin') and request.headers['Origin'] != origin):
            abort(403)

    @app.after_request
    def headers(response):
        response.headers.update({'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin',
            'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'X-Robots-Tag': 'noindex, nofollow',
            'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + service.config['issuer']})
        return response

    @app.errorhandler(ServiceError)
    def unavailable(error):
        return 'Verification unavailable or expired. Return to your agent. / Vérification indisponible ou expirée. Retournez dans votre agent.', 400

    @app.get('/v/<token>')
    def verification(token):
        _, row = service.browser(token)
        browser = request.cookies.get(cookie) or secrets.token_urlsafe(32)
        lang = 'en' if request.args.get('lang') == 'en' else 'fr'
        response = app.make_response(render_template('verification.html', token=token, row=row, lang=lang, browser=browser))
        response.set_cookie(cookie, browser, max_age=600, httponly=True, samesite='Lax', path='/')
        return response

    @app.post('/v/<token>/start')
    def start(token):
        browser = request.cookies.get(cookie, '')
        if not browser or not secrets.compare_digest(browser, request.form.get('browser', '')):
            abort(403)
        return redirect(service.authorize(token, browser), code=303)

    @app.get('/callback')
    def callback():
        if (any(len(request.args.getlist(k)) > 1 for k in request.args) or
                bool(request.args.get('code')) == bool(request.args.get('error')) or
                len(request.args.get('code', '')) > 4096):
            abort(400)
        token = service.callback(request.args.get('state', ''), request.cookies.get(cookie, ''),
            request.args.get('code'), request.args.get('error'), request.args.get('iss'))
        return redirect('/v/' + token, code=303)  # Remove code/state from the visible URL.

    @app.get('/v/<token>/status')
    def status(token):
        handle, _ = service.browser(token)
        return jsonify({k: v for k, v in service.status(handle).items() if k != 'verification_id'})

    return app


def bind(service):
    return make_server('127.0.0.1', service.config['browser_port'], create_app(service), request_handler=QuietHandler)
