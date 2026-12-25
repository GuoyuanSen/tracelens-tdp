"""Private deployment. Only Caddy can reach the WSGI worker over a private Unix socket."""
import hmac
from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from urllib.parse import urlsplit

from .notify import checked_url
from .mcp_protocol import http as mcp_http
from .server import Application, FILES, RESPONSE_HEADERS, STATIC
from .storage import Storage
from .tdp import AppError, validate_url


class Team:
    def __init__(self, root, origin, tdp_url='', ai_url='', hooks=None, roster=None, allowed_tdps=(), cloud_allowed=False, review_admins=()):
        self.root = Path(root)
        self.origin = validate_url(origin, origin_only=True)
        self.host = urlsplit(self.origin).netloc
        self.managed = {'tdp_url': validate_url(tdp_url, origin_only=True) if tdp_url else '',
                        'ai_url': validate_url(ai_url) if ai_url else ''}
        if not isinstance(allowed_tdps,(tuple,list)):
            raise ValueError('TEAM_TDP_URLS must be a JSON list')
        self.allowed_tdps = [validate_url(url,origin_only=True) for url in allowed_tdps]
        self.cloud_allowed = cloud_allowed
        self.hooks = hooks or {}
        for channels in self.hooks.values():
            for channel, url in channels.items():
                checked_url(channel, url)
        self.roster = Path(roster) if roster else None
        self.review_admins={name.strip() for name in review_admins if name.strip()}
        self.stop_event = threading.Event()
        self.apps = {}
        self.lock = threading.Lock()

    def accounts(self):
        try:
            names = self.roster.read_text(encoding='utf-8').splitlines()
        except OSError:
            return set()
        return {name for name in names if re.fullmatch('[a-z][a-z0-9_-]{0,31}', name)}

    def workspace(self, account):
        with self.lock:
            if account not in self.apps:
                app = Application(Storage(self.root / account, managed=self.managed),
                                  hooks=self.hooks.get(account, {}), account=account, origin=self.origin,
                                  allowed_tdps=self.allowed_tdps,cloud_allowed=self.cloud_allowed,team=self)
                if self.roster:
                    app.watch.allowed = lambda: account in self.accounts()
                    app.watch.start()
                self.apps[account] = app
            return self.apps[account]

    def restore(self):
        for account in self.accounts():
            directory = self.root / account
            if not directory.is_symlink() and (directory / 'cases.sqlite3').is_file():
                try:
                    self.workspace(account)
                except (OSError, ValueError, RuntimeError, sqlite3.Error):
                    continue

    def start(self):
        def poll_roster():
            while not self.stop_event.is_set():
                self.restore()
                self.stop_event.wait(15)
        threading.Thread(target=poll_roster, daemon=True, name='account-roster').start()

    def stop(self):
        self.stop_event.set()
        for app in list(self.apps.values()):
            app.watch.stop()

    def dispatch(self, env):
        # Caddy overwrites this header after Basic Auth. Do not expose a TCP listener.
        account = env.get('HTTP_TRACELENSUSER', '')
        if not re.fullmatch('[a-z][a-z0-9_-]{0,31}', account):
            raise AppError('请使用有效的部署版账号。', 403)
        method = env['REQUEST_METHOD']
        if (env.get('HTTP_HOST') != self.host or env.get('HTTP_ORIGIN', self.origin) != self.origin or
                env.get('HTTP_SEC_FETCH_SITE') in ('cross-site', 'same-site') or
                (method == 'POST' and env.get('HTTP_ORIGIN') != self.origin)):
            raise AppError('请求来源与部署地址不符。', 403)
        if method not in ('GET', 'POST'):
            raise AppError('不支持此请求方法。', 405)
        path = env['PATH_INFO']
        if method == 'GET' and path in FILES:
            name, mime = FILES[path]
            return (STATIC / name).read_bytes(), mime
        if not path.startswith('/api/'):
            raise AppError('资源不存在。', 404)
        if self.roster and account not in self.accounts():
            raise AppError('当前账号不可用。', 403)
        app = self.workspace(account)
        if method == 'GET' and path == '/api/bootstrap':
            return {**app.get(path), 'account': account}, None
        if not hmac.compare_digest(env.get('HTTP_X_TRACELENS_TOKEN', ''), app.token):
            raise AppError('会话已过期，请刷新页面。', 403)
        if method == 'GET':
            return app.get(path), None
        if env.get('CONTENT_TYPE', '').split(';')[0] != 'application/json':
            raise AppError('请求必须是 JSON。', 415)
        length = int(env.get('CONTENT_LENGTH') or 0)
        if not 0 < length <= (1048576 if path in ('/api/intel/import','/api/telemetry/import','/api/exchange/import') else 65536):
            raise AppError('请求大小不合法。', 413)
        body = json.loads(env['wsgi.input'].read(length))
        if not isinstance(body, dict):
            raise AppError('请求必须是 JSON 对象。')
        return app.post(path, body), None

    def __call__(self, env, start_response):
        if env.get('PATH_INFO') == '/mcp':
            status, headers, payload = mcp_http(self, env)
            start_response('%d %s' % (status, HTTPStatus(status).phrase),
                           RESPONSE_HEADERS + headers + [('Content-Length', str(len(payload)))])
            return [payload]
        status, mime = 200, None
        try:
            data, mime = self.dispatch(env)
        except AppError as exc:
            status, data = exc.status, {'error': str(exc)}
        except (ValueError, UnicodeError):
            status, data = 400, {'error': '请求格式不正确。'}
        except Exception:
            status, data = 500, {'error': '服务异常，请联系管理员确认配置和存储权限。'}
        payload = data if mime else json.dumps(data, ensure_ascii=False).encode()
        headers = RESPONSE_HEADERS + [('Content-Type', mime or 'application/json; charset=utf-8'),
                                      ('Content-Length', str(len(payload)))]
        start_response('%d %s' % (status, HTTPStatus(status).phrase), headers)
        return [payload]


if __name__ == '__main__':
    from waitress import serve
    os.umask(0o077)
    port = int(os.environ.get('TEAM_PORT', '8443'))
    base = 'https://' + os.environ.get('TEAM_HOST', 'localhost') + ('' if port == 443 else ':' + str(port))
    team = Team('/data/accounts', base, os.environ.get('TEAM_TDP_URL', ''), os.environ.get('TEAM_AI_URL', ''),
                review_admins=os.environ.get('TEAM_REVIEW_ADMINS','').split(','),
                hooks=json.loads(os.environ.get('TEAM_WATCH_HOOKS') or '{}'), roster='/roster/active',
                allowed_tdps=json.loads(os.environ.get('TEAM_TDP_URLS') or '[]'),
                cloud_allowed=os.environ.get('TEAM_THREATBOOK_ENABLED') == '1')
    team.start()
    try:
        serve(team, unix_socket='/run/tracelens/http.sock', unix_socket_perms='600', threads=8,
              max_request_body_size=1048576, expose_tracebacks=False)
    finally:
        team.stop()
