"""Loopback-only HTTP with same-origin, Host and token protected mutations."""
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import secrets
from urllib.parse import unquote, urlsplit

from p52.store import Store
from ..service import Health, authorised_roots

STATIC = Path(__file__).resolve().parents[1] / 'static'
STATIC_ASSETS = frozenset({
    'index.html', 'app.js', 'style.css', 'coreui.min.css',
    'ui/api.js', 'ui/dependencies.js', 'ui/diagrams.js', 'ui/dom.js',
    'ui/history.js', 'ui/investigation.js', 'ui/projects.js',
    'ui/verification.js', 'ui/work-queue.js', 'ui/workspace.js',
    'ui/views/architect.js', 'ui/views/assessment.js', 'ui/views/assurance.js',
    'ui/views/consumer.js', 'ui/views/developer-review.js', 'ui/views/developer.js', 'ui/views/evidence.js',
    'ui/views/owner.js',
})
MAX_QUEUE_BODY = 4 * 1024**2


class Application:
    def __init__(self, home, roots, mermaid=None, trusted_tests=(), *, ai_advice_enabled=False, integrated=True, python_wheelhouse=None):
        roots = authorised_roots(home, roots)
        self.store = Store(home)
        fd = os.open(self.store.home/'.server-lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
        self.server_lock = os.fdopen(fd,'w')
        try:
            fcntl.flock(self.server_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.health = Health(self.store, roots, trusted_tests, ai_advice_enabled=ai_advice_enabled, integrated=integrated,
                                 python_wheelhouse=python_wheelhouse)
        except Exception:
            self.server_lock.close()
            raise
        self.token = secrets.token_urlsafe(32)
        self.mermaid = mermaid

    def close(self):
        self.health.commits.close()
        self.server_lock.close()


def serve(app,port=8052,host='127.0.0.1'):
    if host!='127.0.0.1':raise ValueError('P5.2 can only bind to 127.0.0.1.')
    class Handler(BaseHTTPRequestHandler):
        server_version='P52/1.0'
        def log_message(self,*args):pass

        def headers_safe(self):
            return self.headers.get('Host') in (f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}')

        def send(self,status,data,kind='application/json',attachment=None):
            if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False,allow_nan=False).encode()
            self.send_response(status)
            self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(data)))
            self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',
                             "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                             "form-action 'self'; frame-ancestors 'none'; frame-src https://osv.dev/vulnerability/")
            self.send_header('Cross-Origin-Resource-Policy','same-origin')
            if attachment:self.send_header('Content-Disposition',f'attachment; filename="{attachment}"')
            self.end_headers()
            try:self.wfile.write(data)
            except (BrokenPipeError,ConnectionResetError):pass

        def request_path(self):
            raw=urlsplit(self.path)
            if raw.scheme or raw.netloc:raise ValueError('Invalid local request path.')
            path=unquote(raw.path)
            if '\x00' in path or '\\' in path or any(p in ('.','..') for p in path.split('/')):
                raise ValueError('Invalid path.')
            return path

        def do_GET(self):
            if not self.headers_safe():return self.send(403,{'error':'Invalid localhost Host.'})
            try:
                path=self.request_path()
                if path=='/api/projects':return self.send(200, app.health.choices())
                if path.startswith('/api/health/'):
                    parts=path.strip('/').split('/')
                    if len(parts)==3:return self.send(200,app.health.get(parts[2]))
                    if len(parts)==4 and parts[3]=='source-state':
                        return self.send(200,app.health.source_state(parts[2]))
                    if len(parts)==4 and parts[3]=='consumer-runs':
                        return self.send(200,app.health.consumer_runs(parts[2]))
                    if len(parts)==4 and parts[3]=='commits':
                        return self.send(200,app.health.commits.status(parts[2]))
                    if len(parts)==4 and parts[3]=='evidence':
                        return self.send(200,app.health.engineering_evidence(parts[2]),attachment='engineering-evidence.json')
                    if len(parts)==5 and parts[3]=='independent-artifact':
                        data, name = app.health.independent_artifact(parts[2], parts[4])
                        return self.send(200, data, 'application/octet-stream', attachment=name)
                    if len(parts)==4 and parts[3]=='patch':
                        return self.send(200,app.health.patch(parts[2]),'text/x-diff','isolated-change.diff')
                    return self.send(404,{'error':'Unknown assessment.'})
                if path=='/static/mermaid.js' and app.mermaid:
                    return self.send(200,app.mermaid.read_bytes(),'application/javascript')
                if path=='/api/session':return self.send(200,{'token':app.token})
                name='index.html' if path=='/' else path.removeprefix('/static/') if path.startswith('/static/') else ''
                if name not in STATIC_ASSETS:
                    return self.send(404,{'error':'Not found.'})
                file=STATIC/name
                kind='application/javascript' if file.suffix=='.js' else mimetypes.guess_type(name)[0]
                return self.send(200,file.read_bytes(),kind or 'application/octet-stream')
            except (ValueError,OSError,KeyError,TypeError) as exc:self.send(400,{'error':str(exc)})
            except Exception:self.send(500,{'error':'Could not render this case. Its journal is retained.'})

        def do_POST(self):
            if not self.headers_safe():return self.send(403,{'error':'Invalid localhost Host.'})
            origin=self.headers.get('Origin');expected='http://'+self.headers.get('Host','')
            if origin!=expected or not secrets.compare_digest(self.headers.get('X-P52-Token',''),app.token):
                return self.send(403,{'error':'This action requires the local session token and matching Origin.'})
            try:
                path=self.request_path()
                if self.headers.get('Transfer-Encoding'):raise ValueError('Chunked request bodies are unsupported.')
                if self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError('Use application/json.')
                length=int(self.headers.get('Content-Length','0'))
                parts=path.strip('/').split('/')
                limit = MAX_QUEUE_BODY if len(parts)==4 and parts[:2]==['api','health'] and parts[3]=='queue-work' else 24000
                if len(parts)==4 and parts[:2]==['api','health'] and parts[3]=='consumer-evidence':
                    limit = 40_000
                if not 1<=length<=limit:raise ValueError(f'Request body must be 1 to {limit} bytes.')
                data=json.loads(self.rfile.read(length))
                if not isinstance(data,dict):raise ValueError('Provide a JSON object.')
                if path=='/api/health':
                    return self.send(201,app.health.create(data))
                if len(parts)==4 and parts[:2]==['api','health'] and parts[3] in (
                    'answer','approve','recheck','import-receipts','run-native','run-local','run-task',
                    'rescan','map-dependency-scope','check-dependency-upgrade','queue-work',
                    'start-design-review','approve-design','amend-request','save-python-acceptance','record-task-decision','follow-commits',
                    'prepare-g3','run-g3','assurance-decision','consumer-evidence','consumer-outcome'):
                    return self.send(200,app.health.action(parts[2],parts[3],data))
                return self.send(404,{'error':'Unknown action.'})
            except (ValueError,OSError,KeyError,TypeError) as exc:self.send(400,{'error':str(exc)})
            except Exception:self.send(500,{'error':'Action could not complete. The saved journal remains available.'})
    server=ThreadingHTTPServer((host,port),Handler);server.daemon_threads=True
    app.health.commits.start()
    return server
