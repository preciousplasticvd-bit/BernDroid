"""Lancement de `berndroid web` : 127.0.0.1 uniquement, jeton de lancement aléatoire dans l'URL."""

from __future__ import annotations

import secrets
import sys

from ..audit import AuditLog

HOST = "127.0.0.1"           # jamais 0.0.0.0 : décision D5 (Q5)
DEFAULT_PORT = 8420


def serve(port: int = DEFAULT_PORT) -> int:
    try:
        import uvicorn
    except ImportError:
        print("Dépendances web absentes : .venv/bin/pip install -e '.[web]'", file=sys.stderr)
        return 1
    from .app import create_app
    from .auth import WebAuth

    if not 1024 <= port <= 65535:
        print("port : 1024 à 65535", file=sys.stderr)
        return 2
    audit = AuditLog()
    auth = WebAuth(audit=audit)
    if not auth.configured():
        print("Mot de passe web non configuré : lance d'abord « berndroid web setup ».", file=sys.stderr)
        return 2
    token = secrets.token_urlsafe(24)
    app = create_app(token, port, auth=auth, audit=audit)
    audit.append("web_start", {"host": HOST, "port": port})
    print(f"BernDroid web : ouvre http://{HOST}:{port}/?t={token}\n"
          "(adresse valable jusqu'à l'arrêt du serveur ; Ctrl+C pour arrêter)", flush=True)
    try:
        uvicorn.run(app, host=HOST, port=port, log_level="warning", access_log=False,
                    server_header=False, proxy_headers=False)
    finally:
        audit.append("web_stop", {"port": port})
    return 0
