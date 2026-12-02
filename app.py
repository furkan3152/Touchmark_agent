"""Vercel public Studio entrypoint. Persistent operator service uses backend.app.api.

Serverless deployments expose only the stateless Studio. Operator records and
monitoring must run on a durable single-worker service, never ephemeral /tmp.
"""
import os

os.environ["STATELESS_STUDIO"] = "true"
os.environ.setdefault("DATA_DIR", "/tmp/touchmark-studio")
os.environ.setdefault("EVENT_DATABASE", "/tmp/touchmark-studio/events.db")
os.environ.setdefault("DATABASE_URL", "sqlite:////tmp/touchmark-studio/unused.db")

from backend.app.api import app  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402


@app.middleware("http")
async def public_surface_only(request, call_next):
    path = request.url.path
    allowed = (path in {"/", "/studio", "/guide", "/guide/tmark", "/api/v1/health"}
               or path.startswith(("/ui/", "/media/", "/schemas/", "/mascot/"))
               # The assay book: every audit stamped on Stellar testnet (backend/app/services/assay_book.py).
               or path in {"/book", "/docs"} or path.startswith(("/report/", "/api/v1/assay/"))
               or path in {"/api/v1/tmark/check", "/api/v1/tmark/template", "/api/v1/ops/allowance-check"}
               or path in {"/api/v1/demo/config", "/api/v1/demo/audit", "/api/v1/demo/credential", "/api/v1/demo/compare",
                           "/api/v1/demo/credential/prepare", "/api/v1/demo/audit/continue", "/api/v1/demo/operator",
                           "/api/v1/demo/audit/cancel", "/api/v1/ops/job-check"}
               or path == '/api/v1/studio/orders' or path.startswith('/api/v1/studio/orders/')
               or path in {"/api/v1/studio/review", "/api/v1/studio/identify", "/api/v1/studio/import",
                           "/api/v1/studio/discover", "/api/v1/studio/runtime", "/api/v1/studio/capabilities", "/api/v1/studio/policy",
                           "/api/v1/studio/stellar/inspect-auth", '/api/v1/studio/catalog',
                           '/api/v1/studio/plan', '/api/v1/studio/audit', '/api/v1/studio/delivery',
                           '/api/v1/studio/delivery/pilot', '/api/v1/studio/capsule/import', '/api/v1/studio/capsule/export',
                           '/.well-known/stellar.toml', '/api/v1/studio/ai/check',
                           '/api/v1/studio/checkout', '/api/v1/studio/checkout/prepare'})
    # The operator console (frontend/index.html and its app.js) belongs to a persistent operator
    # deployment (/operator there); its API is not public, so neither is the page.
    if path in {"/ui/", "/ui/index.html", "/ui/app.js", "/ui/styles.css", "/ui/tokens.css"}:
        allowed = False
    if not allowed:
        return JSONResponse({"detail": "This deployment exposes the public audit Studio only."}, status_code=404)
    if os.environ.get('VERCEL') == '1':
        from vercel.headers import HeadersContext
        with HeadersContext(dict(request.headers)).use():
            return await call_next(request)
    return await call_next(request)
