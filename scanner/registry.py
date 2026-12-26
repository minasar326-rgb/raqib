"""سجل الإضافات (Plugins).

أي ملف .py جوه scanner/plugins/ بيتحمّل تلقائيًا، ولو فيه دالة اسمها check(ctx)
بتتنفّذ ضمن الفحص السلبي. كده أي حد يقدر يضيف فحص جديد من غير ما يلمس الكود الأساسي.

شكل الإضافة:

    from ..models import Finding

    async def check(ctx):
        r = await ctx.get(ctx.base + "/robots.txt")
        if r and r.status_code == 200:
            ctx.add(Finding(id="robots", title="...", severity="low", category="custom",
                            description="...", evidence="...", fix="..."))
"""
import importlib
import pkgutil

PLUGINS = []
_loaded = False


def load_plugins():
    global _loaded
    if _loaded:
        return PLUGINS
    from . import plugins as pkg
    for mod in pkgutil.iter_modules(pkg.__path__):
        if mod.name.startswith("_"):
            continue
        m = importlib.import_module(f"{pkg.__name__}.{mod.name}")
        fn = getattr(m, "check", None)
        if callable(fn):
            PLUGINS.append((mod.name, fn))
    _loaded = True
    return PLUGINS


class Ctx:
    """اللي بيتسلّم لكل إضافة: العميل، الهدف، ودالة add."""
    def __init__(self, client, base, host, url, resp, findings):
        self.client = client
        self.base = base
        self.host = host
        self.url = url
        self.resp = resp
        self.findings = findings

    def add(self, finding):
        self.findings.append(finding)

    async def get(self, url, **kw):
        try:
            return await self.client.get(url, follow_redirects=True, timeout=12, **kw)
        except Exception:
            return None


async def run_plugins(ctx, progress=None):
    for name, fn in load_plugins():
        try:
            if progress:
                await progress(f"إضافة: {name}")
            await fn(ctx)
        except Exception as e:
            ctx.add_error(name, str(e)[:200]) if hasattr(ctx, "add_error") else None
