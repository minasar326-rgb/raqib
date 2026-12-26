"""الفحص النشط بمحرك Nuclei — بيشتغل بس بعد إثبات ملكية الدومين."""
import asyncio, json, os, shutil, stat, subprocess
from pathlib import Path

from .models import Finding

BIN_DIR = Path(os.environ.get("RAQIB_HOME", str(Path(__file__).resolve().parent.parent))) / "bin"
NUCLEI = BIN_DIR / "nuclei"
RELEASE_API = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"


async def ensure_nuclei(progress=None):
    """بينزّل محرك Nuclei من GitHub Releases لو مش موجود."""
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    if NUCLEI.exists():
        return str(NUCLEI)
    if progress:
        await progress("تنزيل محرك Nuclei")
    proc = await asyncio.create_subprocess_shell(
        f"cd {BIN_DIR} && curl -sL $(curl -s {RELEASE_API} | "
        f"grep -o 'https://[^\"]*linux_amd64.zip' | head -1) -o nuclei.zip && "
        f"unzip -o -q nuclei.zip nuclei && rm -f nuclei.zip && chmod +x nuclei",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    await proc.communicate()
    return str(NUCLEI) if NUCLEI.exists() else None


async def run_nuclei(url, progress=None, timeout_s=240):
    """تشغيل محدود وآمن: معدل منخفض، بدون تفاعل، بدون هجمات تدميرية."""
    binary = await ensure_nuclei(progress)
    if not binary:
        return [], "تعذّر تنزيل محرك Nuclei"
    if progress:
        await progress("تحديث تيمبليتس Nuclei")
    upd = await asyncio.create_subprocess_exec(binary, "-update-templates", "-silent",
                                               stdout=asyncio.subprocess.DEVNULL,
                                               stderr=asyncio.subprocess.DEVNULL)
    try:
        await asyncio.wait_for(upd.wait(), timeout=180)
    except Exception:
        pass
    if progress:
        await progress("الفحص النشط (Nuclei)")
    args = [binary, "-u", url, "-jsonl", "-silent", "-no-color",
            "-severity", "critical,high,medium",
            "-tags", "cve,exposure,misconfig,default-login,takeover",
            "-rate-limit", "20", "-bulk-size", "10", "-concurrency", "5",
            "-timeout", "8", "-retries", "0", "-no-interactsh",
            "-stats-json", "-duc"]
    try:
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return [], "الفحص النشط خد وقت أطول من المسموح واتوقف"
    findings = []
    for line in (out or b"").decode("utf-8", "ignore").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        info = item.get("info", {}) or {}
        sev = (info.get("severity") or "medium").lower()
        cve = None
        cls = info.get("classification") or {}
        if cls.get("cve-id"):
            cid = cls["cve-id"]
            cve = cid[0] if isinstance(cid, list) else cid
        elif item.get("template-id", "").upper().startswith("CVE-"):
            cve = item["template-id"].upper()
        findings.append(Finding(
            id="nuclei-" + (item.get("template-id") or "unknown"),
            title=info.get("name") or item.get("template-id") or "ثغرة",
            severity=sev if sev in ("critical", "high", "medium", "low", "info") else "medium",
            category="active",
            description=info.get("description") or "",
            evidence=f"{item.get('matched-at', '')} :: {str(item.get('extracted-results', ''))[:200]}",
            impact=info.get("impact") or "",
            exploit="التيمبليت اللي طابق الثغرة بيوصف طريقة الاستغلال (راجع المرجع).",
            fix=info.get("remediation") or "طبّق التحديث/الإعداد الموصى به من المصدر الرسمي.",
            refs=info.get("reference") or [],
            cve=cve,
            template=item.get("template-id"),
        ))
    return findings, None
