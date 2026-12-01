from typing import Any
import httpx
from ..config import settings


async def lookup_hash_vt(sha256: str, user_consent: bool) -> tuple[str, dict[str, Any]]:
    if not user_consent:
        return "NOT_REQUESTED", {}
    if not settings.vt_api_key.strip():
        return "UNCONFIGURED", {"note": "VT_API_KEY is not configured on the server."}

    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": settings.vt_api_key.strip()}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url, headers=headers)
        if resp.status_code == 404:
            return "NOT_FOUND", {"note": "Hash not found in VirusTotal."}
        if resp.status_code != 200:
            return "ERROR", {"status_code": resp.status_code}
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return "COMPLETED", {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "meaningful_name": data.get("meaningful_name"),
        }
    except Exception as exc:
        return "ERROR", {"note": str(exc)}
