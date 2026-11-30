import json
import logging
import re
import ssl
from datetime import date
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from fastapi import HTTPException

from config import Settings

logger = logging.getLogger("bsector")
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def desktop_request(settings: Settings, path: str, params: dict[str, str]) -> dict:
    host = f"[{settings.history_host}]" if ":" in settings.history_host else settings.history_host
    scheme = "https" if settings.history_https else "http"
    url = f"{scheme}://{host}:{settings.history_port}{path}?{urlencode(params)}"
    request = Request(url)
    handlers = [ProxyHandler({}), NoRedirect()]
    try:
        if settings.history_https:
            request.add_header("Authorization", f"Bearer {settings.history_token}")
            handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=settings.history_ca_file or None)))
        with build_opener(*handlers).open(request, timeout=10) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise HTTPException(status_code=502, detail="History response is too large.")
            result = json.loads(data)
    except HTTPError as exc:
        logger.warning("History service returned HTTP %s", exc.code)
        if exc.code == 404:
            raise HTTPException(status_code=404, detail="History data not found.") from exc
        if exc.code == 409:
            raise HTTPException(status_code=409, detail="The history service found multiple matching characters.") from exc
        raise HTTPException(status_code=503, detail="The history service could not process the request.") from exc
    except (URLError, TimeoutError, OSError) as exc:
        logger.warning("History service unavailable: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="History service unavailable. Start the desktop history server.") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("History service returned invalid JSON.")
        raise HTTPException(status_code=502, detail="The history service returned invalid data.") from exc
    if not isinstance(result, dict):
        raise HTTPException(status_code=502, detail="The history service returned invalid data.")
    return result


def item_history(settings: Settings, name: str, day: date) -> dict:
    result = desktop_request(settings, "/history/items", {"character": name, "date": day.isoformat()})
    logs = result.get("logs")
    serial = result.get("serial")
    if (type(serial) is not int or not 0 <= serial <= 2147483647 or result.get("character") != name
            or result.get("date") != day.isoformat() or not isinstance(logs, list)):
        raise HTTPException(status_code=502, detail="The history service returned invalid data.")
    pattern = re.compile(rf"Item/{day:%Y%m%d}/([0-9]{{1,255}})/{serial}_[0-9]{{6}}(?i:\.his)")
    for entry in logs:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            raise HTTPException(status_code=502, detail="The history service returned invalid data.")
        match = pattern.fullmatch(entry["file"])
        if not match or int(match.group(1)) > 23:
            raise HTTPException(status_code=502, detail="The history service returned invalid data.")
    return {"character": name, "date": day.isoformat(), "logs": [{"file": entry["file"]} for entry in logs]}


def item_history_file(settings: Settings, name: str, day: date, file: str) -> dict:
    listing = item_history(settings, name, day)
    if file not in {entry["file"] for entry in listing["logs"]}:
        raise HTTPException(status_code=404, detail="History file not found.")
    result = desktop_request(settings, "/history/items/file", {"file": file})
    if result.get("file") != file or not isinstance(result.get("content"), str):
        raise HTTPException(status_code=502, detail="The history service returned invalid data.")
    return {"file": file, "content": result["content"]}
