from .common import *  # noqa: F401,F403
from . import state




def _load_oui_cache():
    if state._oui_cache_loaded:
        return
    state._oui_cache_loaded = True
    if os.path.exists(_OUI_CACHE_PATH):
        try:
            with open(_OUI_CACHE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    state._oui_cache = {str(k): str(v) for k, v in data.items()}
        except Exception:
            state._oui_cache = {}




def _save_oui_cache():
    try:
        with open(_OUI_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(state._oui_cache, f, indent=0)
    except Exception:
        pass




def _fetch_vendor_ieee(oui: str) -> str:
    if not REQUESTS_OK:
        return "Unknown"
    url = f"https://www.macvendorlookup.com/api/v2/{oui.replace(':', '-')}"
    try:
        resp = _requests.get(url, timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if data:
                return data[0].get("company", "Unknown") or "Unknown"
    except Exception:
        pass
    try:
        url2 = f"https://api.macvendors.com/{oui}"
        resp2 = _requests.get(url2, timeout=5)
        if resp2.status_code == 200:
            return resp2.text.strip() or "Unknown"
    except Exception:
        pass
    return "Unknown"




def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    _load_oui_cache()
    parts = re.split(r"[:\-]", mac.upper())
    if len(parts) < 3:
        return "Unknown"
    oui = ":".join(parts[:3])
    if oui in _OUI_BUILTIN:
        return _OUI_BUILTIN[oui]
    if oui in state._oui_cache:
        return state._oui_cache[oui]
    vendor = _fetch_vendor_ieee(oui)
    state._oui_cache[oui] = vendor
    _save_oui_cache()
    return vendor
