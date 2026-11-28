"""
Forensics service — save, retrieve, delete, and export scan logs.
"""

import os
import json
import uuid
import time
from typing import Dict, List, Optional
from app.config import get_settings

_CACHE: Optional[List[Dict]] = None
_CACHE_TIME: float = 0
_CACHE_TTL: float = 5.0  # seconds


def get_log_dir() -> str:
    """
    Resolve the forensics log directory from settings (FORENSICS_LOG_DIR in .env).
    Always resolved relative to the Backend/ folder (where .env lives), NOT
    relative to the current working directory — so it gives the same path
    no matter where uvicorn was launched from.
    """
    settings = get_settings()
    configured = settings.FORENSICS_LOG_DIR or "./forensics_logs"

    if os.path.isabs(configured):
        log_dir = configured
    else:
        # Backend/ root = 3 levels up from this file (app/services/forensics.py)
        backend_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        log_dir = os.path.abspath(os.path.join(backend_root, configured))

    os.makedirs(log_dir, exist_ok=True)
    return log_dir


def _invalidate_cache() -> None:
    global _CACHE
    _CACHE = None


def save_forensic_log(result: dict, user_id: Optional[str] = None, user_email: Optional[str] = None) -> str:
    """Persist a scan result as a JSON log file. Returns the log_id."""
    log_id = result.get("scan_id") or str(uuid.uuid4())
    log_dir = get_log_dir()
    path = os.path.join(log_dir, f"{log_id}.json")

    # Associate log with the logged-in user
    if user_id and "user_id" not in result:
        result["user_id"] = user_id
    if user_email and "user_email" not in result:
        result["user_email"] = user_email

    # Normalise sender field — always store as sender_email
    if "sender" in result and "sender_email" not in result:
        result["sender_email"] = result["sender"]

    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, default=str)

    _invalidate_cache()
    return log_id


from datetime import datetime, timezone


def _parse_timestamp(dt_val) -> Optional[float]:
    """Parse ISO or SQL timestamp string into epoch float timestamp."""
    if not dt_val:
        return None
    if isinstance(dt_val, (int, float)):
        return float(dt_val)
    if isinstance(dt_val, str):
        try:
            clean = dt_val.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean)
            return dt.timestamp()
        except Exception:
            try:
                dt = datetime.strptime(dt_val[:19], "%Y-%m-%d %H:%M:%S")
                return dt.replace(tzinfo=timezone.utc).timestamp()
            except Exception:
                return None
    return None


def get_timeframe_cutoff(timeframe: Optional[str]) -> Optional[float]:
    """Return unix timestamp cutoff for standard timeframes (24h, 7d, 30d)."""
    if not timeframe or not isinstance(timeframe, str):
        return None
    tf = timeframe.lower().strip()
    if tf in ("all", "all_time", "alltime"):
        return None
    now_ts = time.time()
    if tf == "24h":
        return now_ts - 24 * 3600
    elif tf == "7d":
        return now_ts - 7 * 86400
    elif tf == "30d":
        return now_ts - 30 * 86400
    return None


def get_all_logs(
    user_id: Optional[str] = None, 
    user_email: Optional[str] = None,
    timeframe: Optional[str] = None,
    allow_all: bool = False
) -> List[Dict]:
    """
    Return logs sorted newest-first with strict per-account sandboxing and timeframe filtering.
    - If allow_all is True (e.g. admin with scans:read_all), returns all logs on disk.
    - If user_id or user_email is provided, returns ONLY logs owned by that account.
    - If user_id and user_email are None and allow_all is False (guest account), returns EMPTY list.
    """
    global _CACHE, _CACHE_TIME
    now = time.time()
    if _CACHE is not None and (now - _CACHE_TIME) < _CACHE_TTL:
        raw_logs = _CACHE
    else:
        log_dir = get_log_dir()
        raw_logs = []
        for fname in os.listdir(log_dir):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(log_dir, fname)
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if "log_id" not in data:
                        data["log_id"] = data.get("scan_id", fname.replace(".json", ""))
                    if "sender_email" not in data:
                        data["sender_email"] = data.get("sender", "")
                    raw_logs.append(data)
            except (json.JSONDecodeError, OSError):
                continue

        raw_logs.sort(key=lambda x: x.get("scanned_at", ""), reverse=True)
        _CACHE = raw_logs
        _CACHE_TIME = now

    # Enforce strict account isolation
    if allow_all:
        filtered = list(raw_logs)
    elif user_id or user_email:
        u_email_clean = user_email.strip().lower() if user_email else None
        u_id_clean = str(user_id).strip() if user_id else None
        user_matched = []
        for log in raw_logs:
            l_uid = str(log.get("user_id") or "").strip()
            l_email = str(log.get("user_email") or "").strip().lower()
            
            matches = False
            if u_id_clean and l_uid == u_id_clean:
                matches = True
            elif u_email_clean and (l_email == u_email_clean or l_uid.lower() == u_email_clean):
                matches = True
            
            if matches:
                user_matched.append(log)
        filtered = user_matched
    else:
        # Guest account (no credentials): NEVER leak any account scans
        return []

    # Apply timeframe filter if requested
    cutoff = get_timeframe_cutoff(timeframe)
    if cutoff is not None:
        timed_logs = []
        for log in filtered:
            ts = _parse_timestamp(log.get("scanned_at"))
            if ts is not None and ts >= cutoff:
                timed_logs.append(log)
        filtered = timed_logs

    return filtered


def get_log_by_id(
    log_id: str, 
    user_id: Optional[str] = None, 
    user_email: Optional[str] = None,
    allow_all: bool = False
) -> Optional[Dict]:
    """
    Fetch a single log by ID with strict ownership verification.
    """
    log_dir = get_log_dir()
    path = os.path.join(log_dir, f"{log_id}.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if "log_id" not in data:
                data["log_id"] = log_id
            if "sender_email" not in data:
                data["sender_email"] = data.get("sender", "")
            
            # Enforce user ownership check unless allow_all is True
            if not allow_all:
                if not user_id and not user_email:
                    return None
                u_email_clean = user_email.strip().lower() if user_email else None
                u_id_clean = str(user_id).strip() if user_id else None
                l_uid = str(data.get("user_id") or "").strip()
                l_email = str(data.get("user_email") or "").strip().lower()
                
                matches = False
                if u_id_clean and l_uid == u_id_clean:
                    matches = True
                elif u_email_clean and (l_email == u_email_clean or l_uid.lower() == u_email_clean):
                    matches = True
                
                if not matches:
                    return None
            return data
    except (json.JSONDecodeError, OSError):
        return None


def delete_log_by_id(
    log_id: str, 
    user_id: Optional[str] = None, 
    user_email: Optional[str] = None,
    allow_all: bool = False
) -> bool:
    """
    Delete a log by ID after verifying user ownership.
    """
    log = get_log_by_id(log_id, user_id=user_id, user_email=user_email, allow_all=allow_all)
    if not log:
        return False
    log_dir = get_log_dir()
    path = os.path.join(log_dir, f"{log_id}.json")
    if os.path.exists(path):
        os.remove(path)
        _invalidate_cache()
        return True
    return False


def get_stats(
    user_id: Optional[str] = None, 
    user_email: Optional[str] = None,
    timeframe: Optional[str] = None,
    allow_all: bool = False
) -> Dict:
    """
    Return aggregate statistics strictly sandboxed to the user and optional timeframe.
    """
    logs = get_all_logs(user_id=user_id, user_email=user_email, timeframe=timeframe, allow_all=allow_all)
    total = len(logs)

    by_risk: Dict[str, int] = {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0, "unknown": 0
    }
    threat_types: Dict[str, int] = {}
    total_attachments = 0
    total_urls = 0
    total_score = 0

    for log in logs:
        level = log.get("risk_level", "unknown").lower()
        by_risk[level] = by_risk.get(level, 0) + 1

        if level in ("critical", "high", "medium", "low"):
            for threat in log.get("threat_types", []):
                if threat and threat.lower() not in ("clean", "unknown"):
                    threat_types[threat] = threat_types.get(threat, 0) + 1

        total_attachments += len(log.get("attachments", []))
        total_urls += len(log.get("urls", []))
        total_score += log.get("risk_score", 0)

    return {
        "total": total,
        "by_risk_level": by_risk,
        "critical": by_risk["critical"],
        "high": by_risk["high"],
        "medium": by_risk["medium"],
        "low": by_risk["low"],
        "clean": by_risk["clean"],
        "avg_risk_score": round(total_score / total, 1) if total else 0,
        "total_attachments": total_attachments,
        "total_urls": total_urls,
        "threat_types": threat_types,
    }

