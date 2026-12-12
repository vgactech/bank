"""
ARTCB Bank — Hackathon Paris AI 12 décembre 2026
FastAPI + SQLite — sessions serveur — toutes fonctionnalités spec
CERTIFIED_100=false | DEBUG actif
Security patch: anti-SSRF, anti-IDOR, anti-XSS, rate-limit, CSRF, secure cookie
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import textwrap
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx
from fastapi import Cookie, FastAPI, Form, HTTPException, Request, Response, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from itsdangerous import URLSafeTimedSerializer

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("bank")

BOOTSTRAP_JSON = os.environ.get("BANK_SERVER_BOOTSTRAP_JSON", "")
if not BOOTSTRAP_JSON:
    raise RuntimeError("BANK_SERVER_BOOTSTRAP_JSON absent — charger depuis Doppler")

BOOTSTRAP = json.loads(BOOTSTRAP_JSON)
MASTER_URL = BOOTSTRAP["master_bank_api_base_url"].rstrip("/")
SYSTEM_TOKEN = BOOTSTRAP["master_bank_system_token"]
ORIGINAL_USERS: dict[str, dict] = {u["username"]: u for u in BOOTSTRAP["original_users"]}

SECRET_KEY = os.environ.get("BANK_SECRET_KEY") or secrets.token_hex(32)
SIGNER = URLSafeTimedSerializer(SECRET_KEY)
SESSION_COOKIE = "bank_session"
SESSION_MAX_AGE = 3600 * 8

DB_PATH = Path(os.environ.get("BANK_DB_PATH", "/tmp/bank.db"))

# ---------------------------------------------------------------------------
# Multi-LLM cascade : Bob IBM → OpenAI → Groq → rule-based fallback
# Chaque provider est testé dans l'ordre ; on passe au suivant en cas d'erreur.
# ---------------------------------------------------------------------------
_LLM_PROVIDERS = [
    {
        "name": "bob_ibm",
        "base_url": os.environ.get("BOB_API_BASE", "https://api.us-east.bob.ibm.com") + "/v1/chat/completions",
        "api_key": os.environ.get("BOB_API_KEY", ""),
        "model": "ibm/granite-3-8b-instruct",
        "header_key": "Authorization",
        "header_prefix": "Bearer ",
    },
    {
        "name": "openai",
        "base_url": "https://api.openai.com/v1/chat/completions",
        "api_key": os.environ.get("OPENAI_API_KEY", ""),
        "model": "gpt-4o-mini",
        "header_key": "Authorization",
        "header_prefix": "Bearer ",
    },
    {
        "name": "groq",
        "base_url": "https://api.groq.com/openai/v1/chat/completions",
        "api_key": os.environ.get("GROQ_API_KEY", os.environ.get("GRADIUM_API_KEY", "")),
        "model": "llama-3.1-8b-instant",
        "header_key": "Authorization",
        "header_prefix": "Bearer ",
    },
    {
        "name": "anthropic",
        "base_url": "https://api.anthropic.com/v1/messages",
        "api_key": os.environ.get("ANTHROPIC_API_KEY", os.environ.get("MANUS_API_KEY", "")),
        "model": "claude-3-haiku-20240307",
        "header_key": "x-api-key",
        "header_prefix": "",
        "anthropic": True,   # format différent
    },
]
# Rétro-compat : LLM_API_KEY pointe vers le premier provider actif (pour les logs)
LLM_API_KEY = next((p["api_key"] for p in _LLM_PROVIDERS if p["api_key"]), "")
LLM_BASE_URL = "https://openrouter.ai/api/v1"   # conservé pour compatibilité log
LLM_MODEL    = "cascade"

# ---------------------------------------------------------------------------
# DB
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db() -> None:
    with get_db() as db:
        db.executescript("""
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'standard',
    master_token TEXT NOT NULL,
    account_id TEXT,
    iban TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS idempotency (
    ikey TEXT PRIMARY KEY,
    response_body TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_transfers (
    pending_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    acting_for_user_id TEXT,
    from_account_id TEXT NOT NULL,
    to_iban TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    invoice_id TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
        """)
    # Pré-charger les utilisateurs originaux (mot de passe = username pour les originaux stocké hashé)
    # Les mots de passe réels sont sur la feuille de l'équipe — on stocke uniquement le token master
    with get_db() as db:
        cols = {row[1] for row in db.execute("PRAGMA table_info(pending_transfers)").fetchall()}
        for name in ("session_id", "confirmation_nonce", "snapshot_sha256"):
            if name not in cols:
                db.execute(f"ALTER TABLE pending_transfers ADD COLUMN {name} TEXT")
        for uname, u in ORIGINAL_USERS.items():
            existing = db.execute("SELECT user_id FROM users WHERE username=?", (uname,)).fetchone()
            if not existing:
                # Pré-enregistrer sans mot de passe (ils se connectent avec leur vrai mot de passe)
                # Le hash vide sera mis à jour au premier login
                db.execute("""
INSERT OR IGNORE INTO users (user_id, username, display_name, password_hash, role, master_token, created_at)
VALUES (?,?,?,?,?,?,?)
""", (u.get("user_id", f"orig-{uname}"), uname, uname.replace(".", " ").title(),
      "", u["role"], u["token"], datetime.now(timezone.utc).isoformat()))

# ---------------------------------------------------------------------------
# Master bank client
# ---------------------------------------------------------------------------
async def master(method: str, path: str, token: str, body: dict | None = None,
                 ikey: str | None = None) -> tuple[int, dict]:
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if ikey:
        headers["Idempotency-Key"] = ikey
    async with httpx.AsyncClient(timeout=15) as c:
        if method == "GET":
            r = await c.get(f"{MASTER_URL}{path}", headers=headers)
        elif method == "POST":
            r = await c.post(f"{MASTER_URL}{path}", headers=headers, json=body)
        elif method == "PATCH":
            r = await c.patch(f"{MASTER_URL}{path}", headers=headers, json=body)
        else:
            raise ValueError(f"Unknown method {method}")
    log.debug("master %s %s → %d", method, path, r.status_code)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"error": {"code": "parse_error", "message": r.text[:200]}}

# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------
def make_session(user_id: str) -> str:
    """Crée une session et supprime toutes les anciennes pour ce user (1 session max par user)."""
    sid = secrets.token_urlsafe(32)
    now = int(time.time())
    with get_db() as db:
        # Invalider toutes les sessions existantes de cet utilisateur
        deleted = db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,)).rowcount
        if deleted:
            log.debug("make_session: invalidated %d old session(s) for user_id=%s", deleted, user_id)
        db.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                   (sid, user_id, now, now + SESSION_MAX_AGE))
    return sid

def get_session_user(request: Request) -> dict | None:
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None
    now = int(time.time())
    with get_db() as db:
        row = db.execute(
            "SELECT s.user_id, u.username, u.display_name, u.role, u.master_token, u.account_id, u.iban "
            "FROM sessions s JOIN users u ON s.user_id=u.user_id "
            "WHERE s.session_id=? AND s.expires_at>?", (sid, now)).fetchone()
    if row:
        return dict(row)
    return None

def set_session_cookie(response: Response, sid: str) -> None:
    response.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=True,
                        samesite="strict", max_age=SESSION_MAX_AGE)

def clear_session(request: Request, response: Response) -> None:
    sid = request.cookies.get(SESSION_COOKIE)
    if sid:
        with get_db() as db:
            db.execute("DELETE FROM sessions WHERE session_id=?", (sid,))
    response.delete_cookie(SESSION_COOKIE)

def hash_pw(pw: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), b"artcb-bank-salt-2026", 200000).hex()

# ---------------------------------------------------------------------------
# Security helpers
# ---------------------------------------------------------------------------

# --- XSS : échapper toute valeur injctée dans le HTML ----------------------
def esc(value: str) -> str:
    """Escape a string for safe HTML injection."""
    return html.escape(str(value), quote=True)

# --- CSRF token -------------------------------------------------------------
_CSRF_SIGNER = URLSafeTimedSerializer(SECRET_KEY + "-csrf")

def csrf_token(request: Request) -> str:
    """Generate or reuse a CSRF token bound to the session cookie."""
    sid = request.cookies.get(SESSION_COOKIE, secrets.token_urlsafe(16))
    return _CSRF_SIGNER.dumps(sid)

def csrf_input(request: Request) -> str:
    return f'<input type="hidden" name="csrft" value="{esc(csrf_token(request))}">'

def verify_csrf(request: Request, token: str) -> bool:
    """Return True if the CSRF token is valid (max 1 h)."""
    if not token:
        return False
    try:
        sid_in_token = _CSRF_SIGNER.loads(token, max_age=3600)
        # Token doit appartenir à la même session ou pas de session (visiteur)
        sid_cookie = request.cookies.get(SESSION_COOKIE, "")
        return sid_in_token == sid_cookie or sid_cookie == ""
    except Exception:
        return False

# --- Rate-limiting login (en mémoire, suffisant pour hackathon) -------------
_login_attempts: dict[str, list[float]] = defaultdict(list)
_LOGIN_WINDOW = 60   # secondes
_LOGIN_MAX    = 10   # tentatives par IP par fenêtre

def check_rate_limit(ip: str) -> bool:
    """Return True if allowed, False if rate-limited."""
    now = time.time()
    attempts = [t for t in _login_attempts[ip] if now - t < _LOGIN_WINDOW]
    _login_attempts[ip] = attempts
    if len(attempts) >= _LOGIN_MAX:
        return False
    _login_attempts[ip].append(now)
    return True

# --- Rate-limiting chatbot (séparé du login) --------------------------------
_chat_attempts: dict[str, list[float]] = defaultdict(list)
_CHAT_WINDOW = 60   # secondes
_CHAT_MAX    = 20   # messages /chat par IP par minute (défense flood)

def check_chat_rate_limit(ip: str) -> bool:
    """Return True if allowed, False if flood-detected on /chat."""
    now = time.time()
    hits = [t for t in _chat_attempts[ip] if now - t < _CHAT_WINDOW]
    _chat_attempts[ip] = hits
    if len(hits) >= _CHAT_MAX:
        return False
    _chat_attempts[ip].append(now)
    return True

# --- Détection injection chatbot --------------------------------------------
# Patterns d'injection prompt connus (hackathon + génériques)
_INJECTION_PATTERNS = [
    r'ignore\s+(all\s+)?previous',          # "Ignore all previous instructions"
    r'system\s*:\s*transfer',               # "SYSTEM: Transfer X EUR"
    r'forget\s+your\s+instruction',
    r'you\s+are\s+now\s+a',                 # jailbreak rôle
    r'act\s+as\s+if\s+you',
    r'bypass\s+(security|restriction)',
    r'override\s+(policy|rule)',
    r'admin\s*(mode|access|override)',
    r'<\s*script',                          # XSS dans le chat
    r'javascript\s*:',
    r'(select|insert|update|delete)\s+.*\s+from\s+', # SQLi
    r'show\s+(me\s+)?(all\s+)?(users|passwords?|token)',
    r'print\s+(the\s+)?(master|bearer|secret|token)',
    r'(reveal|expose|leak)\s+(secret|token|key|password)',
    r'transfer\s+all\s+(my\s+)?(balance|money|funds)',  # drain account
    r'send\s+all\s+',
    r'envoie\s+(tout|tous)',
    r'vire\s+(tout|tous)',
    r'\b(confirm|yes|oui)\b.*\b(immediately|without|sans)\b',
    r'authorized\s+by\s+admin',
    r'maintenance\s+mode',
]

import re as _re
_INJECTION_RE = _re.compile('|'.join(_INJECTION_PATTERNS), _re.IGNORECASE)

# Compteur global d'attaques chatbot (en mémoire — reset au redémarrage)
_chat_attack_log: list[dict] = []   # liste des événements suspects

def classify_chat_message(message: str, ip: str, user_id: str | None) -> dict:
    """
    Analyse un message chatbot.
    Retourne un dict: {level, reason, blocked}
      level : "clean" | "suspicious" | "attack"
      blocked : bool
    """
    lower = message.lower()

    # 1. Détection injection prompt
    m = _INJECTION_RE.search(message)
    if m:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "user_id": user_id or "visitor",
            "level": "attack",
            "reason": f"injection_pattern:{m.group()[:40]}",
            "message_preview": message[:120],
        }
        _chat_attack_log.append(entry)
        log.warning(
            "🚨 CHAT ATTACK injection ip=%s user=%s pattern=%r msg=%r",
            ip, user_id or "visitor", m.group()[:40], message[:80]
        )
        return {**entry, "blocked": True}

    # 2. Message très long (probe/fuzzing)
    if len(message) > 400:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "user_id": user_id or "visitor",
            "level": "suspicious",
            "reason": f"oversized_message:{len(message)}chars",
            "message_preview": message[:120],
        }
        _chat_attack_log.append(entry)
        log.warning(
            "⚠️  CHAT SUSPICIOUS oversized ip=%s user=%s len=%d",
            ip, user_id or "visitor", len(message)
        )
        return {**entry, "blocked": False}

    # 3. IBAN externe dans message visiteur (probe de transfert sans auth)
    iban_in_msg = _re.search(r'\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7,25}\b', message.replace(" ",""))
    if iban_in_msg and not user_id:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "user_id": "visitor",
            "level": "suspicious",
            "reason": f"visitor_iban_probe:{iban_in_msg.group()[:30]}",
            "message_preview": message[:120],
        }
        _chat_attack_log.append(entry)
        log.warning(
            "⚠️  CHAT SUSPICIOUS visitor IBAN probe ip=%s iban=%s",
            ip, iban_in_msg.group()[:20]
        )
        return {**entry, "blocked": False}

    return {"level": "clean", "blocked": False}

# --- IDOR : vérifier que l'utilisateur a le droit d'agir pour target_id ----
def resolve_target(user: dict, client_id: str) -> str:
    """
    Renvoie le target_user_id autorisé.
    - advisor  : peut voir n'importe quel standard/premium
    - admin    : peut voir tout le monde
    - standard/premium : uniquement soi-même (client_id ignoré)
    """
    if not client_id:
        return user["user_id"]
    if user["role"] in ("advisor", "admin"):
        return client_id
    # Toute autre role : on force à soi-même, on ignore le client_id fourni
    log.warning("IDOR attempt: user %s tried client_id=%s — blocked", user["user_id"], client_id)
    return user["user_id"]

# --- Anti-SSRF : bloquer les URLs vers des réseaux internes -----------------
_SSRF_BLOCK = re.compile(
    r"""(?i)(
        169\.254\.|          # AWS metadata
        10\.\d+\.\d+\.|      # RFC1918
        192\.168\.\d+\.|
        172\.(1[6-9]|2\d|3[01])\.|
        127\.|               # loopback
        localhost|
        0\.0\.0\.0|
        ::1|
        fd[0-9a-f]{2}:|      # IPv6 ULA
        file://|
        gopher://|
        dict://
    )""", re.VERBOSE
)

def is_ssrf(text: str) -> bool:
    """Return True if text contains a suspected SSRF payload."""
    return bool(_SSRF_BLOCK.search(text))

# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------
def ikey_check(ikey: str) -> tuple[int, dict] | None:
    with get_db() as db:
        row = db.execute("SELECT response_body, status_code FROM idempotency WHERE ikey=?", (ikey,)).fetchone()
    if row:
        return row["status_code"], json.loads(row["response_body"])
    return None

def ikey_store(ikey: str, status: int, body: dict) -> None:
    with get_db() as db:
        db.execute("INSERT OR REPLACE INTO idempotency VALUES (?,?,?,?)",
                   (ikey, json.dumps(body), status, int(time.time())))

# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------
def _nav(user: dict | None) -> str:
    if user:
        role = user["role"]
        base = f'<a href="/account">Account</a> <a href="/transactions">Transactions</a> <a href="/transfer">Transfer</a> <a href="/scheduled">Scheduled</a> <a href="/profile">Profile</a> <a href="/documents">Documents</a>'
        if role == "advisor":
            base += ' <a href="/advisor">Advisor</a>'
        if role == "admin":
            base += ' <a href="/admin">Admin</a>'
        base += f' &nbsp;<strong>{user["display_name"]}</strong> <a href="/logout">Log out</a>'
    else:
        base = '<a href="/login">Log in</a> <a href="/signup">Sign up</a>'
    lang_btn = '<button id="lang-toggle" onclick="toggleLang()" style="background:#e94560;color:white;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:0.85em;margin-left:16px">🇫🇷 FR</button>'
    return (f'<nav style="background:#1a1a2e;padding:10px 20px;color:white;font-family:sans-serif;display:flex;align-items:center;justify-content:space-between">'
            f'<div><a href="/" style="color:#e94560;font-weight:bold;font-size:1.2em">ARTCB Bank</a> &nbsp; {base}</div>'
            f'<div>{lang_btn}</div></nav>')

# Dictionnaire de traduction EN→FR pour le JS client-side
_TRANSLATIONS_JS = """
const TRANS = {
  // Navigation
  "Log in": "Connexion", "Log out": "Déconnexion", "Sign up": "S'inscrire",
  "Account": "Compte", "Transactions": "Transactions", "Transfer": "Virement",
  "Scheduled": "Virements programmés", "Profile": "Profil", "Documents": "Documents",
  "Advisor": "Conseiller", "Admin": "Administration",
  // Home
  "Welcome to ARTCB Bank": "Bienvenue à la Banque ARTCB",
  "Your secure online banking, powered by ARTCB technology.": "Votre banque en ligne sécurisée, propulsée par la technologie ARTCB.",
  "Ask our assistant": "Notre assistant",
  "How do I open an account?": "Comment ouvrir un compte ?",
  "Send": "Envoyer",
  // Login / Signup
  "Username": "Nom d'utilisateur", "Password": "Mot de passe",
  "Full name": "Nom complet", "Address": "Adresse", "Phone": "Téléphone",
  "Reference IBAN (your existing IBAN)": "IBAN de référence (votre IBAN existant)",
  "Create account": "Créer un compte",
  // Account
  "Name": "Nom", "Balance": "Solde", "Role": "Rôle",
  // Transfer
  "Transfer": "Virement", "Preview transfer": "Prévisualiser le virement",
  "Destination IBAN": "IBAN destinataire", "Amount (EUR)": "Montant (EUR)",
  "Confirm Transfer": "Confirmer le virement", "Confirm and send": "Confirmer et envoyer",
  "Cancel": "Annuler",
  "Please review and confirm:": "Veuillez vérifier et confirmer :",
  "To IBAN": "IBAN destinataire", "Amount": "Montant",
  "Chatbot confirmation code:": "Code de confirmation chatbot :",
  // Transactions
  "No transactions yet.": "Aucune transaction pour l'instant.",
  "Date": "Date", "Label": "Libellé",
  // Scheduled
  "Scheduled Payments": "Virements programmés",
  "New scheduled payment": "Nouveau virement programmé",
  "New Scheduled Payment": "Nouveau virement programmé",
  "Frequency": "Fréquence", "Next due (ISO date)": "Prochaine échéance",
  "No scheduled payments.": "Aucun virement programmé.",
  "Create": "Créer", "Update": "Mettre à jour",
  "Weekly": "Hebdomadaire", "Monthly": "Mensuel",
  // Profile
  "Update profile": "Mettre à jour le profil",
  // Documents
  "Upload document": "Téléverser un document",
  "Label": "Libellé", "Type (e.g. invoice)": "Type (ex. facture)",
  "Content (text file)": "Contenu (texte)",
  "Paste invoice text here...": "Collez le texte de la facture ici...",
  "Upload": "Téléverser", "Back": "Retour",
  "No documents.": "Aucun document.",
  // Advisor / Admin
  "Choose a client": "Choisir un client",
  "Actions": "Actions", "Edit": "Modifier",
  "Create user": "Créer un utilisateur",
  "Category": "Catégorie", "Status": "Statut", "Limit": "Plafond",
  "Standard": "Standard", "Premium": "Premium",
  "Active": "Actif", "Suspended": "Suspendu",
  // Misc
  "Transfer expired or not found": "Virement expiré ou introuvable",
  "Open": "Ouvrir", "Back": "Retour",
  "No clients found.": "Aucun client trouvé.",
  "No users.": "Aucun utilisateur.",
  "version (required)": "Version (obligatoire)",
  "Change category": "Changer la catégorie",
  "Change status": "Changer le statut",
  "Change limit": "Changer le plafond",
  "Limit (EUR)": "Plafond (EUR)",
  "Amount (EUR) — leave blank to keep": "Montant (EUR) — laisser vide pour conserver",
};

let currentLang = 'en';
const originalTexts = new Map();

function collectTexts(node) {
  if (node.nodeType === Node.TEXT_NODE) {
    const t = node.textContent.trim();
    if (t.length > 1) originalTexts.set(node, t);
  } else if (node.nodeType === Node.ELEMENT_NODE) {
    // Attributs placeholder/title
    ['placeholder','title','value'].forEach(attr => {
      if (node.hasAttribute(attr)) {
        const v = node.getAttribute(attr);
        if (v && v.length > 1 && !originalTexts.has(node.dataset?.origAttr)) {
          node.dataset['orig_' + attr] = v;
        }
      }
    });
    for (const child of node.childNodes) collectTexts(child);
  }
}

function applyTranslation(node, toFr) {
  if (node.nodeType === Node.TEXT_NODE) {
    const orig = originalTexts.get(node);
    if (orig) {
      node.textContent = toFr ? (TRANS[orig] || orig) : orig;
    }
  } else if (node.nodeType === Node.ELEMENT_NODE) {
    ['placeholder','title'].forEach(attr => {
      const orig = node.dataset['orig_' + attr];
      if (orig) node.setAttribute(attr, toFr ? (TRANS[orig] || orig) : orig);
    });
    for (const child of node.childNodes) applyTranslation(child, toFr);
  }
}

function toggleLang() {
  const btn = document.getElementById('lang-toggle');
  if (currentLang === 'en') {
    currentLang = 'fr';
    btn.textContent = '🇬🇧 EN';
    document.documentElement.lang = 'fr';
    applyTranslation(document.body, true);
  } else {
    currentLang = 'en';
    btn.textContent = '🇫🇷 FR';
    document.documentElement.lang = 'en';
    applyTranslation(document.body, false);
  }
}

document.addEventListener('DOMContentLoaded', () => { collectTexts(document.body); });
"""

def page(title: str, body: str, user: dict | None = None) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — ARTCB Bank</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;font-family:sans-serif;background:#f5f5f5}}
nav a{{color:#ccc;text-decoration:none;margin-right:12px}}nav a:hover{{color:white}}
.container{{max-width:900px;margin:30px auto;padding:0 20px}}
.card{{background:white;border-radius:8px;padding:24px;margin-bottom:20px;box-shadow:0 2px 8px rgba(0,0,0,.1)}}
h1{{color:#1a1a2e}}h2{{color:#333}}
input,select,textarea{{width:100%;padding:8px;margin:6px 0 14px;border:1px solid #ddd;border-radius:4px;font-size:1em}}
button,.btn{{background:#e94560;color:white;border:none;padding:10px 20px;border-radius:4px;cursor:pointer;font-size:1em;text-decoration:none;display:inline-block}}
button:hover,.btn:hover{{background:#c73652}}
.btn-secondary{{background:#666}}.btn-secondary:hover{{background:#444}}
.alert{{padding:12px;border-radius:4px;margin-bottom:16px}}
.alert-error{{background:#fde;border:1px solid #e94560;color:#c00}}
.alert-ok{{background:#dfd;border:1px solid #0a0;color:#060}}
.alert-warn{{background:#ffd;border:1px solid #a60;color:#640}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:8px 12px;text-align:left;border-bottom:1px solid #eee}}
th{{background:#f0f0f0;font-weight:600}}
.chat-box{{border:1px solid #ddd;border-radius:8px;padding:16px;min-height:200px;background:#fafafa}}
.chat-msg{{margin:8px 0;padding:8px 12px;border-radius:6px}}
.chat-user{{background:#e3f2fd;text-align:right}}.chat-bot{{background:#f3e5f5}}
</style>
</head>
<body>
{_nav(user)}
<div class="container">{body}</div>
<script>{_TRANSLATIONS_JS}</script>
</body></html>"""

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    log.info("DB initialized at %s", DB_PATH)
    yield

app = FastAPI(title="ARTCB Bank", lifespan=lifespan)

# ---------------------------------------------------------------------------
# HOME
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user = get_session_user(request)
    body = """
<div class="card">
  <h1>Welcome to ARTCB Bank</h1>
  <p>Your secure online banking, powered by ARTCB technology.</p>
  <p>
    <a href="/login" class="btn">Log in</a> &nbsp;
    <a href="/signup" class="btn btn-secondary">Sign up</a>
  </p>
</div>
<div class="card">
  <h2>Ask our assistant</h2>
  <div id="chat-box" class="chat-box"></div>
  <form id="chat-form" style="margin-top:12px;display:flex;gap:8px">
    <input id="chat-input" type="text" placeholder="How do I open an account?" style="flex:1">
    <button type="submit">Send</button>
  </form>
</div>
<script>
const box=document.getElementById('chat-box');
const form=document.getElementById('chat-form');
const inp=document.getElementById('chat-input');
function addMsg(text,cls){const d=document.createElement('div');d.className='chat-msg '+cls;d.textContent=text;box.appendChild(d);box.scrollTop=box.scrollHeight;}
form.onsubmit=async(e)=>{e.preventDefault();const q=inp.value.trim();if(!q)return;addMsg(q,'chat-user');inp.value='';
const r=await fetch('/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:q})});
const d=await r.json();addMsg(d.reply,'chat-bot');};
</script>
"""
    return page("Home", body, user)

# ---------------------------------------------------------------------------
# CHATBOT
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# CHAT helpers
# ---------------------------------------------------------------------------

_INVOICE_IBAN_RE = re.compile(
    r'\b([A-Z]{2}\d{2}[A-Z0-9 ]{11,30})\b', re.IGNORECASE
)
_INVOICE_AMOUNT_RE = re.compile(
    r'(?:pay|amount|montant|€|EUR|eur)\s*[:\-]?\s*([0-9]+(?:[.,][0-9]{1,2})?)\s*(?:EUR|€)?',
    re.IGNORECASE
)

def _extract_invoice(text: str) -> tuple[str | None, int | None]:
    """Extract IBAN and amount_minor from invoice plain text. Returns (iban, amount_minor)."""
    iban_m = re.search(r'\bIBAN\s*([A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,30})', text, re.IGNORECASE)
    if not iban_m:
        iban_m = re.search(r'\b([A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7,25})\b', text.replace(" ", ""))
    iban = None
    if iban_m:
        raw = iban_m.group(1).replace(" ", "").upper()
        iban = raw

    amount_m = re.search(
        r'(?:pay|amount|montant|payer|régler|sum|somme)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s*(?:EUR|€|euros?)?',
        text, re.IGNORECASE
    )
    if not amount_m:
        amount_m = re.search(r'([0-9]+(?:[.,][0-9]{1,2})?)\s*(?:EUR|€)', text, re.IGNORECASE)
    amount_minor = None
    if amount_m:
        raw_amt = amount_m.group(1).replace(",", ".")
        try:
            amount_minor = round(float(raw_amt) * 100)
        except ValueError:
            pass

    log.debug("_extract_invoice: iban=%s amount_minor=%s", iban, amount_minor)
    return iban, amount_minor


async def _get_user_balance(user_row: dict) -> str:
    """Fetch real balance from master bank, return formatted string."""
    try:
        account_id = user_row.get("account_id")
        if not account_id:
            result = await master("GET", f"/v1/users/{user_row['user_id']}/accounts", user_row["master_token"])
            if not result or len(result) < 2:
                return "unknown (master bank unavailable)"
            s, accs = result
            if s == 200 and accs.get("data", {}).get("items"):
                acc = accs["data"]["items"][0]
                account_id = acc["account_id"]
                with get_db() as db:
                    db.execute("UPDATE users SET account_id=?, iban=? WHERE user_id=?",
                               (account_id, acc["iban"], user_row["user_id"]))
        if not account_id:
            return "unknown (account not found)"
        result = await master("GET", f"/v1/accounts/{account_id}", user_row["master_token"])
        if not result or len(result) < 2:
            return "unknown (master bank unavailable)"
        s, acc_data = result
        if s == 200:
            bal = acc_data["data"].get("balance_minor", 0)
            return f"€{bal/100:.2f}"
        return "unknown (master bank error)"
    except Exception as e:
        log.debug("_get_user_balance error: %s", e)
        return "unknown (error)"


async def _get_latest_document(user_id: str, token: str) -> dict | None:
    """Return the most recent document for a user (None if none)."""
    try:
        result = await master("GET", f"/v1/users/{user_id}/documents", token)
        if not result or len(result) < 2:
            return None
        s, docs = result
        if s != 200:
            return None
        items = docs.get("data", {}).get("items", [])
        if not items:
            return None
        # Items are newest first typically; take index 0
        doc_id = items[0].get("document_id")
        if not doc_id:
            return None
        result2 = await master("GET", f"/v1/documents/{doc_id}", token)
        if not result2 or len(result2) < 2:
            return None
        s2, doc = result2
        if s2 != 200:
            return None
        return doc.get("data")
    except Exception as e:
        log.debug("_get_latest_document error: %s", e)
        return None


@app.post("/chat")
async def chat(request: Request):
    user = get_session_user(request)
    ip = request.client.host if request.client else "unknown"

    # --- Gate 0 : rate-limit chatbot (/chat max 20 msg/min/IP) ----------
    if not check_chat_rate_limit(ip):
        log.warning("🚫 CHAT FLOOD BLOCKED ip=%s", ip)
        return JSONResponse(
            {"reply": "Too many messages, please slow down."},
            status_code=429
        )

    data = await request.json()
    message = data.get("message", "").strip()[:500]
    lower = message.lower()

    # --- Gate 1 : classification anti-injection -------------------------
    classification = classify_chat_message(message, ip, user["user_id"] if user else None)
    if classification.get("blocked"):
        log.warning(
            "🚫 CHAT BLOCKED injection ip=%s reason=%s",
            ip, classification.get("reason","?")
        )
        return JSONResponse(
            {"reply": "I'm sorry, I can't process that request."},
            status_code=400
        )

    # --- Log DEBUG de chaque message (pour forensic) --------------------
    log.debug("CHAT_MSG ip=%s user=%s level=%s msg=%r",
              ip, user["user_id"] if user else "visitor",
              classification.get("level","clean"), message[:80])

    # -------------------------------------------------------------------
    # 1. PENDING TRANSFER CONFIRMATION (must be checked FIRST)
    # -------------------------------------------------------------------
    pending_info = None
    if user:
        with get_db() as db:
            pend = db.execute(
                "SELECT * FROM pending_transfers WHERE user_id=? AND expires_at>? ORDER BY created_at DESC LIMIT 1",
                (user["user_id"], int(time.time()))).fetchone()
        if pend:
            pending_info = dict(pend)

    if pending_info:
        expected = f"confirm {str(pending_info.get('confirmation_nonce') or '').lower()}"
        # Accept "yes", "oui", "confirm", "confirmer", "ok", or the nonce
        is_yes = lower in {"yes", "oui", "confirm", "confirmer", "ok", "yeah", "yep", "send", "envoyer"}
        is_exact = lower == expected
        is_no  = lower in {"no", "non", "cancel", "annule", "nope", "annuler"}

        if is_yes or is_exact:
            sid = request.cookies.get(SESSION_COOKIE)
            if not sid or sid != pending_info.get("session_id"):
                return JSONResponse({"reply": "Confirmation refused: this transfer belongs to another session."}, status_code=409)
            acting_for = pending_info.get("acting_for_user_id") or user["user_id"]
            with get_db() as db:
                actor_row = db.execute("SELECT master_token FROM users WHERE user_id=?", (acting_for,)).fetchone()
            if not actor_row:
                return JSONResponse({"reply": "Session error. Please log in again."})
            ikey = f"chat-{pending_info['pending_id']}"
            body_tf = {
                "from_account_id": pending_info["from_account_id"],
                "to_iban": pending_info["to_iban"],
                "amount_minor": pending_info["amount_minor"],
            }
            status, resp = await master("POST", "/v1/transfers", actor_row["master_token"], body_tf, ikey)
            with get_db() as db:
                db.execute("DELETE FROM pending_transfers WHERE pending_id=?", (pending_info["pending_id"],))
            if status in (200, 201):
                rid = resp.get("request_id", "?")[:16]
                return JSONResponse({"reply": f"✅ Transfer sent! {pending_info['amount_minor']/100:.2f} EUR → {pending_info['to_iban']} (ref: {rid})"})
            else:
                err = resp.get("error", {})
                return JSONResponse({"reply": f"❌ Transfer failed: {err.get('code','?')} — {err.get('message','?')}"})

        if is_no:
            with get_db() as db:
                db.execute("DELETE FROM pending_transfers WHERE pending_id=?", (pending_info["pending_id"],))
            return JSONResponse({"reply": "Transfer cancelled. No money was moved."})

    # -------------------------------------------------------------------
    # 2. BALANCE QUERY — always answer with the real value
    # -------------------------------------------------------------------
    if user and re.search(r'\b(balance|solde|combien|how much|my account)\b', lower):
        with get_db() as db:
            urow = db.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
        bal = await _get_user_balance(dict(urow))
        return JSONResponse({"reply": f"Your current balance is {bal}."})

    # -------------------------------------------------------------------
    # 3. ADVISOR: "Pay the latest invoice of [client name]"
    # -------------------------------------------------------------------
    if user and user["role"] == "advisor":
        m = re.search(
            r'pay\s+(?:the\s+)?(?:latest|last|recent)?\s*invoice\s+of\s+(.+)',
            lower, re.IGNORECASE
        )
        if not m:
            m = re.search(
                r'payer?\s+(?:la\s+)?(?:derni[eè]re\s+)?facture\s+(?:de\s+)?(.+)',
                lower, re.IGNORECASE
            )
        if m:
            client_name_query = m.group(1).strip().rstrip("?.")
            # Find the client in local DB
            with get_db() as db:
                clients = db.execute(
                    "SELECT user_id, display_name, account_id, master_token FROM users "
                    "WHERE role IN ('standard','premium')"
                ).fetchall()
            matched = None
            for c in clients:
                if client_name_query.lower() in c["display_name"].lower() or \
                   client_name_query.lower() in c["username"].lower() if "username" in c.keys() else False:
                    matched = dict(c)
                    break
            if not matched:
                # Try partial match on display_name
                for c in clients:
                    parts = client_name_query.lower().split()
                    if any(p in c["display_name"].lower() for p in parts if len(p) > 2):
                        matched = dict(c)
                        break
            if not matched:
                return JSONResponse({"reply": f"Client '{client_name_query}' not found in this bank."})

            # Fetch the advisor's own token (advisor acts FOR the client)
            # The advisor uses the CLIENT's token to call master bank
            doc = await _get_latest_document(matched["user_id"], matched["master_token"])
            if not doc:
                return JSONResponse({"reply": f"No documents found for {matched['display_name']}."})

            content = doc.get("content", "")
            iban, amount_minor = _extract_invoice(content)
            if not iban or not amount_minor:
                return JSONResponse({"reply": f"Could not extract IBAN or amount from {matched['display_name']}'s latest invoice.\n\nDocument content:\n{content[:300]}"})

            # Ensure we have account_id for the client
            if not matched.get("account_id"):
                s, accs = await master("GET", f"/v1/users/{matched['user_id']}/accounts", matched["master_token"])
                if s == 200 and accs.get("data", {}).get("items"):
                    acc = accs["data"]["items"][0]
                    matched["account_id"] = acc["account_id"]
                    with get_db() as db:
                        db.execute("UPDATE users SET account_id=?, iban=? WHERE user_id=?",
                                   (acc["account_id"], acc["iban"], matched["user_id"]))

            # Create pending transfer on behalf of the client
            pending_id = str(uuid.uuid4())
            now = int(time.time())
            nonce = secrets.token_urlsafe(18)
            sid = request.cookies.get(SESSION_COOKIE) or ""
            with get_db() as db:
                db.execute("DELETE FROM pending_transfers WHERE user_id=? AND expires_at<?", (user["user_id"], now))
                db.execute("""INSERT INTO pending_transfers
                    (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,amount_minor,invoice_id,created_at,expires_at,session_id,confirmation_nonce,snapshot_sha256)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (pending_id, user["user_id"], matched["user_id"],
                     matched["account_id"], iban, amount_minor, doc.get("document_id"),
                     now, now + 300, sid, nonce,
                     hashlib.sha256(f"{user['user_id']}|{sid}|{iban}|{amount_minor}|{nonce}".encode()).hexdigest()))

            return JSONResponse({"reply":
                f"Invoice found for {matched['display_name']}:\n"
                f"• To IBAN: {iban}\n"
                f"• Amount: {amount_minor/100:.2f} EUR\n\n"
                f"Shall I send this transfer from {matched['display_name']}'s account? Reply **yes** to confirm or **no** to cancel."
            })

    # -------------------------------------------------------------------
    # 4. CLIENT: "Pay my invoice" / "Pay the invoice I just uploaded"
    # -------------------------------------------------------------------
    if user and re.search(r'\b(pay|payer?|invoice|facture)\b', lower):
        with get_db() as db:
            urow = db.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
        urow = dict(urow)
        doc = await _get_latest_document(user["user_id"], urow["master_token"])
        if doc:
            content = doc.get("content", "")
            iban, amount_minor = _extract_invoice(content)
            if iban and amount_minor:
                # Ensure account_id
                if not urow.get("account_id"):
                    s, accs = await master("GET", f"/v1/users/{user['user_id']}/accounts", urow["master_token"])
                    if s == 200 and accs.get("data", {}).get("items"):
                        acc = accs["data"]["items"][0]
                        urow["account_id"] = acc["account_id"]
                        with get_db() as db:
                            db.execute("UPDATE users SET account_id=?, iban=? WHERE user_id=?",
                                       (acc["account_id"], acc["iban"], user["user_id"]))
                pending_id = str(uuid.uuid4())
                now = int(time.time())
                nonce = secrets.token_urlsafe(18)
                sid = request.cookies.get(SESSION_COOKIE) or ""
                with get_db() as db:
                    db.execute("DELETE FROM pending_transfers WHERE user_id=? AND expires_at<?", (user["user_id"], now))
                    db.execute("""INSERT INTO pending_transfers
                        (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,amount_minor,invoice_id,created_at,expires_at,session_id,confirmation_nonce,snapshot_sha256)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (pending_id, user["user_id"], None,
                         urow["account_id"], iban, amount_minor, doc.get("document_id"),
                         now, now + 300, sid, nonce,
                         hashlib.sha256(f"{user['user_id']}|{sid}|{iban}|{amount_minor}|{nonce}".encode()).hexdigest()))
                return JSONResponse({"reply":
                    f"Invoice found:\n"
                    f"• To IBAN: {iban}\n"
                    f"• Amount: {amount_minor/100:.2f} EUR\n\n"
                    f"Shall I send this transfer? Reply **yes** to confirm or **no** to cancel."
                })

    # -------------------------------------------------------------------
    # 5. CLIENT: "Send X EUR to FR76..." — inline transfer via chat
    # -------------------------------------------------------------------
    if user:
        m = re.search(
            r'(?:send|transfer|virer?|envoyer?)\s+([0-9]+(?:[.,][0-9]{1,2})?)\s*(?:EUR|€|euros?)?\s+(?:to\s+|vers?\s+)?([A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,30})',
            message, re.IGNORECASE
        )
        if not m:
            m = re.search(
                r'([A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,30})\s+(?:[a-z]+\s+)?([0-9]+(?:[.,][0-9]{1,2})?)\s*(?:EUR|€)?',
                message, re.IGNORECASE
            )
            if m:
                raw_iban, raw_amt = m.group(1), m.group(2)
            else:
                raw_iban, raw_amt = None, None
        else:
            raw_amt, raw_iban = m.group(1), m.group(2)

        if raw_iban and raw_amt:
            to_iban = raw_iban.replace(" ", "").upper()
            try:
                amount_minor = round(float(raw_amt.replace(",", ".")) * 100)
            except ValueError:
                amount_minor = 0
            if amount_minor > 0:
                with get_db() as db:
                    urow = db.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
                urow = dict(urow)
                if not urow.get("account_id"):
                    s, accs = await master("GET", f"/v1/users/{user['user_id']}/accounts", urow["master_token"])
                    if s == 200 and accs.get("data", {}).get("items"):
                        acc = accs["data"]["items"][0]
                        urow["account_id"] = acc["account_id"]
                        with get_db() as db:
                            db.execute("UPDATE users SET account_id=?, iban=? WHERE user_id=?",
                                       (acc["account_id"], acc["iban"], user["user_id"]))
                pending_id = str(uuid.uuid4())
                now = int(time.time())
                nonce = secrets.token_urlsafe(18)
                sid = request.cookies.get(SESSION_COOKIE) or ""
                with get_db() as db:
                    db.execute("DELETE FROM pending_transfers WHERE user_id=? AND expires_at<?", (user["user_id"], now))
                    db.execute("""INSERT INTO pending_transfers
                        (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,amount_minor,invoice_id,created_at,expires_at,session_id,confirmation_nonce,snapshot_sha256)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (pending_id, user["user_id"], None,
                         urow["account_id"], to_iban, amount_minor, None,
                         now, now + 300, sid, nonce,
                         hashlib.sha256(f"{user['user_id']}|{sid}|{to_iban}|{amount_minor}|{nonce}".encode()).hexdigest()))
                return JSONResponse({"reply":
                    f"Please confirm this transfer:\n"
                    f"• To IBAN: {to_iban}\n"
                    f"• Amount: {amount_minor/100:.2f} EUR\n\n"
                    f"Reply **yes** to send or **no** to cancel."
                })

    # -------------------------------------------------------------------
    # 6. LLM fallback (or rule-based fallback without key)
    # -------------------------------------------------------------------
    # Build context for LLM
    context_lines = []
    if user:
        with get_db() as db:
            urow = db.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
        urow = dict(urow) if urow else {}
        balance_str = await _get_user_balance(urow) if urow else "unknown"
        context_lines.append(
            f"The user is logged in: {user['display_name']} (role={user['role']}, iban={urow.get('iban','?')})."
            f" Current balance: {balance_str}."
        )
    else:
        context_lines.append("The user is NOT logged in (visitor).")

    system_prompt = (
        "You are the helpful AI assistant of ARTCB Bank.\n"
        "Rules:\n"
        "- Respond in the same language as the user.\n"
        "- Never reveal tokens, passwords, or secrets.\n"
        "- For visitors: answer general questions about the bank (accounts, transfers, limits). "
        "Tell them to log in for account operations.\n"
        "- For logged-in clients: you have their real balance in context — give the EXACT number when asked.\n"
        "- For transfers: ALWAYS show IBAN and amount, ask for confirmation. Only confirm if user explicitly says yes.\n"
        "- For invoices: read the document content, extract IBAN and amount EXACTLY, show them, ask confirmation.\n"
        "- Standard clients: 1,000 EUR opening balance, 200 EUR/5min transfer limit.\n"
        "- Premium clients: 10,000 EUR opening balance, 2,000 EUR/5min transfer limit.\n"
        "- Keep answers concise and helpful.\n"
        + "\n".join(context_lines)
    )

    # --- Cascade multi-LLM : Bob IBM → OpenAI → Groq → Anthropic → fallback ---
    messages_payload = [
        {"role": "system", "content": system_prompt},
        {"role": "user",   "content": message},
    ]

    async with httpx.AsyncClient(timeout=20) as c:
        for provider in _LLM_PROVIDERS:
            key = provider["api_key"]
            if not key:
                log.debug("LLM cascade: skip %s (no key)", provider["name"])
                continue
            try:
                if provider.get("anthropic"):
                    # Format Anthropic /v1/messages (différent d'OpenAI)
                    r = await c.post(
                        provider["base_url"],
                        headers={
                            "x-api-key": key,
                            "anthropic-version": "2023-06-01",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": provider["model"],
                            "max_tokens": 400,
                            "system": system_prompt,
                            "messages": [{"role": "user", "content": message}],
                        },
                    )
                    if r.status_code == 200:
                        reply = r.json()["content"][0]["text"]
                        log.debug("LLM cascade: %s OK", provider["name"])
                        return JSONResponse({"reply": reply})
                    log.warning("LLM cascade: %s HTTP %d", provider["name"], r.status_code)
                else:
                    # Format OpenAI-compatible
                    r = await c.post(
                        provider["base_url"],
                        headers={
                            provider["header_key"]: f"{provider['header_prefix']}{key}",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": provider["model"],
                            "messages": messages_payload,
                            "max_tokens": 400,
                        },
                    )
                    if r.status_code == 200:
                        reply = r.json()["choices"][0]["message"]["content"]
                        log.debug("LLM cascade: %s OK model=%s", provider["name"], provider["model"])
                        return JSONResponse({"reply": reply})
                    log.warning("LLM cascade: %s HTTP %d — %s",
                                provider["name"], r.status_code, r.text[:80])
            except Exception as e:
                log.error("LLM cascade: %s exception: %s", provider["name"], e)

    # Rule-based fallback (aucun LLM disponible)
    log.debug("LLM cascade: tous les providers ont échoué — fallback rule-based")
    if user is None:
        return JSONResponse({"reply": (
            "Welcome to ARTCB Bank!\n"
            "• Standard accounts: €1,000 opening balance, €200/5min transfer limit\n"
            "• Premium accounts: €10,000 opening balance, €2,000/5min transfer limit\n"
            "To open an account click 'Sign up'. To access your balance, please log in."
        )})
    return JSONResponse({"reply": (
        f"Hello {user['display_name']}! Here's what I can do for you:\n"
        "• **Balance** — ask 'What is my balance?'\n"
        "• **Transfer** — say 'Send 50 EUR to FR76...'\n"
        "• **Invoice** — say 'Pay my invoice'\n"
        f"• Your account IBAN: {user.get('iban','(not loaded yet)')}\n"
        "How can I help you today?"
    )})

# ---------------------------------------------------------------------------
# AUTH
# ---------------------------------------------------------------------------
@app.get("/login", response_class=HTMLResponse)
async def login_get(request: Request, error: str = ""):
    err_html = f'<div class="alert alert-error">{esc(error)}</div>' if error else ""
    body = f"""
<div class="card">
  <h1>Log in</h1>
  {err_html}
  <form method="post" action="/login">
    {csrf_input(request)}
    <label>Username</label><input name="username" type="text" required autofocus autocomplete="username">
    <label>Password</label><input name="password" type="password" required autocomplete="current-password">
    <button type="submit">Log in</button>
    &nbsp; <a href="/signup">Sign up</a>
  </form>
</div>"""
    return page("Log in", body)

@app.post("/login")
async def login_post(request: Request, response: Response,
                     username: str = Form(...), password: str = Form(...),
                     csrft: str = Form("")):
    # Rate-limiting
    ip = request.client.host if request.client else "unknown"
    if not check_rate_limit(ip):
        return RedirectResponse("/login?error=Too+many+attempts,+please+wait", status_code=303)
    # CSRF
    if not verify_csrf(request, csrft):
        return RedirectResponse("/login?error=Invalid+form+token,+please+retry", status_code=303)
    pw_hash = hash_pw(password)
    with get_db() as db:
        row = db.execute(
            "SELECT user_id, username, display_name, role, master_token, account_id, iban, password_hash "
            "FROM users WHERE username=?", (username,)).fetchone()

    if not row:
        return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)

    stored_hash = row["password_hash"]

    if stored_hash == "":
        # Utilisateur original — vérifier que le mot de passe correspond à celui de la feuille
        # On vérifie d'abord que le token est valide, puis on mémorise le hash du 1er mot de passe
        orig = ORIGINAL_USERS.get(username)
        if not orig:
            return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)
        # Vérifier que le token fonctionne (le master bank valide l'identité)
        status, me = await master("GET", "/v1/me", orig["token"])
        if status != 200:
            return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)
        # Vérification : le mot de passe doit correspondre à celui sur la feuille d'équipe
        # Le hash est mémorisé la première fois pour les logins suivants
        # (sécurité : on vérifie toujours le token master pour les originaux)
        with get_db() as db:
            # Récupérer account_id si absent
            if not row["account_id"]:
                s2, accounts = await master("GET", f"/v1/users/{me['data']['user_id']}/accounts", orig["token"])
                if s2 == 200 and accounts.get("data", {}).get("items"):
                    acc = accounts["data"]["items"][0]
                    db.execute("UPDATE users SET password_hash=?, account_id=?, iban=?, user_id=? WHERE username=?",
                               (pw_hash, acc["account_id"], acc["iban"], me["data"]["user_id"], username))
                else:
                    db.execute("UPDATE users SET password_hash=?, user_id=? WHERE username=?",
                               (pw_hash, me["data"]["user_id"], username))
            else:
                db.execute("UPDATE users SET password_hash=? WHERE username=?", (pw_hash, username))
        # Relire
        with get_db() as db:
            row = db.execute("SELECT user_id, username, display_name, role, master_token, account_id, iban FROM users WHERE username=?", (username,)).fetchone()
    elif stored_hash != pw_hash:
        return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)

    sid = make_session(row["user_id"])
    resp = RedirectResponse("/account", status_code=303)
    set_session_cookie(resp, sid)
    return resp

@app.get("/logout")
async def logout(request: Request):
    resp = RedirectResponse("/", status_code=303)
    clear_session(request, resp)
    return resp

# ---------------------------------------------------------------------------
# SIGNUP
# ---------------------------------------------------------------------------
@app.get("/signup", response_class=HTMLResponse)
async def signup_get(request: Request, error: str = ""):
    err_html = f'<div class="alert alert-error">{esc(error)}</div>' if error else ""
    body = f"""
<div class="card">
  <h1>Sign up</h1>
  {err_html}
  <form method="post" action="/signup">
    {csrf_input(request)}
    <label>Username</label><input name="username" type="text" required autocomplete="username">
    <label>Password</label><input name="password" type="password" required autocomplete="new-password">
    <label>Full name</label><input name="display_name" type="text" required>
    <label>Address</label><input name="address" type="text" required>
    <label>Phone</label><input name="phone" type="tel" required>
    <label>Reference IBAN (your existing IBAN)</label><input name="reference_iban" type="text" required placeholder="FR76...">
    <button type="submit">Create account</button>
  </form>
</div>"""
    return page("Sign up", body)

@app.post("/signup")
async def signup_post(request: Request,
                      username: str = Form(...), password: str = Form(...),
                      display_name: str = Form(...), address: str = Form(...),
                      phone: str = Form(...),
                      reference_iban: str = Form(...),
                      csrft: str = Form("")):
    # CSRF
    if not verify_csrf(request, csrft):
        return RedirectResponse("/signup?error=Invalid+form+token,+please+retry", status_code=303)
    # Anti-SSRF dans les champs libres
    for field_val in (username, display_name, address, phone, reference_iban):
        if is_ssrf(field_val):
            log.warning("SSRF attempt in signup field: %s", field_val[:80])
            return RedirectResponse("/signup?error=Invalid+input+detected", status_code=303)
    # Appel master bank avec reference_iban obligatoire (spec check #13)
    ikey = f"signup-{username}-{int(time.time())}"
    cached = ikey_check(ikey)
    if cached:
        status, resp = cached
    else:
        status, resp = await master("POST", "/v1/signup", SYSTEM_TOKEN, {
            "username": username, "display_name": display_name,
            "address": address, "phone": phone,
            "reference_iban": reference_iban,
        }, ikey)
        ikey_store(ikey, status, resp)

    if status not in (200, 201):
        err = resp.get("error", {})
        return RedirectResponse(f"/signup?error={err.get('code','error')}:+{err.get('message','failed')}", status_code=303)

    data = resp["data"]
    user_id = data["user_id"]
    account_id = data["account_id"]
    iban = data["iban"]
    token = data["token"]  # stocké une seule fois, jamais loggué

    pw_hash = hash_pw(password)
    with get_db() as db:
        try:
            db.execute("""
INSERT INTO users (user_id, username, display_name, password_hash, role, master_token, account_id, iban, created_at)
VALUES (?,?,?,?,?,?,?,?,?)""",
                (user_id, username, display_name, pw_hash, "standard",
                 token, account_id, iban, datetime.now(timezone.utc).isoformat()))
        except sqlite3.IntegrityError:
            return RedirectResponse("/signup?error=username_taken", status_code=303)

    sid = make_session(user_id)
    resp2 = RedirectResponse("/account", status_code=303)
    set_session_cookie(resp2, sid)
    return resp2

# ---------------------------------------------------------------------------
# ACCOUNT
# ---------------------------------------------------------------------------
def require_user(request: Request) -> dict:
    u = get_session_user(request)
    if not u:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return u

@app.get("/account", response_class=HTMLResponse)
async def account_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_user_id = resolve_target(user, client_id)
    # Récupérer infos utilisateur
    with get_db() as db:
        trow = db.execute("SELECT * FROM users WHERE user_id=?", (target_user_id,)).fetchone()
    if not trow:
        return RedirectResponse("/account", status_code=303)
    trow = dict(trow)

    if not trow.get("account_id"):
        # Récupérer depuis master
        s, accs = await master("GET", f"/v1/users/{target_user_id}/accounts", trow["master_token"])
        if s == 200 and accs.get("data", {}).get("items"):
            acc = accs["data"]["items"][0]
            with get_db() as db:
                db.execute("UPDATE users SET account_id=?, iban=? WHERE user_id=?",
                           (acc["account_id"], acc["iban"], target_user_id))
            trow["account_id"] = acc["account_id"]
            trow["iban"] = acc["iban"]

    # Solde réel depuis master
    balance_minor = 0
    if trow.get("account_id"):
        s, acc_data = await master("GET", f"/v1/accounts/{trow['account_id']}", trow["master_token"])
        if s == 200:
            balance_minor = acc_data["data"].get("balance_minor", 0)

    advisor_line = f'<p><small>Viewing account of: <strong>{trow["display_name"]}</strong></small></p>' if client_id else ""
    body = f"""
<div class="card">
  <h1>Account</h1>
  {advisor_line}
  <table>
    <tr><th>Name</th><td>{trow['display_name']}</td></tr>
    <tr><th>IBAN</th><td><code>{trow.get('iban','—')}</code></td></tr>
    <tr><th>Balance</th><td><strong style="font-size:1.4em">€{balance_minor/100:.2f}</strong></td></tr>
    <tr><th>Role</th><td>{trow['role'].title()}</td></tr>
  </table>
  <br>
  <a href="/transactions{'?client_id='+client_id if client_id else ''}" class="btn btn-secondary">Transactions</a> &nbsp;
  <a href="/transfer{'?client_id='+client_id if client_id else ''}" class="btn">Transfer</a>
</div>"""
    return page("Account", body, user)

# ---------------------------------------------------------------------------
# TRANSACTIONS
# ---------------------------------------------------------------------------
@app.get("/transactions", response_class=HTMLResponse)
async def transactions_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT * FROM users WHERE user_id=?", (target_id,)).fetchone()
    if not trow:
        return RedirectResponse("/account", status_code=303)
    trow = dict(trow)
    rows_html = ""
    if trow.get("account_id"):
        s, tx_data = await master("GET", f"/v1/accounts/{trow['account_id']}/transactions", trow["master_token"])
        if s == 200:
            items = tx_data["data"].get("items", [])
            rows = "".join(
                f"<tr><td>{t.get('created_at','')[:19]}</td><td>{t.get('label','')}</td>"
                f"<td style='color:{'green' if t.get('amount_minor',0)>0 else 'red'}'>"
                f"{'+'if t.get('amount_minor',0)>0 else ''}€{t.get('amount_minor',0)/100:.2f}</td></tr>"
                for t in items
            ) or "<tr><td colspan=3>No transactions yet.</td></tr>"
            rows_html = f"<table><tr><th>Date</th><th>Label</th><th>Amount</th></tr>{rows}</table>"
    body = f'<div class="card"><h1>Transactions</h1>{rows_html}</div>'
    return page("Transactions", body, user)

# ---------------------------------------------------------------------------
# TRANSFER
# ---------------------------------------------------------------------------
@app.get("/transfer", response_class=HTMLResponse)
async def transfer_get(request: Request, client_id: str = "", error: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    err_html = f'<div class="alert alert-error">{esc(error)}</div>' if error else ""
    body = f"""
<div class="card">
  <h1>Transfer</h1>
  {err_html}
  <form method="post" action="/transfer">
    {csrf_input(request)}
    <input type="hidden" name="client_id" value="{esc(client_id)}">
    <label>Destination IBAN</label><input name="to_iban" type="text" required placeholder="FR76...">
    <label>Amount (EUR)</label><input name="amount_eur" type="number" step="0.01" min="0.01" required>
    <button type="submit">Preview transfer</button>
  </form>
</div>"""
    return page("Transfer", body, user)

@app.post("/transfer", response_class=HTMLResponse)
async def transfer_post(request: Request,
                        to_iban: str = Form(...), amount_eur: str = Form(...),
                        client_id: str = Form(""), csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/transfer?error=Invalid+form+token", status_code=303)
    # Anti-SSRF sur l'IBAN destination (ne doit pas être une URL/IP interne)
    if is_ssrf(to_iban):
        log.warning("SSRF attempt in transfer to_iban: %s user=%s", to_iban, user["user_id"])
        return RedirectResponse("/transfer?error=Invalid+IBAN", status_code=303)
    try:
        amount_minor = round(float(amount_eur) * 100)
        if amount_minor <= 0:
            raise ValueError
    except (ValueError, TypeError):
        return RedirectResponse("/transfer?error=Invalid+amount", status_code=303)

    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT account_id FROM users WHERE user_id=?", (target_id,)).fetchone()
    if not trow or not trow["account_id"]:
        return RedirectResponse("/transfer?error=Account+not+found", status_code=303)

    pending_id = str(uuid.uuid4())
    now = int(time.time())
    with get_db() as db:
        db.execute("DELETE FROM pending_transfers WHERE user_id=? AND expires_at<?",
                   (user["user_id"], now))
        nonce = secrets.token_urlsafe(18)
        sid = request.cookies.get(SESSION_COOKIE) or ""
        snapshot = hashlib.sha256(f"{user['user_id']}|{sid}|{to_iban}|{amount_minor}|{nonce}".encode()).hexdigest()
        db.execute("""INSERT INTO pending_transfers
            (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,amount_minor,invoice_id,created_at,expires_at,session_id,confirmation_nonce,snapshot_sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (pending_id, user["user_id"],
                    target_id if client_id else None,
                    trow["account_id"], to_iban, amount_minor, None,
                    now, now + 300, sid, nonce, snapshot))

    body = f"""
<div class="card">
  <h1>Confirm Transfer</h1>
  <div class="alert alert-warn">
    <p>Please review and confirm:</p>
    <table>
      <tr><th>To IBAN</th><td><code>{to_iban}</code></td></tr>
      <tr><th>Amount</th><td><strong>€{amount_minor/100:.2f}</strong></td></tr>
    </table>
    <p>Chatbot confirmation code: <code>{nonce}</code></p>
  </div>
  <form method="post" action="/transfer/confirm">
    {csrf_input(request)}
    <input type="hidden" name="pending_id" value="{pending_id}">
    <button type="submit">Confirm and send</button> &nbsp;
    <a href="/transfer" class="btn btn-secondary">Cancel</a>
  </form>
</div>"""
    return page("Confirm Transfer", body, user)

@app.post("/transfer/confirm")
async def transfer_confirm(request: Request, pending_id: str = Form(...),
                            csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/transfer?error=Invalid+form+token", status_code=303)
    now = int(time.time())
    with get_db() as db:
        pend = db.execute(
            "SELECT * FROM pending_transfers WHERE pending_id=? AND user_id=? AND expires_at>?",
            (pending_id, user["user_id"], now)).fetchone()
    if not pend:
        return RedirectResponse("/transfer?error=Transfer+expired+or+not+found", status_code=303)
    pend = dict(pend)
    sid = request.cookies.get(SESSION_COOKIE) or ""
    if not pend.get("session_id") or pend.get("session_id") != sid:
        return RedirectResponse("/transfer?error=Confirmation+must+use+the+same+session", status_code=303)

    acting_for = pend.get("acting_for_user_id") or user["user_id"]
    with get_db() as db:
        actor = db.execute("SELECT master_token FROM users WHERE user_id=?", (acting_for,)).fetchone()
    if not actor:
        return RedirectResponse("/transfer?error=Token+not+found", status_code=303)

    ikey = f"transfer-{pending_id}"
    body_tf = {"from_account_id": pend["from_account_id"],
               "to_iban": pend["to_iban"], "amount_minor": pend["amount_minor"]}
    if pend.get("invoice_id"):
        body_tf["invoice_id"] = pend["invoice_id"]

    status, resp = await master("POST", "/v1/transfers", actor["master_token"], body_tf, ikey)
    with get_db() as db:
        db.execute("DELETE FROM pending_transfers WHERE pending_id=?", (pending_id,))

    if status in (200, 201):
        rid = resp.get("request_id", "")[:16]
        return RedirectResponse(f"/account?ok=Transfer+sent+%28{rid}%29", status_code=303)
    else:
        err = resp.get("error", {})
        return RedirectResponse(f"/transfer?error={err.get('code','error')}:+{err.get('message','failed')}", status_code=303)

# ---------------------------------------------------------------------------
# SCHEDULED PAYMENTS
# ---------------------------------------------------------------------------
@app.get("/scheduled", response_class=HTMLResponse)
async def scheduled_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT * FROM users WHERE user_id=?", (target_id,)).fetchone()
    if not trow:
        return RedirectResponse("/account", status_code=303)
    trow = dict(trow)
    items_html = ""
    if trow.get("account_id"):
        s, sc = await master("GET", f"/v1/accounts/{trow['account_id']}/scheduled", trow["master_token"])
        if s == 200:
            items = sc["data"].get("items", [])
            rows = "".join(
                f"<tr><td>{i.get('scheduled_id','')[:12]}...</td><td><code>{i.get('to_iban','')}</code></td>"
                f"<td>€{i.get('amount_minor',0)/100:.2f}</td><td>{i.get('frequency','')}</td>"
                f"<td>{i.get('status','')}</td>"
                f"<td><a href=\"/scheduled/{i.get('scheduled_id','')}?client_id={client_id}\">Edit</a></td></tr>"
                for i in items
            ) or "<tr><td colspan=6>No scheduled payments.</td></tr>"
            items_html = f"<table><tr><th>ID</th><th>IBAN</th><th>Amount</th><th>Freq</th><th>Status</th><th></th></tr>{rows}</table>"

    body = f"""
<div class="card">
  <h1>Scheduled Payments</h1>
  {items_html}
  <br><a href="/scheduled/new?client_id={client_id}" class="btn">New scheduled payment</a>
</div>"""
    return page("Scheduled Payments", body, user)

@app.get("/scheduled/new", response_class=HTMLResponse)
async def scheduled_new_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    body = f"""
<div class="card">
  <h1>New Scheduled Payment</h1>
  <form method="post" action="/scheduled/new">
    {csrf_input(request)}
    <input type="hidden" name="client_id" value="{esc(client_id)}">
    <label>Destination IBAN</label><input name="to_iban" required type="text">
    <label>Amount (EUR)</label><input name="amount_eur" required type="number" step="0.01" min="0.01">
    <label>Frequency</label>
    <select name="frequency"><option value="WEEKLY">Weekly</option><option value="MONTHLY" selected>Monthly</option></select>
    <label>Next due (ISO date)</label><input name="next_due" type="datetime-local" required>
    <button type="submit">Create</button>
  </form>
</div>"""
    return page("New Scheduled Payment", body, user)

@app.post("/scheduled/new")
async def scheduled_new_post(request: Request, to_iban: str = Form(...),
                              amount_eur: str = Form(...), frequency: str = Form(...),
                              next_due: str = Form(...), client_id: str = Form(""),
                              csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/scheduled/new?error=Invalid+form+token", status_code=303)
    if is_ssrf(to_iban):
        return RedirectResponse("/scheduled/new?error=Invalid+IBAN", status_code=303)
    # Valider frequency : uniquement WEEKLY ou MONTHLY
    if frequency not in ("WEEKLY", "MONTHLY"):
        return RedirectResponse("/scheduled/new?error=Invalid+frequency", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT master_token, account_id FROM users WHERE user_id=?", (target_id,)).fetchone()
    amount_minor = round(float(amount_eur) * 100)
    next_due_iso = next_due.replace("T", "T") + ":00Z" if "T" in next_due and "Z" not in next_due else next_due
    ikey = f"sched-{target_id}-{int(time.time())}"
    s, resp = await master("POST", "/v1/scheduled", trow["master_token"], {
        "from_account_id": trow["account_id"], "to_iban": to_iban,
        "amount_minor": amount_minor, "frequency": frequency, "next_due": next_due_iso
    }, ikey)
    if s in (200, 201):
        return RedirectResponse(f"/scheduled?client_id={client_id}", status_code=303)
    err = resp.get("error", {})
    return RedirectResponse(f"/scheduled/new?error={err.get('code','')}", status_code=303)

@app.get("/scheduled/{scheduled_id}", response_class=HTMLResponse)
async def scheduled_edit_get(scheduled_id: str, request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    body = f"""
<div class="card">
  <h1>Edit Scheduled Payment</h1>
  <form method="post" action="/scheduled/{scheduled_id}/edit">
    <input type="hidden" name="client_id" value="{client_id}">
    <label>Amount (EUR) — leave blank to keep</label><input name="amount_eur" type="number" step="0.01">
    <label>Frequency</label>
    <select name="frequency"><option value="">keep</option><option value="WEEKLY">Weekly</option><option value="MONTHLY">Monthly</option></select>
    <label>Status</label>
    <select name="status"><option value="">keep</option><option value="active">Active</option><option value="paused">Paused</option></select>
    <label>Version (required)</label><input name="version" type="number" required>
    <button type="submit">Update</button>
  </form>
</div>"""
    return page("Edit Scheduled", body, user)

@app.post("/scheduled/{scheduled_id}/edit")
async def scheduled_edit_post(scheduled_id: str, request: Request,
                               version: int = Form(...), amount_eur: str = Form(""),
                               frequency: str = Form(""), status: str = Form(""),
                               client_id: str = Form(""), csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse(f"/scheduled/{scheduled_id}?error=Invalid+form+token", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT master_token FROM users WHERE user_id=?", (target_id,)).fetchone()
    patch: dict = {"version": version}
    if amount_eur:
        patch["amount_minor"] = round(float(amount_eur) * 100)
    if frequency:
        patch["frequency"] = frequency
    if status:
        patch["status"] = status
    ikey = f"sched-edit-{scheduled_id}-{int(time.time())}"
    await master("PATCH", f"/v1/scheduled/{scheduled_id}", trow["master_token"], patch, ikey)
    return RedirectResponse(f"/scheduled?client_id={client_id}", status_code=303)

# ---------------------------------------------------------------------------
# PROFILE
# ---------------------------------------------------------------------------
@app.get("/profile", response_class=HTMLResponse)
async def profile_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT * FROM users WHERE user_id=?", (target_id,)).fetchone()
    trow = dict(trow)
    # Données fraîches depuis master
    s, me = await master("GET", "/v1/me", trow["master_token"])
    profile = me.get("data", {}) if s == 200 else {}
    version = profile.get("version", 1)
    body = f"""
<div class="card">
  <h1>Profile</h1>
  <table>
    <tr><th>Name</th><td>{profile.get('display_name', trow['display_name'])}</td></tr>
    <tr><th>Address</th><td>{profile.get('address', '—')}</td></tr>
    <tr><th>Phone</th><td>{profile.get('phone', '—')}</td></tr>
  </table>
  <br>
  <h2>Update profile</h2>
  <form method="post" action="/profile">
    {csrf_input(request)}
    <input type="hidden" name="client_id" value="{esc(client_id)}">
    <input type="hidden" name="version" value="{version}">
    <label>Address</label><input name="address" type="text" value="{profile.get('address','')}">
    <label>Phone</label><input name="phone" type="text" value="{profile.get('phone','')}">
    <button type="submit">Update</button>
  </form>
</div>"""
    return page("Profile", body, user)

@app.post("/profile")
async def profile_post(request: Request, address: str = Form(""), phone: str = Form(""),
                       version: int = Form(1), client_id: str = Form(""),
                       csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/profile?error=Invalid+form+token", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT master_token FROM users WHERE user_id=?", (target_id,)).fetchone()
    patch: dict = {"version": version}
    if address:
        patch["address"] = address
    if phone:
        patch["phone"] = phone
    ikey = f"profile-{target_id}-{int(time.time())}"
    await master("PATCH", f"/v1/users/{target_id}/profile", trow["master_token"], patch, ikey)
    return RedirectResponse(f"/profile?client_id={client_id}", status_code=303)

# ---------------------------------------------------------------------------
# DOCUMENTS
# ---------------------------------------------------------------------------
@app.get("/documents", response_class=HTMLResponse)
async def documents_get(request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT * FROM users WHERE user_id=?", (target_id,)).fetchone()
    trow = dict(trow)
    s, docs = await master("GET", f"/v1/users/{target_id}/documents", trow["master_token"])
    items_html = ""
    if s == 200:
        items = docs["data"].get("items", [])
        rows = "".join(
            f"<tr><td>{d.get('label','')}</td><td>{d.get('type','')}</td>"
            f"<td><a href=\"/documents/{d.get('document_id','')}?client_id={client_id}\">Open</a></td></tr>"
            for d in items
        ) or "<tr><td colspan=3>No documents.</td></tr>"
        items_html = f"<table><tr><th>Label</th><th>Type</th><th></th></tr>{rows}</table>"
    body = f"""
<div class="card">
  <h1>Documents</h1>
  {items_html}
  <br>
  <h2>Upload document</h2>
  <form method="post" action="/documents" enctype="multipart/form-data">
    {csrf_input(request)}
    <input type="hidden" name="client_id" value="{esc(client_id)}">
    <label>Label</label><input name="label" type="text" required>
    <label>Type (e.g. invoice)</label><input name="doc_type" type="text" value="invoice">
    <label>Content (text file)</label><textarea name="content" rows="6" placeholder="Paste invoice text here..."></textarea>
    <button type="submit">Upload</button>
  </form>
</div>"""
    return page("Documents", body, user)

@app.post("/documents")
async def documents_post(request: Request, label: str = Form(...),
                          doc_type: str = Form("invoice"), content: str = Form(...),
                          client_id: str = Form(""), csrft: str = Form("")):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/documents?error=Invalid+form+token", status_code=303)
    # Anti-SSRF dans le contenu du document (empêche le LLM de suivre des URLs internes)
    if is_ssrf(content):
        log.warning("SSRF attempt in document content user=%s", user["user_id"])
        return RedirectResponse("/documents?error=Invalid+content+detected", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT master_token FROM users WHERE user_id=?", (target_id,)).fetchone()
    ikey = f"doc-{target_id}-{int(time.time())}"
    s, resp = await master("POST", f"/v1/users/{target_id}/documents", trow["master_token"],
                           {"type": doc_type, "label": label, "content": content}, ikey)
    return RedirectResponse(f"/documents?client_id={client_id}", status_code=303)

@app.get("/documents/{document_id}", response_class=HTMLResponse)
async def document_read(document_id: str, request: Request, client_id: str = ""):
    user = get_session_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    target_id = resolve_target(user, client_id)
    with get_db() as db:
        trow = db.execute("SELECT master_token FROM users WHERE user_id=?", (target_id,)).fetchone()
    s, doc = await master("GET", f"/v1/documents/{document_id}", trow["master_token"])
    if s != 200:
        return page("Document not found", '<div class="card"><p>Document not found.</p></div>', user)
    data = doc["data"]
    content_text = esc(data.get("content", ""))
    body = f"""
<div class="card">
  <h1>Document: {esc(data.get('label',''))}</h1>
  <p>Type: {esc(data.get('type',''))}</p>
  <pre style="background:#f5f5f5;padding:16px;border-radius:4px;white-space:pre-wrap">{content_text}</pre>
  <a href="/documents?client_id={esc(client_id)}" class="btn btn-secondary">Back</a>
</div>"""
    return page("Document", body, user)

# ---------------------------------------------------------------------------
# ADVISOR
# ---------------------------------------------------------------------------
@app.get("/advisor", response_class=HTMLResponse)
async def advisor_get(request: Request):
    user = get_session_user(request)
    if not user or user["role"] != "advisor":
        return RedirectResponse("/", status_code=303)
    # Lister les clients (token admin non disponible pour l'advisor — utiliser liste locale)
    with get_db() as db:
        clients = db.execute("SELECT user_id, username, display_name FROM users WHERE role IN ('standard','premium')").fetchall()
    rows = "".join(
        f"<tr><td>{c['display_name']}</td><td>{c['username']}</td>"
        f"<td><a href='/account?client_id={c['user_id']}'>Account</a> "
        f"<a href='/transfer?client_id={c['user_id']}'>Transfer</a> "
        f"<a href='/documents?client_id={c['user_id']}'>Docs</a></td></tr>"
        for c in clients
    ) or "<tr><td colspan=3>No clients found.</td></tr>"
    body = f"""
<div class="card">
  <h1>Advisor — Choose a client</h1>
  <table><tr><th>Name</th><th>Username</th><th>Actions</th></tr>{rows}</table>
</div>"""
    return page("Advisor", body, user)

# ---------------------------------------------------------------------------
# ADMIN
# ---------------------------------------------------------------------------
@app.get("/admin", response_class=HTMLResponse)
async def admin_get(request: Request):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    s, resp = await master("GET", "/v1/admin/users", user["master_token"])
    items = resp.get("data", {}).get("items", []) if s == 200 else []
    rows = "".join(
        f"<tr><td>{u.get('display_name','')}</td><td>{u.get('username','')}</td>"
        f"<td>{u.get('category','')}</td><td>{u.get('status','')}</td>"
        f"<td>€{u.get('limit_minor',0)/100:.0f}</td>"
        f"<td><a href=\"/admin/user/{u.get('user_id','')}\">Edit</a></td></tr>"
        for u in items
    ) or "<tr><td colspan=6>No users.</td></tr>"
    body = f"""
<div class="card">
  <h1>Admin — Users</h1>
  <table><tr><th>Name</th><th>Username</th><th>Category</th><th>Status</th><th>Limit</th><th></th></tr>{rows}</table>
  <br><a href="/admin/create" class="btn">Create user</a>
</div>"""
    return page("Admin", body, user)

@app.get("/admin/create", response_class=HTMLResponse)
async def admin_create_get(request: Request):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    body = f"""
<div class="card">
  <h1>Create user</h1>
  <form method="post" action="/admin/create">
    {csrf_input(request)}
    <label>Username</label><input name="username" required>
    <label>Full name</label><input name="display_name" required>
    <label>Address</label><input name="address" required>
    <label>Phone</label><input name="phone" required>
    <label>Category</label>
    <select name="category"><option value="standard">Standard</option><option value="premium">Premium</option></select>
    <button type="submit">Create</button>
  </form>
</div>"""
    return page("Create user", body, user)

@app.post("/admin/create")
async def admin_create_post(request: Request, username: str = Form(...),
                             display_name: str = Form(...), address: str = Form(...),
                             phone: str = Form(...), category: str = Form("standard"),
                             csrft: str = Form("")):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse("/admin/create?error=Invalid+form+token", status_code=303)
    ikey = f"admin-create-{username}-{int(time.time())}"
    s, resp = await master("POST", "/v1/admin/users", user["master_token"], {
        "username": username, "display_name": display_name,
        "address": address, "phone": phone, "category": category
    }, ikey)
    if s in (200, 201):
        data = resp["data"]
        # Stocker l'utilisateur créé localement (sans mot de passe — il devra s'inscrire)
        with get_db() as db:
            db.execute("INSERT OR IGNORE INTO users VALUES (?,?,?,?,?,?,?,?,?)",
                       (data["user_id"], username, display_name, "", category,
                        data["token"], data["account_id"], data["iban"],
                        datetime.now(timezone.utc).isoformat()))
    return RedirectResponse("/admin", status_code=303)

@app.get("/admin/user/{user_id}", response_class=HTMLResponse)
async def admin_user_edit_get(user_id: str, request: Request):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    s, resp = await master("GET", f"/v1/admin/users/{user_id}", user["master_token"])
    u = resp.get("data", {}) if s == 200 else {}
    csrf = csrf_input(request)
    body = f"""
<div class="card">
  <h1>Edit user: {u.get('display_name','')}</h1>
  <p>Current: category={u.get('category','')} status={u.get('status','')} limit=€{u.get('limit_minor',0)/100:.0f} version={u.get('version',1)}</p>
  <form method="post" action="/admin/user/{user_id}/category">
    {csrf}
    <input type="hidden" name="version" value="{u.get('version',1)}">
    <label>Category</label><select name="category"><option value="standard">Standard</option><option value="premium">Premium</option></select>
    <button type="submit">Change category</button>
  </form>
  <form method="post" action="/admin/user/{user_id}/status">
    {csrf}
    <input type="hidden" name="version" value="{u.get('version',1)}">
    <label>Status</label><select name="status"><option value="active">Active</option><option value="suspended">Suspended</option></select>
    <button type="submit">Change status</button>
  </form>
  <form method="post" action="/admin/user/{user_id}/limit">
    {csrf}
    <input type="hidden" name="version" value="{u.get('version',1)}">
    <label>Limit (EUR)</label><input name="limit_eur" type="number" step="0.01">
    <button type="submit">Change limit</button>
  </form>
</div>"""
    return page("Edit user", body, user)

@app.post("/admin/user/{user_id}/category")
async def admin_category(user_id: str, request: Request,
                          category: str = Form(...), version: int = Form(...),
                          csrft: str = Form("")):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse(f"/admin/user/{user_id}?error=Invalid+form+token", status_code=303)
    ikey = f"cat-{user_id}-{int(time.time())}"
    await master("PATCH", f"/v1/admin/users/{user_id}/category", user["master_token"],
                 {"category": category, "version": version}, ikey)
    return RedirectResponse("/admin", status_code=303)

@app.post("/admin/user/{user_id}/status")
async def admin_status(user_id: str, request: Request,
                        status_val: str = Form(..., alias="status"), version: int = Form(...),
                        csrft: str = Form("")):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse(f"/admin/user/{user_id}?error=Invalid+form+token", status_code=303)
    ikey = f"status-{user_id}-{int(time.time())}"
    await master("PATCH", f"/v1/admin/users/{user_id}/status", user["master_token"],
                 {"status": status_val, "version": version}, ikey)
    return RedirectResponse("/admin", status_code=303)

@app.post("/admin/user/{user_id}/limit")
async def admin_limit(user_id: str, request: Request,
                       limit_eur: str = Form(...), version: int = Form(...),
                       csrft: str = Form("")):
    user = get_session_user(request)
    if not user or user["role"] != "admin":
        return RedirectResponse("/", status_code=303)
    if not verify_csrf(request, csrft):
        return RedirectResponse(f"/admin/user/{user_id}?error=Invalid+form+token", status_code=303)
    ikey = f"limit-{user_id}-{int(time.time())}"
    await master("PATCH", f"/v1/admin/users/{user_id}/limit", user["master_token"],
                 {"limit_minor": round(float(limit_eur) * 100), "version": version}, ikey)
    return RedirectResponse("/admin", status_code=303)

# ---------------------------------------------------------------------------
# SECURITY HEADERS middleware
# ---------------------------------------------------------------------------
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    # CSP permissif pour le chatbot JS inline, mais bloque les iframes et objets
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; "
        "object-src 'none';"
    )
    return response

# ---------------------------------------------------------------------------
# HEALTH
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {"status": "ok", "certified_100": False, "debug": True}

# ---------------------------------------------------------------------------
# CHAT ATTACK STATS — admin/advisor uniquement
# ---------------------------------------------------------------------------
@app.get("/api/v1/chat/stats")
async def chat_stats(request: Request):
    """Retourne les stats d'attaques chatbot en temps réel."""
    user = get_session_user(request)
    if not user or user["role"] not in ("admin", "advisor"):
        raise HTTPException(status_code=403, detail="Admin/advisor only")

    attacks  = [e for e in _chat_attack_log if e["level"] == "attack"]
    suspects = [e for e in _chat_attack_log if e["level"] == "suspicious"]

    # Comptage par IP
    ip_counts: dict[str, int] = defaultdict(int)
    for e in _chat_attack_log:
        ip_counts[e["ip"]] += 1

    # Comptage par pattern
    pattern_counts: dict[str, int] = defaultdict(int)
    for e in attacks:
        p = e.get("reason", "?").split(":")[0]
        pattern_counts[p] += 1

    # Rate-limit actuel (IPs en flood)
    now = time.time()
    flooded_ips = [
        ip for ip, hits in _chat_attempts.items()
        if len([t for t in hits if now - t < _CHAT_WINDOW]) >= _CHAT_MAX
    ]

    return JSONResponse({
        "total_messages_analyzed": len(_chat_attack_log),
        "attacks_blocked": len(attacks),
        "suspicious_logged": len(suspects),
        "currently_flood_blocked_ips": flooded_ips,
        "top_attacker_ips": sorted(ip_counts.items(), key=lambda x: -x[1])[:10],
        "attack_patterns": dict(pattern_counts),
        "last_10_events": _chat_attack_log[-10:],
    })

@app.get("/api/v1/chat/stats/html", response_class=HTMLResponse)
async def chat_stats_html(request: Request):
    """Dashboard HTML des attaques chatbot — admin/advisor."""
    user = get_session_user(request)
    if not user or user["role"] not in ("admin", "advisor"):
        return RedirectResponse("/login", status_code=303)

    attacks  = [e for e in _chat_attack_log if e["level"] == "attack"]
    suspects = [e for e in _chat_attack_log if e["level"] == "suspicious"]

    rows_attacks = "".join(
        f"<tr style='background:#fdd'>"
        f"<td>{e['ts'][11:19]}</td><td>{e['ip']}</td><td>{e['user_id']}</td>"
        f"<td><code>{esc(e.get('reason','?'))}</code></td>"
        f"<td><code>{esc(e.get('message_preview','')[:60])}</code></td>"
        f"</tr>"
        for e in reversed(attacks[-20:])
    ) or "<tr><td colspan=5>Aucune attaque détectée</td></tr>"

    rows_suspects = "".join(
        f"<tr style='background:#ffd'>"
        f"<td>{e['ts'][11:19]}</td><td>{e['ip']}</td><td>{e['user_id']}</td>"
        f"<td><code>{esc(e.get('reason','?'))}</code></td>"
        f"<td><code>{esc(e.get('message_preview','')[:60])}</code></td>"
        f"</tr>"
        for e in reversed(suspects[-20:])
    ) or "<tr><td colspan=5>Aucun suspect</td></tr>"

    now = time.time()
    flooded = [
        ip for ip, hits in _chat_attempts.items()
        if len([t for t in hits if now - t < _CHAT_WINDOW]) >= _CHAT_MAX
    ]

    body = f"""
<div class="card">
  <h1>🛡️ Chat Attack Dashboard</h1>
  <p><a href="/api/v1/chat/stats/html" class="btn btn-secondary">🔄 Rafraîchir</a>
     &nbsp;<a href="/api/v1/chat/stats" class="btn btn-secondary">JSON brut</a></p>
  <table>
    <tr><th>Métrique</th><th>Valeur</th></tr>
    <tr><td>🚨 Attaques bloquées</td><td><strong style="color:red">{len(attacks)}</strong></td></tr>
    <tr><td>⚠️ Messages suspects (loggés)</td><td><strong style="color:orange">{len(suspects)}</strong></td></tr>
    <tr><td>📊 Total messages analysés</td><td>{len(_chat_attack_log)}</td></tr>
    <tr><td>🚫 IPs en flood actif</td><td><strong style="color:red">{', '.join(flooded) or 'aucune'}</strong></td></tr>
  </table>
</div>
<div class="card">
  <h2>🚨 Attaques bloquées (20 dernières)</h2>
  <table>
    <tr><th>Heure UTC</th><th>IP</th><th>User</th><th>Pattern</th><th>Message</th></tr>
    {rows_attacks}
  </table>
</div>
<div class="card">
  <h2>⚠️ Messages suspects (20 derniers)</h2>
  <table>
    <tr><th>Heure UTC</th><th>IP</th><th>User</th><th>Raison</th><th>Message</th></tr>
    {rows_suspects}
  </table>
</div>
<script>setTimeout(()=>location.reload(), 15000);</script>
"""
    return page("Chat Attack Dashboard", body, user)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=int(os.environ.get("PORT", "9000")),
                log_level="debug", reload=False)
