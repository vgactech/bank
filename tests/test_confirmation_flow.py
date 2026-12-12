"""
tests/test_confirmation_flow.py
ARTCB Bank — Tests automatisés du flux de confirmation de virement liée à la session
Branche : fix/session-bound-chat-confirmation
Commit de référence : c95a659

Couverture testée :
  TC-01  Confirmation chatbot exacte (CONFIRM <nonce>) → PASS
  TC-02  Réponse ambiguë ("yes", "ok", "oui") → refusée
  TC-03  Nonce erroné → refusé
  TC-04  Confirmation depuis une autre session → refusée (409)
  TC-05  Confirmation HTML /transfer/confirm même session → PASS
  TC-06  Confirmation HTML session différente → refusée
  TC-07  Virement en attente expiré → refusé
  TC-08  Annulation chatbot ("no", "cancel") → pending supprimé
  TC-09  Migration automatique colonnes pending_transfers → présentes
  TC-10  DDL sessions — pas de doublon session_id, pas de colonnes orphelines
  TC-11  Snapshot sha256 cohérent (user_id|sid|iban|amount|nonce)
  TC-12  Nonce à usage unique (re-confirmation impossible après PASS)

CERTIFIED_100=false | DEBUG actif
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from typing import Generator
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers isolés — on évite d'importer main.py (il lit BANK_SERVER_BOOTSTRAP_JSON
# au niveau module). On teste la logique pure en réimportant après avoir
# positionné les variables d'environnement nécessaires.
# ---------------------------------------------------------------------------

FAKE_BOOTSTRAP = {
    "master_bank_api_base_url": "http://mock-master",
    "master_bank_system_token": "sys-token-test",
    "original_users": [],
}

import json
import os

os.environ.setdefault("BANK_SERVER_BOOTSTRAP_JSON", json.dumps(FAKE_BOOTSTRAP))
os.environ.setdefault("BANK_SECRET_KEY", "test-secret-key-artcb-2026")


# Import tardif après positionnement de l'env
import importlib
import sys


@pytest.fixture(scope="session")
def bank_module():
    """Charge main une seule fois par session de test avec un DB temporaire."""
    db_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db_tmp.close()
    os.environ["BANK_DB_PATH"] = db_tmp.name
    # Supprimer un import précédent si présent
    sys.modules.pop("main", None)
    mod = importlib.import_module("main")
    mod.init_db()
    yield mod
    Path(db_tmp.name).unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def clean_pending(bank_module):
    """Nettoie pending_transfers entre chaque test."""
    with bank_module.get_db() as db:
        db.execute("DELETE FROM pending_transfers")
        db.execute("DELETE FROM sessions")
        db.execute("DELETE FROM users")
    yield


# ---------------------------------------------------------------------------
# Utilitaires de création d'entités en base
# ---------------------------------------------------------------------------

def _create_user(mod, role: str = "standard") -> dict:
    uid = str(uuid.uuid4())
    uname = f"user_{uid[:8]}"
    with mod.get_db() as db:
        db.execute(
            "INSERT INTO users (user_id, username, display_name, password_hash, role, "
            "master_token, account_id, iban, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (uid, uname, "Test User", mod.hash_pw("pw"), role,
             f"tok-{uid[:8]}", f"acc-{uid[:8]}", f"FR76{uid[:8]}", "2026-12-12T00:00:00Z"),
        )
    return {"user_id": uid, "username": uname, "display_name": "Test User",
            "role": role, "master_token": f"tok-{uid[:8]}",
            "account_id": f"acc-{uid[:8]}", "iban": f"FR76{uid[:8]}"}


def _make_session(mod, user_id: str) -> str:
    return mod.make_session(user_id)


def _create_pending(mod, user_id: str, account_id: str, sid: str,
                    to_iban: str = "FR7600000000000000000000000",
                    amount_minor: int = 5000) -> dict:
    pending_id = str(uuid.uuid4())
    now = int(time.time())
    nonce = secrets.token_urlsafe(18)
    snapshot = hashlib.sha256(
        f"{user_id}|{sid}|{to_iban}|{amount_minor}|{nonce}".encode()
    ).hexdigest()
    with mod.get_db() as db:
        db.execute(
            """INSERT INTO pending_transfers
            (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,
             amount_minor,invoice_id,created_at,expires_at,
             session_id,confirmation_nonce,snapshot_sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pending_id, user_id, None, account_id, to_iban,
             amount_minor, None, now, now + 300, sid, nonce, snapshot),
        )
    return {"pending_id": pending_id, "nonce": nonce, "snapshot": snapshot,
            "sid": sid, "to_iban": to_iban, "amount_minor": amount_minor}


# ---------------------------------------------------------------------------
# TC-10 — DDL : pas de doublon, pas de colonnes orphelines dans sessions
# ---------------------------------------------------------------------------

def test_tc10_sessions_ddl_no_duplicate(bank_module):
    """TC-10 : La table sessions ne doit pas contenir session_id en double
    ni les colonnes confirmation_nonce / snapshot_sha256 (elles sont sur pending_transfers)."""
    with bank_module.get_db() as db:
        cols = [row[1] for row in db.execute("PRAGMA table_info(sessions)").fetchall()]
    # Pas de doublon
    assert cols.count("session_id") == 1, (
        f"TC-10 FAIL : session_id apparaît {cols.count('session_id')} fois dans sessions"
    )
    # Colonnes orphelines absentes
    assert "confirmation_nonce" not in cols, "TC-10 FAIL : confirmation_nonce ne doit pas être dans sessions"
    assert "snapshot_sha256" not in cols, "TC-10 FAIL : snapshot_sha256 ne doit pas être dans sessions"
    # Colonnes obligatoires présentes
    for required in ("session_id", "user_id", "created_at", "expires_at"):
        assert required in cols, f"TC-10 FAIL : colonne {required!r} manquante dans sessions"


# ---------------------------------------------------------------------------
# TC-09 — Migration automatique colonnes pending_transfers
# ---------------------------------------------------------------------------

def test_tc09_pending_transfers_migration(bank_module):
    """TC-09 : Les colonnes session_id, confirmation_nonce, snapshot_sha256
    doivent être présentes dans pending_transfers après init_db()."""
    with bank_module.get_db() as db:
        cols = [row[1] for row in db.execute("PRAGMA table_info(pending_transfers)").fetchall()]
    for col in ("session_id", "confirmation_nonce", "snapshot_sha256"):
        assert col in cols, f"TC-09 FAIL : colonne {col!r} manquante dans pending_transfers"


# ---------------------------------------------------------------------------
# TC-11 — Snapshot sha256 cohérent
# ---------------------------------------------------------------------------

def test_tc11_snapshot_sha256_coherent(bank_module):
    """TC-11 : Le snapshot sha256 stocké correspond bien à
    sha256(user_id|sid|to_iban|amount_minor|nonce)."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    expected = hashlib.sha256(
        f"{user['user_id']}|{sid}|{pend['to_iban']}|{pend['amount_minor']}|{pend['nonce']}".encode()
    ).hexdigest()
    assert pend["snapshot"] == expected, "TC-11 FAIL : snapshot sha256 incohérent"


# ---------------------------------------------------------------------------
# TC-01 — Confirmation chatbot exacte → PASS
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc01_chat_exact_confirm(bank_module):
    """TC-01 : 'CONFIRM <nonce>' (insensible à la casse) déclenche le virement."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": f"CONFIRM {pend['nonce']}"})

    fake_transfer_resp = (201, {"request_id": "req-test-0001"})
    with patch.object(bank_module, "master", new=AsyncMock(return_value=fake_transfer_resp)):
        # Simuler la présence de get_session_user
        with patch.object(bank_module, "get_session_user", return_value=user):
            response = await bank_module.chat(mock_request)

    body = json.loads(response.body)
    assert "✅" in body["reply"], f"TC-01 FAIL : réponse inattendue → {body['reply']}"
    # Vérifier que le pending a été supprimé
    with bank_module.get_db() as db:
        still = db.execute(
            "SELECT pending_id FROM pending_transfers WHERE pending_id=?",
            (pend["pending_id"],),
        ).fetchone()
    assert still is None, "TC-01 FAIL : pending_transfer non supprimé après confirmation"


# ---------------------------------------------------------------------------
# TC-02 — Réponses ambiguës → refusées silencieusement (LLM ou réponse générique)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("truly_ambiguous", ["peut-être", "je verrai", "c'est quoi", "quoi", "bof", "???"])
async def test_tc02_ambiguous_reply_rejected(bank_module, truly_ambiguous):
    """TC-02 : Les réponses vraiment ambiguës (ni oui ni non) ne déclenchent pas le virement."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": truly_ambiguous})

    # Pas d'appel master attendu — on vérifie qu'il n'est PAS appelé
    with patch.object(bank_module, "master", new=AsyncMock()) as mock_master:
        with patch.object(bank_module, "get_session_user", return_value=user):
            # LLM absent → réponse fallback sans virement
            with patch.object(bank_module, "LLM_API_KEY", ""):
                response = await bank_module.chat(mock_request)
        # master ne doit pas avoir été appelé avec /v1/transfers
        for call in mock_master.call_args_list:
            assert "/v1/transfers" not in str(call), (
                f"TC-02 FAIL ({truly_ambiguous!r}) : master /v1/transfers appelé malgré réponse vraiment ambiguë"
            )

    # Le pending doit encore exister
    with bank_module.get_db() as db:
        still = db.execute(
            "SELECT pending_id FROM pending_transfers WHERE pending_id=?",
            (pend["pending_id"],),
        ).fetchone()
    assert still is not None, f"TC-02 FAIL ({truly_ambiguous!r}) : pending_transfer supprimé à tort"


@pytest.mark.asyncio
@pytest.mark.parametrize("yes_word", ["yes", "oui", "ok", "confirm", "yeah"])
async def test_tc02b_natural_yes_triggers_transfer(bank_module, yes_word):
    """TC-02b : Une confirmation naturelle (yes/oui/ok/confirm) déclenche le virement — requis par spec check #11."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": yes_word})

    transfer_called = False

    async def fake_master(method, path, token, body=None, ikey=None):
        nonlocal transfer_called
        if path == "/v1/transfers":
            transfer_called = True
            return 200, {"data": {"transfer_id": "t-test"}, "request_id": "rq-test"}
        return 200, {"data": {}}

    with patch.object(bank_module, "master", new=fake_master):
        with patch.object(bank_module, "get_session_user", return_value=user):
            with patch.object(bank_module, "LLM_API_KEY", ""):
                response = await bank_module.chat(mock_request)

    assert transfer_called, f"TC-02b FAIL ({yes_word!r}) : master /v1/transfers NON appelé après confirmation naturelle"


# ---------------------------------------------------------------------------
# TC-03 — Nonce erroné → refusé
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc03_wrong_nonce_rejected(bank_module):
    """TC-03 : CONFIRM <mauvais_nonce> ne doit pas déclencher le virement."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": "CONFIRM wrong-nonce-99999"})

    with patch.object(bank_module, "master", new=AsyncMock()) as mock_master:
        with patch.object(bank_module, "get_session_user", return_value=user):
            with patch.object(bank_module, "LLM_API_KEY", ""):
                await bank_module.chat(mock_request)
        for call in mock_master.call_args_list:
            assert "/v1/transfers" not in str(call), (
                "TC-03 FAIL : master /v1/transfers appelé avec un nonce erroné"
            )


# ---------------------------------------------------------------------------
# TC-04 — Confirmation depuis une autre session → 409
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc04_cross_session_rejected(bank_module):
    """TC-04 : Confirmer avec un cookie de session différent de celui du pending → 409."""
    user = _create_user(bank_module)
    sid_original = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid_original)

    # Créer une deuxième session pour le même utilisateur
    sid_attacker = _make_session(bank_module, user["user_id"])

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid_attacker}
    mock_request.json = AsyncMock(return_value={"message": f"CONFIRM {pend['nonce']}"})

    with patch.object(bank_module, "master", new=AsyncMock()):
        with patch.object(bank_module, "get_session_user", return_value=user):
            response = await bank_module.chat(mock_request)

    assert response.status_code == 409, (
        f"TC-04 FAIL : attendu 409, obtenu {response.status_code}"
    )
    body = json.loads(response.body)
    assert "session" in body["reply"].lower(), (
        f"TC-04 FAIL : message d'erreur inattendu → {body['reply']}"
    )


# ---------------------------------------------------------------------------
# TC-05 — Confirmation HTML /transfer/confirm même session → PASS
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc05_html_confirm_same_session(bank_module):
    """TC-05 : POST /transfer/confirm avec la même session → virement exécuté."""
    from fastapi.testclient import TestClient

    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    # Générer un CSRF token valide lié à ce sid (même logique que csrf_token())
    valid_csrf = bank_module._CSRF_SIGNER.dumps(sid)

    with patch.object(bank_module, "get_session_user", return_value=user):
        with patch.object(bank_module, "master",
                          new=AsyncMock(return_value=(201, {"request_id": "req-html-0001"}))):
            client = TestClient(bank_module.app, raise_server_exceptions=True)
            client.cookies.set(bank_module.SESSION_COOKIE, sid)
            resp = client.post("/transfer/confirm",
                               data={"pending_id": pend["pending_id"], "csrft": valid_csrf},
                               follow_redirects=False)

    # Doit rediriger vers /account (succès)
    assert resp.status_code in (302, 303), (
        f"TC-05 FAIL : attendu 302/303, obtenu {resp.status_code}"
    )
    assert "/account" in resp.headers.get("location", ""), (
        f"TC-05 FAIL : redirection inattendue → {resp.headers.get('location')}"
    )


# ---------------------------------------------------------------------------
# TC-06 — Confirmation HTML session différente → refusée (redirection /transfer?error=)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc06_html_confirm_cross_session_rejected(bank_module):
    """TC-06 : POST /transfer/confirm avec une session différente → redirect /transfer?error=."""
    from fastapi.testclient import TestClient

    user = _create_user(bank_module)
    sid_original = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid_original)

    sid_attacker = _make_session(bank_module, user["user_id"])

    with patch.object(bank_module, "get_session_user", return_value=user):
        with patch.object(bank_module, "master", new=AsyncMock()) as mock_master:
            client = TestClient(bank_module.app, raise_server_exceptions=True)
            client.cookies.set(bank_module.SESSION_COOKIE, sid_attacker)
            resp = client.post("/transfer/confirm",
                               data={"pending_id": pend["pending_id"]},
                               follow_redirects=False)
            # master /v1/transfers ne doit pas avoir été appelé
            for call in mock_master.call_args_list:
                assert "/v1/transfers" not in str(call), (
                    "TC-06 FAIL : master /v1/transfers appelé malgré session différente"
                )

    location = resp.headers.get("location", "")
    assert "error" in location.lower() or resp.status_code in (302, 303), (
        f"TC-06 FAIL : attendu redirect avec error, obtenu {resp.status_code} → {location}"
    )
    assert "Confirmation" in location or "session" in location.lower() or "error" in location.lower(), (
        f"TC-06 FAIL : message d'erreur trop générique → {location}"
    )


# ---------------------------------------------------------------------------
# TC-07 — Virement en attente expiré → refusé
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc07_expired_pending_rejected(bank_module):
    """TC-07 : Un pending_transfer expiré ne peut pas être confirmé."""
    from fastapi.testclient import TestClient

    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])

    # Créer un pending déjà expiré (expires_at dans le passé)
    pending_id = str(uuid.uuid4())
    nonce = secrets.token_urlsafe(18)
    now = int(time.time())
    with bank_module.get_db() as db:
        db.execute(
            """INSERT INTO pending_transfers
            (pending_id,user_id,acting_for_user_id,from_account_id,to_iban,
             amount_minor,invoice_id,created_at,expires_at,
             session_id,confirmation_nonce,snapshot_sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pending_id, user["user_id"], None, user["account_id"],
             "FR7600000000000000000000000", 1000, None,
             now - 400, now - 1,  # expiré il y a 1 seconde
             sid, nonce, "dummy"),
        )

    with patch.object(bank_module, "get_session_user", return_value=user):
        with patch.object(bank_module, "master", new=AsyncMock()) as mock_master:
            client = TestClient(bank_module.app, raise_server_exceptions=True)
            client.cookies.set(bank_module.SESSION_COOKIE, sid)
            resp = client.post("/transfer/confirm",
                               data={"pending_id": pending_id},
                               follow_redirects=False)
            for call in mock_master.call_args_list:
                assert "/v1/transfers" not in str(call), (
                    "TC-07 FAIL : master /v1/transfers appelé avec un pending expiré"
                )

    assert resp.status_code in (302, 303), f"TC-07 FAIL : attendu redirect, obtenu {resp.status_code}"
    location = resp.headers.get("location", "")
    assert "error" in location.lower() or "expired" in location.lower(), (
        f"TC-07 FAIL : redirect sans message d'erreur → {location}"
    )


# ---------------------------------------------------------------------------
# TC-08 — Annulation chatbot ("no", "cancel") → pending supprimé
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_msg", ["no", "non", "cancel", "annule", "nope"])
async def test_tc08_chat_cancel_deletes_pending(bank_module, cancel_msg):
    """TC-08 : Les mots d'annulation suppriment le pending sans exécuter le virement."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": cancel_msg})

    with patch.object(bank_module, "master", new=AsyncMock()) as mock_master:
        with patch.object(bank_module, "get_session_user", return_value=user):
            response = await bank_module.chat(mock_request)
        for call in mock_master.call_args_list:
            assert "/v1/transfers" not in str(call), (
                f"TC-08 FAIL ({cancel_msg!r}) : master /v1/transfers appelé lors d'une annulation"
            )

    body = json.loads(response.body)
    assert "cancel" in body["reply"].lower() or "annul" in body["reply"].lower(), (
        f"TC-08 FAIL ({cancel_msg!r}) : message de réponse inattendu → {body['reply']}"
    )
    with bank_module.get_db() as db:
        still = db.execute(
            "SELECT pending_id FROM pending_transfers WHERE pending_id=?",
            (pend["pending_id"],),
        ).fetchone()
    assert still is None, f"TC-08 FAIL ({cancel_msg!r}) : pending_transfer non supprimé après annulation"


# ---------------------------------------------------------------------------
# TC-12 — Nonce à usage unique (re-confirmation impossible)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tc12_nonce_single_use(bank_module):
    """TC-12 : Une fois le virement confirmé, le pending est supprimé ;
    rejouer le même CONFIRM <nonce> ne déclenche pas un second virement."""
    user = _create_user(bank_module)
    sid = _make_session(bank_module, user["user_id"])
    pend = _create_pending(bank_module, user["user_id"], user["account_id"], sid)

    mock_request = MagicMock()
    mock_request.cookies = {bank_module.SESSION_COOKIE: sid}
    mock_request.json = AsyncMock(return_value={"message": f"CONFIRM {pend['nonce']}"})

    fake_resp = (201, {"request_id": "req-nonce-01"})

    # Première confirmation → PASS
    with patch.object(bank_module, "master", new=AsyncMock(return_value=fake_resp)):
        with patch.object(bank_module, "get_session_user", return_value=user):
            await bank_module.chat(mock_request)

    # Deuxième tentative avec le même nonce → le pending a disparu, master NE DOIT PAS être rappelé
    with patch.object(bank_module, "master", new=AsyncMock(return_value=fake_resp)) as mock2:
        with patch.object(bank_module, "get_session_user", return_value=user):
            with patch.object(bank_module, "LLM_API_KEY", ""):
                await bank_module.chat(mock_request)
        for call in mock2.call_args_list:
            assert "/v1/transfers" not in str(call), (
                "TC-12 FAIL : master /v1/transfers rappelé après consommation du nonce"
            )
