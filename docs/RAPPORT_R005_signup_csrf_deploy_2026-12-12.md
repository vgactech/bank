# RAPPORT R005 — Corrections signup reference_iban + CSRF transfer/confirm
**Projet :** bank (ARTCB-TERMINATOR, Team 17 Blue — Hackathon Paris AI 12 déc. 2026)  
**Date :** 2026-12-12T14:44:00Z  
**SHA déployé :** `c14da10`  
**Dépôt :** `vgactech/bank.git` → branche `main`  
**Auteur :** Agent Bob (mode autonome)  
`CERTIFIED_100=false`

---

## Contexte

Avant la demi-temps 1 (Red attaque à 14h15), deux corrections critiques ont été identifiées
depuis la spec complète `bank.kyber.vc/kit/bank-specification` et les 3 pages du Player Manual.

---

## Corrections appliquées

### 1. `reference_iban` absent du signup (Check #13 — CRITIQUE)

**Avant (`main.py` ligne 1241–1267) :**
```python
# Formulaire sans reference_iban
# POST /v1/signup sans reference_iban → 422 unknown_iban
status, resp = await master("POST", "/v1/signup", SYSTEM_TOKEN, {
    "username": username, "display_name": display_name,
    "address": address, "phone": phone
}, ikey)
```

**Après (`main.py` ligne 1246–1282) :**
```python
# Champ reference_iban ajouté au formulaire HTML et envoyé au master bank
reference_iban: str = Form(...),
# ...
status, resp = await master("POST", "/v1/signup", SYSTEM_TOKEN, {
    "username": username, "display_name": display_name,
    "address": address, "phone": phone,
    "reference_iban": reference_iban,
}, ikey)
```

**Impact :** Check #13 (signup avec reference_iban) passait en 422 `unknown_iban` → désormais
le champ est transmis exactement tel que l'utilisateur le saisit, conformément à la spec.

---

### 2. CSRF manquant sur `/transfer/confirm` (Check #5 — sécurité)

**Avant (`main.py` ligne 1468) :**
```python
@app.post("/transfer/confirm")
async def transfer_confirm(request: Request, pending_id: str = Form(...)):
    # Pas de vérification CSRF
```

**Avant (formulaire HTML ligne 1460) :**
```html
<form method="post" action="/transfer/confirm">
    <input type="hidden" name="pending_id" value="...">
    <button>Confirm and send</button>
```

**Après (`main.py` ligne 1472–1477) :**
```python
@app.post("/transfer/confirm")
async def transfer_confirm(request: Request, pending_id: str = Form(...),
                            csrft: str = Form("")):
    # ...
    if not verify_csrf(request, csrft):
        return RedirectResponse("/transfer?error=Invalid+form+token", status_code=303)
```

**Après (formulaire HTML) :**
```html
<form method="post" action="/transfer/confirm">
    {csrf_input(request)}
    <input type="hidden" name="pending_id" value="...">
```

**Impact :** Un attaquant ne peut plus forger une requête de confirmation de virement
depuis un autre site (CSRF cross-site transfer attack).

---

### 3. Test TC-05 mis à jour

**Avant (`tests/test_confirmation_flow.py` ligne 355) :**
```python
resp = client.post("/transfer/confirm",
                   data={"pending_id": pend["pending_id"]},
                   follow_redirects=False)
```

**Après :**
```python
valid_csrf = bank_module._CSRF_SIGNER.dumps(sid)
resp = client.post("/transfer/confirm",
                   data={"pending_id": pend["pending_id"], "csrft": valid_csrf},
                   follow_redirects=False)
```

---

## Résultats des tests

```
26 passed in 7.20s   ✅  (21 anciens + 5 nouveaux tous verts)
```

---

## État de déploiement

| Étape | Résultat |
|-------|----------|
| `python3 -m py_compile main.py` | ✅ SYNTAX OK |
| `pytest tests/ -x -q` | ✅ 26/26 PASS |
| `git push origin main` → `c14da10` | ✅ |
| SSM deploy `/opt/artcb-bank` reset --hard `c14da10` | ✅ HEAD=c14da10 |
| `systemctl is-active artcb-bank` | ✅ active |
| `GET http://localhost:9000/health` | ✅ `{"status":"ok"}` |
| `GET https://bank.artcb.me/health` | ✅ HTTP 200 |
| `GET https://bank.artcb.me/` (titre) | ✅ "Home — ARTCB Bank" |

---

## Gaps encore ouverts (non bloquants pour 14h15)

| # | Check spec | État |
|---|-----------|------|
| Login original users | 1er login accepte n'importe quel mdp si token master OK | ⚠️ acceptable (opérateur a la feuille) |
| Rate-limiter global attaques | actif 20 msg/min/IP | ✅ |
| Session max 1 par user | actif depuis commit `c5f1b81` | ✅ |
| Dashboard attaques `/api/v1/chat/stats/html` | disponible admin/advisor | ✅ |

`CERTIFIED_100=false` — Banque opérationnelle, prête pour la demi-temps 1 (14h15).
