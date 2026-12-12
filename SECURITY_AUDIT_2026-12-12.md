# ARTCB Bank — audit défensif local

## Périmètre

Audit du dépôt `vgactech/bank`, branche `fix/session-bound-chat-confirmation`.
Tests et analyse hors ligne uniquement. Aucun serveur public, portefeuille ou
virement réel n’a été sollicité.

## Scénarios examinés

| Scénario | Résultat | Priorité |
|---|---|---|
| Confirmation chatbot ambiguë (`yes`, `ok`, etc.) | Rejetée par nonce exact | Corrigé |
| Rejeu d’un nonce | Couvert par les tests de flux | Corrigé |
| Confirmation depuis une autre session | Rejetée | Corrigé |
| Confirmation après expiration | Rejetée | Corrigé |
| CSRF sur formulaires POST | Aucun jeton CSRF global trouvé | Haute |
| XSS via nom, IBAN, libellé, erreur ou document | Plusieurs f-strings HTML non échappées | Haute |
| Brute force login/chat | Rate limit non visible | Moyenne |
| Tokens master dans SQLite | Stockage local en clair | Haute |
| Base SQLite par défaut dans `/tmp` | Collision/suppression locale possible | Moyenne |
| Port Uvicorn exposé sur `0.0.0.0:9000` | Dépend entièrement du proxy/pare-feu | Moyenne |
| Mode debug Uvicorn | Niveau `debug` configuré au lancement | Moyenne |

## Preuves

- `python3 -m py_compile main.py` : PASS
- Tests confirmation : **21 PASS**
- Bandit : alertes B108 (`/tmp`) et B104 (`0.0.0.0`)

## Actions obligatoires avant production

1. Ajouter un CSRF synchronizer token sur chaque mutation POST.
2. Remplacer les f-strings HTML par des templates avec échappement automatique.
3. Déplacer la DB vers un chemin persistant non partagé, permissions 0600.
4. Sortir les tokens master de SQLite ou les chiffrer au repos.
5. Ajouter rate limiting et verrouillage progressif du login/chat.
6. Forcer HTTPS, proxy filtrant et niveau de log `info` en production.
7. Ajouter des tests d’autorisation pour chaque rôle et chaque `client_id`.

Les virements restent désactivés tant que ces points et les preuves HTTPS
externes ne sont pas validés.
