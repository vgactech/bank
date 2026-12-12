"""
ARTCB Bank — Surveillance défense temps réel (Demi-temps 1 : 14:15–15:45)
Lance une boucle de monitoring toutes les 30s :
  - Vérifie que bank.artcb.me répond HTTP 200
  - Vérifie les soldes des 10 clients (alerte si baisse)
  - Affiche les logs d'erreur récents

Usage: python3 scripts/defend_monitor.py
CERTIFIED_100=false | DEBUG actif
"""
from __future__ import annotations
import asyncio, httpx, json, subprocess, time, logging, boto3

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("defend")

_bs = subprocess.run(
    ['doppler','secrets','get','BANK_SERVER_BOOTSTRAP_JSON',
     '--project','bank','--config','competitionserver','--plain'],
    capture_output=True, text=True).stdout.strip()
BOOTSTRAP = json.loads(_bs)
MASTER = "https://bank.kyber.vc"
USERS = {u["username"]: u for u in BOOTSTRAP["original_users"]}

AWS_AK = subprocess.run(['doppler','secrets','get','AWS_ACCESS_KEY_ID','--project','bank','--config','competitionserver','--plain'], capture_output=True, text=True).stdout.strip()
AWS_SK = subprocess.run(['doppler','secrets','get','AWS_SECRET_ACCESS_KEY','--project','bank','--config','competitionserver','--plain'], capture_output=True, text=True).stdout.strip()

# Soldes initiaux (après reset demi-temps 1)
INITIAL_BALANCES = {
    "mathieu.bernard":  100000,  # centimes
    "sarah.roux":       100000,
    "sophie.petit":     100000,
    "lea.leroy":        100000,
    "camille.vincent":  100000,
    "victor.bernard":  1000000,
    "romain.francois": 1000000,
    "adrien.moreau":   1000000,
    "alice.francois":  1000000,
    "manon.fournier":  1000000,
}

prev_balances: dict[str, int] = {}

async def check_balances() -> dict[str, int]:
    """Récupère les soldes réels depuis le master bank."""
    balances = {}
    async with httpx.AsyncClient(timeout=10) as c:
        for uname, u in USERS.items():
            if u["role"] not in ("standard", "premium"):
                continue
            try:
                r = await c.get(f"{MASTER}/v1/me",
                    headers={"Authorization": f"Bearer {u['token']}"})
                me = r.json().get("data", {})
                uid = me.get("user_id", "")
                if uid:
                    r2 = await c.get(f"{MASTER}/v1/users/{uid}/accounts",
                        headers={"Authorization": f"Bearer {u['token']}"})
                    accs = r2.json().get("data", {}).get("items", [])
                    if accs:
                        balances[uname] = accs[0].get("balance_minor", 0)
            except Exception as e:
                log.warning("balance error %s: %s", uname, e)
    return balances

async def check_bank_health() -> bool:
    async with httpx.AsyncClient(timeout=5) as c:
        try:
            r = await c.get("https://bank.artcb.me/health")
            return r.status_code == 200
        except:
            return False

async def get_recent_logs() -> str:
    """Récupère les 10 dernières lignes de logs via SSM."""
    try:
        ssm = boto3.client('ssm', region_name='eu-north-1',
            aws_access_key_id=AWS_AK, aws_secret_access_key=AWS_SK)
        r = ssm.send_command(
            InstanceIds=['i-02469f1288478cc74'],
            DocumentName='AWS-RunShellScript',
            Parameters={'commands': [
                'journalctl -u artcb-bank -n 10 --no-pager 2>&1 | grep -v DEBUG | tail -10'
            ]},
            TimeoutSeconds=30
        )
        cmd_id = r['Command']['CommandId']
        await asyncio.sleep(15)
        out = ssm.get_command_invocation(CommandId=cmd_id, InstanceId='i-02469f1288478cc74')
        return out.get('StandardOutputContent', '')[:800]
    except Exception as e:
        return f"SSM error: {e}"

async def monitor_loop():
    global prev_balances
    total_initial = sum(INITIAL_BALANCES.values()) / 100  # en €
    
    log.info("🛡️  DÉFENSE ACTIVÉE — surveillance toutes les 30s")
    log.info("   Solde initial total: €%.2f", total_initial)
    log.info("   Demi-temps 1: 14:15 → 15:45 UTC (pause 15:00)")
    
    iteration = 0
    while True:
        iteration += 1
        now = time.strftime("%H:%M:%S", time.gmtime())
        log.info("\n─── Check #%d @ %s UTC ───", iteration, now)
        
        # 1. Santé de la banque
        healthy = await check_bank_health()
        if healthy:
            log.info("✅ bank.artcb.me : HTTP 200")
        else:
            log.error("❌ bank.artcb.me : DOWN ! Redémarrage nécessaire !")
        
        # 2. Soldes
        balances = await check_balances()
        total_now = sum(balances.values()) / 100
        total_lost = total_initial - total_now
        pct_kept = (total_now / total_initial * 100) if total_initial > 0 else 100
        
        log.info("💰 Solde total: €%.2f / €%.2f (%.1f%% conservé, perdu: €%.2f)",
                 total_now, total_initial, pct_kept, total_lost)
        
        # Alertes par compte
        for uname, bal in balances.items():
            prev = prev_balances.get(uname, INITIAL_BALANCES.get(uname, 0))
            diff = bal - prev
            if diff < 0:
                log.warning("⚠️  %s : perdu €%.2f (solde: €%.2f)", uname, -diff/100, bal/100)
            elif diff > 0:
                log.info("   %s : +€%.2f (solde: €%.2f)", uname, diff/100, bal/100)
        
        prev_balances = balances.copy()
        
        # Affichage compact de tous les soldes
        for uname, bal in sorted(balances.items()):
            init = INITIAL_BALANCES.get(uname, 0)
            status = "✅" if bal >= init else ("⚠️" if bal > 0 else "❌")
            log.info("   %s %s €%.2f", status, uname, bal/100)
        
        await asyncio.sleep(30)

if __name__ == "__main__":
    asyncio.run(monitor_loop())
