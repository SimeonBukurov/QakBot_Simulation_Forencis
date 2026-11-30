"""Northstar Group: strictly benign, reproducible QakBot-like DFIR scenario.

Every computer, user, bank account, IP, process, and attacker action is fictional.
No email, network, OS, Registry, password, or malware operations are performed.
The 'external' copy is a local, explicitly labeled training folder.
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

DURATION = 300
ROOT = Path(__file__).resolve().parent
CASES_ROOT = ROOT / "cases"
ZERO_HASH = "0" * 64
START_BALANCE = 2_500_000_00
EMAIL_HOST = "MAIL-SRV01"
LEDGER_HOST = "FIN-SRV01"
LEDGER_IP = "198.51.100.40"
FAKE_DOMAIN = "update-audit.example"
ACCOUNTS = [
    ("TEST-ACC-1001", "Aurora Retail DEMO", "Търговия", 385_000_00),
    ("TEST-ACC-1002", "Atlas Logistics DEMO", "Логистика", 247_500_00),
    ("TEST-ACC-1003", "Bluebird Distribution DEMO", "Дистрибуция", 118_750_00),
    ("TEST-ACC-1004", "Fjord Wholesale DEMO", "Търговия", 74_600_00),
    ("TEST-ACC-1005", "Meridian Services DEMO", "Услуги", 93_200_00),
    ("TEST-ACC-1006", "NovaCloud DEMO", "ИТ услуги", 163_400_00),
    ("TEST-ACC-1007", "Eclipse Manufacturing DEMO", "Производство", 287_000_00),
    ("TEST-ACC-1008", "Copperline Tech DEMO", "Технологии", 56_900_00),
    ("TEST-ACC-1009", "Silver Coast Imports DEMO", "Внос", 142_600_00),
    ("TEST-ACC-1010", "Helios Infrastructure DEMO", "Инфраструктура", 291_100_00),
]
USERS = [
    {"user_id": "USR-0142", "name": "Елена Георгиева (тест)", "role": "Счетоводител", "host": "FIN-WS01", "ip": "198.51.100.11"},
    {"user_id": "USR-0258", "name": "Петър Николов (тест)", "role": "Финансов анализатор", "host": "FIN-WS02", "ip": "198.51.100.12"},
    {"user_id": "USR-0319", "name": "Мария Петрова (тест)", "role": "Финансов контрол", "host": "FIN-WS03", "ip": "198.51.100.13"},
    {"user_id": "USR-0405", "name": "Иван Иванов (тест)", "role": "ИТ администратор", "host": "IT-WS01", "ip": "198.51.100.14"},
    {"user_id": "USR-0521", "name": "Николай Димитров (тест)", "role": "Фактуриране", "host": "ACC-WS01", "ip": "198.51.100.15"},
]
ACTOR_IPS = ["203.0.113.31", "203.0.113.45", "203.0.113.87"]  # RFC 5737 documentation
FAKE_ATTACHMENTS = ["Invoice_November_Review.zip", "Payment_Confirmation_2026.zip", "Supplier_Statement_Nov.zip"]
TX_FIELDS = ["tx_id", "utc_time", "user_id", "source_ip", "direction", "payee", "amount_cents", "status", "origin", "reference"]


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def money(amount_cents: int) -> str:
    return f"{amount_cents / 100:,.2f} EUR"


def write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class Simulator:
    def __init__(self, cases_root: Path | str | None = None):
        self.cases_root = Path(cases_root or CASES_ROOT)
        self.case_dir: Path | None = None
        self.rng = random.Random()
        self.events: list[dict] = []
        self.transactions: list[dict] = []
        self.accounts: list[dict] = []
        self.plan: list[dict] = []
        self.completed_plan: set[int] = set()
        self.completed_ticks: set[int] = set()
        self.seed: int = 0
        self.start_time: datetime | None = None
        self.elapsed = 0
        self.finished = False
        self.case_id = ""
        self.victim: dict = {}
        self.source_ip = ""
        self.attachment = ""
        self.selected_accounts: list[str] = []
        self.exfil_status = ""
        self.current_phase = "Нормална работа"
        self.balance = START_BALANCE
        self.fraud_total = 0
        self.blocked_total = 0
        self._on_event = None

    def start(self, seed: int | None = None, start_time: datetime | None = None, on_event=None) -> Path:
        self.seed = int(seed if seed is not None else random.SystemRandom().randint(1, 999999999))
        self.rng = random.Random(self.seed)
        self.start_time = start_time or datetime.now(timezone.utc).replace(microsecond=0)
        self.case_id = "NS-" + self.start_time.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:8].upper()
        self.case_dir = self.cases_root / self.case_id
        (self.case_dir / "evidence" / "training_artifacts").mkdir(parents=True, exist_ok=True)
        (self.case_dir / "evidence" / "mock_external_sink").mkdir(parents=True, exist_ok=True)
        (self.case_dir / "reports").mkdir(parents=True, exist_ok=True)
        self.events, self.transactions, self.completed_plan, self.completed_ticks = [], [], set(), set()
        self.elapsed = 0
        self.finished = False
        self.balance = START_BALANCE
        self.fraud_total = self.blocked_total = 0
        self.current_phase = "Нормална работа"
        self._on_event = on_event
        self.victim = self.rng.choice(USERS[:3] + USERS[4:])
        self.source_ip = self.rng.choice(ACTOR_IPS)
        self.attachment = self.rng.choice(FAKE_ATTACHMENTS)
        self.accounts = [
            {"account_id": aid, "owner": owner, "division": division,
             "balance_cents": cents, "currency": "EUR", "real_account": False}
            for aid, owner, division, cents in ACCOUNTS
        ]
        self.selected_accounts = sorted(self.rng.sample([a["account_id"] for a in self.accounts], self.rng.randint(5, 7)))
        self.exfil_status = "LOCAL_SIMULATED_DELIVERY"  # Every case shows >=5 copied mock records in local sink
        with (self.case_dir / "evidence" / "accounts_demo.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(self.accounts[0]))
            writer.writeheader()
            writer.writerows(self.accounts)
        write_json(self.case_dir / "evidence" / "users_demo.json", USERS)
        write_json(self.case_dir / "evidence" / "scenario_config.json", {
            "seed": self.seed, "duration_seconds": DURATION, "case_id": self.case_id,
            "fictional": True, "network_activity_performed": False,
            "accounts_generated": len(self.accounts), "planned_affected_count": len(self.selected_accounts),
            "victim_user_id": self.victim["user_id"], "documentation_ips_only": True,
        })
        self._build_plan()
        self._event(0, "CASE_STARTED", "INFO", "Нормална работа", "Създадено учебно дело; системата обработва фиктивни преводи",
                    actor="SYSTEM", src="APP", target="FIN-SRV01", extra={"duration_seconds": DURATION})
        self._event(1, "USER_LOGIN", "INFO", "Нормална работа", "Успешно влизане в корпоративното приложение",
                    actor=self.victim["user_id"], src=self.victim["ip"], target=self.victim["host"],
                    extra={"role": self.victim["role"], "real_authentication": False})
        self._save_state()
        return self.case_dir

    def _build_plan(self) -> None:
        # Causality is fixed; actor, timestamps, account subset, attachment, and outcome vary by seed.
        t = self.rng.randint(22, 38)
        specs = [
            ("EMAIL_RECEIVED", 0, 0), ("EMAIL_OPENED", 7, 14), ("PROCESS_ALERT", 6, 12),
            ("FILE_MARKER", 4, 8), ("PERSISTENCE_ALERT", 7, 13),
            ("HOST_DISCOVERY", 7, 12), ("CREDENTIAL_ALERT", 5, 10),
            ("DNS_C2_SIMULATED", 8, 15), ("NETWORK_C2_SIMULATED", 4, 8),
            ("LATERAL_ACCESS", 7, 13), ("LEDGER_ACCESS", 6, 11),
        ]
        self.plan = []
        for kind, low, high in specs:
            t += self.rng.randint(low, high)
            self.plan.append({"offset": t, "kind": kind})
        for aid in self.selected_accounts:
            t += self.rng.randint(2, 4)
            self.plan.append({"offset": t, "kind": "ACCOUNT_READ", "account_id": aid})
        for kind, low, high in [
            ("LOCAL_COPY", 3, 7), ("DATA_EGRESS", 8, 14),
            ("BLOCKED_PAYMENT", 7, 12), ("FRAUD_PAYMENT", 5, 9),
            ("RECONCILIATION_ALERT", 5, 10), ("BACKUP_ALERT", 4, 8),
            ("SOC_DETECTION", 8, 15), ("CONTAINMENT", 8, 14), ("RECOVERY", 8, 14)
        ]:
            t += self.rng.randint(low, high)
            self.plan.append({"offset": t, "kind": kind})
        # Ensure all behavior completes well before the mandatory 5-minute endpoint.
        if t > 285:
            scale = 275 / t
            old = 1
            for e in self.plan:
                new = min(275, max(old + 1, round(e["offset"] * scale)))
                e["offset"] = new
                old = new
        self.plan.append({"offset": DURATION, "kind": "FINALIZE"})

    def _at(self, sec: int) -> str:
        assert self.start_time is not None
        return iso(self.start_time + timedelta(seconds=sec))

    def _event(self, offset: int, kind: str, severity: str, stage: str, description: str, *,
               actor: str = "", src: str = "", target: str = "", technique: str = "",
               extra: dict | None = None) -> dict:
        assert self.case_dir
        e = {
            "sequence": len(self.events) + 1,
            "timestamp_utc": self._at(offset), "offset_seconds": offset,
            "event_id": f"EV-{len(self.events)+1:04d}", "case_id": self.case_id,
            "type": kind, "severity": severity, "phase": stage,
            "user_id": actor, "source_ip": src, "target": target,
            "description": description, "mitre_technique": technique,
            "details": extra or {}, "simulation_only": True,
            "previous_hash": self.events[-1]["sha256"] if self.events else ZERO_HASH,
        }
        e["sha256"] = hashlib.sha256(canonical(e)).hexdigest()
        self.events.append(e)
        with (self.case_dir / "evidence" / "audit_events.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
        if self._on_event:
            self._on_event(e)
        return e

    def _transaction(self, sec: int, *, suspicious: str = "") -> None:
        assert self.case_dir
        uid = self.victim["user_id"] if self.rng.random() < 0.3 else self.rng.choice(USERS)["user_id"]
        ip = next(u["ip"] for u in USERS if u["user_id"] == uid)
        if suspicious == "BLOCKED":
            amount = self.rng.randint(3_000_00, 7_000_00)
            payee, status, origin, direction = "UNRECOGNIZED PAYEE - DEMO", "REJECTED", "SYNTHETIC_ATTEMPT", "OUT"
            self.blocked_total += amount
        elif suspicious == "FRAUD":
            amount = self.rng.randint(8_000_00, 19_500_00)
            payee, status, origin, direction = "UNRECOGNIZED PAYEE - DEMO", "SETTLED", "SYNTHETIC_FRAUD", "OUT"
            self.balance -= amount
            self.fraud_total += amount
        else:
            direction = "IN" if self.rng.random() < 0.8 else "OUT"
            amount = self.rng.randint(650_00, 12_500_00)
            payee = self.rng.choice([a["owner"] for a in self.accounts])
            status, origin = "SETTLED", "LEGITIMATE"
            self.balance += amount if direction == "IN" else -amount
        tx = {
            "tx_id": f"TX-{len(self.transactions)+1:05d}", "utc_time": self._at(sec),
            "user_id": uid, "source_ip": ip, "direction": direction, "payee": payee,
            "amount_cents": amount, "status": status, "origin": origin,
            "reference": f"SIM-{len(self.transactions)+1:07d}",
        }
        self.transactions.append(tx)
        self._event(sec, "BANK_TRANSACTION", "HIGH" if suspicious else "INFO",
                    "Финансово въздействие" if suspicious else "Нормална работа",
                    f"{direction} {money(amount)}; {status}; {payee}",
                    actor=uid, src=ip, target=LEDGER_HOST,
                    extra={"tx_id": tx["tx_id"], "amount_cents": amount,
                           "status": status, "origin": origin, "reference": tx["reference"]})
        self._save_transactions()

    def _save_transactions(self):
        assert self.case_dir
        with (self.case_dir / "evidence" / "transactions.csv").open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=TX_FIELDS)
            w.writeheader()
            w.writerows(self.transactions)

    def _save_state(self):
        assert self.case_dir
        write_json(self.case_dir / "evidence" / "state.json", {
            "case_id": self.case_id, "seed": self.seed, "started_utc": iso(self.start_time),
            "elapsed_seconds": self.elapsed, "duration_seconds": DURATION, "finished": self.finished,
            "phase": self.current_phase, "victim_user_id": self.victim["user_id"],
            "entry_ip": self.victim["ip"], "attacker_ip_documentation": self.source_ip,
            "balance_cents": self.balance, "fraud_cents": self.fraud_total,
            "blocked_cents": self.blocked_total, "event_count": len(self.events),
            "affected_account_ids": [e["details"]["account_id"] for e in self.events if e["type"] == "ACCOUNT_READ"],
            "result": self.exfil_status,
        })

    def _do(self, item: dict):
        assert self.case_dir
        s = item["offset"]
        k = item["kind"]
        u = self.victim
        uid = u["user_id"]
        src = u["ip"]
        host = u["host"]
        self.current_phase = {
            "EMAIL_RECEIVED": "Начален достъп", "EMAIL_OPENED": "Начален достъп",
            "PROCESS_ALERT": "Изпълнение", "FILE_MARKER": "Изпълнение",
            "PERSISTENCE_ALERT": "Устойчивост", "HOST_DISCOVERY": "Проучване",
            "CREDENTIAL_ALERT": "Идентификационни данни", "DNS_C2_SIMULATED": "C2",
            "NETWORK_C2_SIMULATED": "C2", "LATERAL_ACCESS": "Странично придвижване",
            "LEDGER_ACCESS": "Достъп до регистъра", "ACCOUNT_READ": "Събиране на данни",
            "LOCAL_COPY": "Локално копиране", "DATA_EGRESS": "Симулирано изтичане",
            "BLOCKED_PAYMENT": "Финансово въздействие", "FRAUD_PAYMENT": "Финансово въздействие",
            "RECONCILIATION_ALERT": "Финансово въздействие", "BACKUP_ALERT": "Нарушена отчетност",
            "SOC_DETECTION": "Откриване", "CONTAINMENT": "Ограничаване",
            "RECOVERY": "Възстановяване", "FINALIZE": "Приключено",
        }[k]
        if k == "EMAIL_RECEIVED":
            headers = {
                "training_only": True, "message_id": f"<training.{self.case_id}@billing.example>",
                "from": "supplier-demo@billing.example", "to_user_id": uid,
                "subject": "Моля, потвърдете приложената фактура (УЧЕБНО)",
                "attachment": self.attachment, "received_utc": self._at(s),
                "source_ip": self.source_ip, "mail_server": EMAIL_HOST,
                "attachment_content_created": False,
            }
            write_json(self.case_dir / "evidence" / "email_headers.json", headers)
            self._event(s, k, "MEDIUM", self.current_phase,
                        f"Фиктивно входящо писмо за {uid} с прикачен файл {self.attachment}",
                        actor=uid, src=self.source_ip, target=EMAIL_HOST,
                        technique="T1566.001", extra={"attachment": self.attachment, "mail_id": headers["message_id"]})
        elif k == "EMAIL_OPENED":
            self._event(s, k, "HIGH", self.current_phase,
                        f"{uid} отваря подозрителна фактура {self.attachment} на {host}",
                        actor=uid, src=src, target=host, technique="T1204",
                        extra={"attachment": self.attachment, "user_action": "OPENED", "real_attachment_executed": False})
        elif k == "PROCESS_ALERT":
            self._event(s, k, "HIGH", self.current_phase,
                        "Синтетичен процесен сигнал: документ -> необичайно дъщерно изпълнение",
                        actor=uid, src=src, target=host, technique="T1059",
                        extra={"parent": "OUTLOOK.EXE", "child": "powershell.exe",
                               "command": "[НЕ Е ИЗПЪЛНЯВАНА КОМАНДА]", "real_process_started": False})
        elif k == "FILE_MARKER":
            file = self.case_dir / "evidence" / "training_artifacts" / "mock_component_marker.txt"
            file.write_text("Учебен маркер. Не е изпълним код и не съдържа зловреден софтуер.\n", encoding="utf-8")
            self._event(s, k, "MEDIUM", self.current_phase,
                        "Създаден е безвреден локален маркер на предполагаем компонент",
                        actor=uid, src=src, target=host,
                        extra={"path": str(file.relative_to(self.case_dir)), "sha256": file_sha(file), "real_malware": False})
        elif k == "PERSISTENCE_ALERT":
            self._event(s, k, "HIGH", self.current_phase,
                        "Синтетичен запис за предполагаема устойчивост в Registry",
                        actor=uid, src=src, target=host, technique="T1547.001",
                        extra={"registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DemoHelper",
                               "actual_registry_change": False})
        elif k == "HOST_DISCOVERY":
            self._event(s, k, "MEDIUM", self.current_phase,
                        f"Отчетено е фиктивно събиране на системна информация от {host}",
                        actor=uid, src=src, target=host, technique="T1082",
                        extra={"OS": "Windows 11 (fictional)", "nearby_hosts": [LEDGER_HOST, EMAIL_HOST], "real_scan": False})
        elif k == "CREDENTIAL_ALERT":
            self._event(s, k, "HIGH", self.current_phase,
                        "Синтетичен сигнал за опит за достъп до тестови идентификационни данни",
                        actor=uid, src=src, target=host, technique="T1555",
                        extra={"mock_credential_ids": ["DEMO-KEY-01", "DEMO-KEY-02"], "real_secrets_accessed": False})
        elif k == "DNS_C2_SIMULATED":
            self._event(s, k, "MEDIUM", self.current_phase,
                        f"Фиктивна DNS заявка към {FAKE_DOMAIN}", actor=uid, src=src,
                        target=FAKE_DOMAIN, technique="T1071.001",
                        extra={"real_dns_query": False, "documentation_domain": True})
        elif k == "NETWORK_C2_SIMULATED":
            self._event(s, k, "HIGH", self.current_phase,
                        f"Фиктивна C2 комуникация {src} -> {self.source_ip}:443",
                        actor=uid, src=src, target=self.source_ip, technique="T1071.001",
                        extra={"port": 443, "bytes_in_scenario": self.rng.randint(900, 4200), "real_network_connection": False})
        elif k == "LATERAL_ACCESS":
            self._event(s, k, "HIGH", self.current_phase,
                        f"Предполагаем логически достъп от {host} към {LEDGER_HOST}",
                        actor=uid, src=src, target=f"{LEDGER_HOST} ({LEDGER_IP})", technique="T1021.002",
                        extra={"protocol_label": "SMB", "real_smb_connection": False})
        elif k == "LEDGER_ACCESS":
            self._event(s, k, "HIGH", self.current_phase,
                        f"Фиктивна заявка към учебния банков регистър на {LEDGER_HOST}",
                        actor=uid, src=src, target=f"{LEDGER_HOST}/{LEDGER_IP}", technique="T1213",
                        extra={"dataset": "DEMO_LEDGER.accounts", "real_database_query": False})
        elif k == "ACCOUNT_READ":
            account = next(a for a in self.accounts if a["account_id"] == item["account_id"])
            self._event(s, k, "HIGH", self.current_phase,
                        f"Прочетен учебен запис {account['account_id']} ({account['owner']})",
                        actor=uid, src=src, target=LEDGER_HOST, technique="T1213",
                        extra={"account_id": account["account_id"], "owner": account["owner"],
                               "balance_cents": account["balance_cents"], "currency": "EUR",
                               "record_type": "synthetic bank account", "real_bank_data": False})
        elif k == "LOCAL_COPY":
            ids = [e["details"]["account_id"] for e in self.events if e["type"] == "ACCOUNT_READ"]
            selected = [a for a in self.accounts if a["account_id"] in ids]
            payload = {"training_only": True, "case_id": self.case_id,
                       "origin": "DEMO_LEDGER.accounts", "account_count": len(selected),
                       "accounts": selected, "sent_via_network": False}
            target = self.case_dir / "evidence" / "training_artifacts" / "copied_accounts.json"
            write_json(target, payload)
            self._event(s, k, "HIGH", self.current_phase,
                        f"Локално копирани {len(selected)} измислени банкови сметки в учебен файл",
                        actor=uid, src=src, target="LOCAL_TRAINING_FILE", technique="T1074.001",
                        extra={"account_ids": ids, "file": str(target.relative_to(self.case_dir)),
                               "sha256": file_sha(target), "actually_copied_locally": True})
        elif k == "DATA_EGRESS":
            copied = self.case_dir / "evidence" / "training_artifacts" / "copied_accounts.json"
            destination = self.case_dir / "evidence" / "mock_external_sink" / "received_accounts.json"
            if self.exfil_status == "LOCAL_SIMULATED_DELIVERY":
                destination.write_bytes(copied.read_bytes())
                file = str(destination.relative_to(self.case_dir))
                transmitted_count = len(self.selected_accounts)
                desc = f"Учебно 'изтичане': копие на {transmitted_count} фиктивни сметки в локална папка mock_external_sink"
            else:
                file, transmitted_count = "", 0
                desc = "Учебен контрол блокира предполагаемото извеждане на сметки"
            self._event(s, k, "HIGH", self.current_phase, desc, actor=uid, src=src,
                        target=self.source_ip, technique="T1041",
                        extra={"documented_external_ip": self.source_ip,
                               "result": self.exfil_status, "simulated_leaked_count": transmitted_count,
                               "simulated_leaked_account_ids": self.selected_accounts if transmitted_count else [],
                               "local_sink_file": file, "real_network_transfer": False,
                               "copied_file_sha256": file_sha(copied)})
        elif k in {"BLOCKED_PAYMENT", "FRAUD_PAYMENT"}:
            self._transaction(s, suspicious="BLOCKED" if k == "BLOCKED_PAYMENT" else "FRAUD")
        elif k == "RECONCILIATION_ALERT":
            self._event(s, k, "HIGH", self.current_phase,
                        "Несъответствие между фиктивни плащания и очакван счетоводен баланс",
                        actor="SOC-0001", src="198.51.100.90", target=LEDGER_HOST,
                        extra={"simulated_fraud_cents": self.fraud_total, "blocked_cents": self.blocked_total})
        elif k == "BACKUP_ALERT":
            self._event(s, k, "MEDIUM", self.current_phase,
                        "Фиктивен сигнал за прекъсната задача по архивиране",
                        actor="SYSTEM", src=LEDGER_IP, target=LEDGER_HOST, technique="T1490",
                        extra={"real_backup_modified": False, "assumed_downtime_minutes": 15})
        elif k == "SOC_DETECTION":
            self._event(s, k, "HIGH", self.current_phase,
                        "SOC установява корелирана аномалия: имейл, процес, регистър, данни и плащания",
                        actor="SOC-0001", src="198.51.100.90", target=host,
                        extra={"trigger_event_ids": [e["event_id"] for e in self.events if e["severity"] == "HIGH"][-8:]})
        elif k == "CONTAINMENT":
            self._event(s, k, "INFO", self.current_phase,
                        "Учебният инцидент е ограничен; не се засягат реални системи",
                        actor="SOC-0001", src="198.51.100.90", target=host,
                        extra={"fictional_isolation": True, "real_host_isolated": False})
        elif k == "RECOVERY":
            self._event(s, k, "INFO", self.current_phase,
                        "Възстановена е нормалната учебна оперативна дейност",
                        actor="SOC-0001", src="198.51.100.90", target="FIN-SRV01",
                        extra={"real_system_changes": False, "simulation_only": True})
        elif k == "FINALIZE":
            self._event(s, k, "INFO", self.current_phase,
                        "Петминутната демонстрация е завършена; запазени са доказателствата",
                        actor="SYSTEM", src="APP", target="FORENSIC_REPORT")

    def advance(self, elapsed_seconds: int) -> list[dict]:
        """Advance to real elapsed seconds. Never executes OS/malware/network actions."""
        if not self.case_dir:
            raise RuntimeError("Call start() first")
        elapsed_seconds = min(DURATION, max(0, int(elapsed_seconds)))
        if elapsed_seconds < self.elapsed:
            raise ValueError("Time cannot go backwards")
        before = len(self.events)
        actions = []
        for index, p in enumerate(self.plan):
            if p["offset"] <= elapsed_seconds and index not in self.completed_plan:
                actions.append((p["offset"], 1, index, p))
        for sec in range(30, DURATION, 30):
            if sec <= elapsed_seconds and sec not in self.completed_ticks:
                actions.append((sec, 0, sec, None))
        for sec, typ, idx, payload in sorted(actions):
            if typ == 0:
                self._transaction(sec)
                self.completed_ticks.add(idx)
            else:
                self._do(payload)
                self.completed_plan.add(idx)
        self.elapsed = elapsed_seconds
        self.finished = elapsed_seconds == DURATION
        self._save_state()
        if self.finished:
            self.create_manifest()
        return self.events[before:]

    def create_manifest(self) -> Path:
        assert self.case_dir
        evidence = self.case_dir / "evidence"
        # Forensic views are derived from the exact audit records, not invented later.
        write_json(evidence / "process_events.json", [e for e in self.events if e["type"] == "PROCESS_ALERT"])
        write_json(evidence / "registry_events.json", [e for e in self.events if e["type"] == "PERSISTENCE_ALERT"])
        network_types = {"DNS_C2_SIMULATED", "NETWORK_C2_SIMULATED", "LATERAL_ACCESS", "DATA_EGRESS"}
        with (evidence / "network_events.csv").open("w", encoding="utf-8", newline="") as nf:
            nw = csv.DictWriter(nf, fieldnames=["event_id", "timestamp_utc", "user_id", "source_ip", "target", "type", "real_network_activity"])
            nw.writeheader()
            nw.writerows({"event_id": ev["event_id"], "timestamp_utc": ev["timestamp_utc"],
                          "user_id": ev["user_id"], "source_ip": ev["source_ip"], "target": ev["target"],
                          "type": ev["type"], "real_network_activity": False}
                         for ev in self.events if ev["type"] in network_types)
        with (evidence / "timeline.csv").open("w", encoding="utf-8", newline="") as tf:
            tw = csv.DictWriter(tf, fieldnames=["event_id", "timestamp_utc", "offset_seconds", "type", "severity", "user_id", "source_ip", "target", "description"])
            tw.writeheader()
            tw.writerows({k: ev[k] for k in tw.fieldnames} for ev in self.events)
        reads = [ev for ev in self.events if ev["type"] == "ACCOUNT_READ"]
        egress = next((ev for ev in self.events if ev["type"] == "DATA_EGRESS"), None)
        write_json(evidence / "exposed_data_manifest.json", {
            "training_only": True,
            "read_accounts": [ev["details"]["account_id"] for ev in reads],
            "read_event_ids": [ev["event_id"] for ev in reads],
            "fake_external_destination": self.source_ip,
            "result": egress["details"]["result"] if egress else "NOT_SIMULATED",
            "leaked_in_scenario": egress["details"].get("simulated_leaked_account_ids", []) if egress else [],
            "real_network_transfer": False,
        })
        inventory = []
        for path in sorted(evidence.rglob("*")):
            if path.is_file() and path.name != "sha256_manifest.json":
                inventory.append({"path": str(path.relative_to(self.case_dir)),
                                  "bytes": path.stat().st_size, "sha256": file_sha(path)})
        output = evidence / "sha256_manifest.json"
        write_json(output, {"training_only": True, "case_id": self.case_id,
                            "generated_utc": self._at(self.elapsed), "files": inventory})
        return output

    def run_demo(self, seed: int = 2026, start_time: datetime | None = None) -> Path:
        self.start(seed, start_time)
        self.advance(DURATION)
        return self.case_dir


def verify_chain(events: list[dict]) -> tuple[bool, str]:
    prev = ZERO_HASH
    for pos, event in enumerate(events, 1):
        material = {k: v for k, v in event.items() if k != "sha256"}
        expect = hashlib.sha256(canonical(material)).hexdigest()
        if event.get("sequence") != pos or event.get("previous_hash") != prev or event.get("sha256") != expect:
            return False, f"Несъответствие при събитие {pos}"
        prev = event["sha256"]
    return True, "Хеш-веригата е вътрешно последователна (не е цифров подпис)"
