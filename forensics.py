"""Forensic report in the 15-section academic DFIR format supplied by the user.

Every claim in the report is derived from saved evidence or explicitly labelled
as an interpretation. No malware or real banking activity is performed.
"""
from __future__ import annotations

import csv
import hashlib
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from engine import file_sha, money, verify_chain

AUTHOR = "Симеон Чавдаров Букуров"
FACULTY = "626426116"
INSTITUTION = "ВИСШЕ ВОЕННОМОРСКО УЧИЛИЩЕ „НИКОЛА ЙОНКОВ ВАПЦАРОВ“"
PROGRAMME = "Киберсигурност"
TITLE = "Разследване на киберинцидент – предполагаема QakBot инфекция"
DOCUMENT_TITLE = "ДОКЛАД ЗА ЦИФРОВО-КРИМИНАЛИСТИЧНО РАЗСЛЕДВАНЕ"


def load_case(case_dir: Path | str) -> dict:
    path = Path(case_dir)
    ed = path / "evidence"
    evs = [json.loads(line) for line in (ed / "audit_events.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    with (ed / "transactions.csv").open("r", encoding="utf-8", newline="") as handle:
        transactions = list(csv.DictReader(handle))
    with (ed / "accounts_demo.csv").open("r", encoding="utf-8", newline="") as handle:
        accounts = list(csv.DictReader(handle))
    state = json.loads((ed / "state.json").read_text(encoding="utf-8"))
    mp = ed / "sha256_manifest.json"
    manifest = json.loads(mp.read_text(encoding="utf-8")) if mp.exists() else {}
    chain_ok, chain_reason = verify_chain(evs)
    mismatches = []
    for item in manifest.get("files", []):
        fp = path / item["path"]
        if not fp.exists() or file_sha(fp) != item["sha256"]:
            mismatches.append(item["path"])
    event_by_type = {name: next((e for e in evs if e["type"] == name), None)
                     for name in {e["type"] for e in evs}}
    first = event_by_type.get("EMAIL_OPENED")
    received = event_by_type.get("EMAIL_RECEIVED")
    account_by_id = {a["account_id"]: a for a in accounts}
    affected = [
        {**account_by_id[e["details"]["account_id"]], "read_event": e["event_id"],
         "read_time": e["timestamp_utc"], "actor": e["user_id"], "host": e["target"]}
        for e in evs if e["type"] == "ACCOUNT_READ" and e["details"].get("account_id") in account_by_id
    ]
    fraudulent = [t for t in transactions if t["origin"] == "SYNTHETIC_FRAUD" and t["status"] == "SETTLED"]
    blocked = [t for t in transactions if t["origin"] == "SYNTHETIC_ATTEMPT" and t["status"] == "REJECTED"]
    return {
        "case_dir": path, "case_id": state["case_id"], "events": evs,
        "transactions": transactions, "accounts": accounts, "state": state,
        "manifest": manifest, "hash_errors": mismatches, "chain_ok": chain_ok,
        "chain_reason": chain_reason, "first": first, "received": received,
        "copy": event_by_type.get("LOCAL_COPY"), "exfil": event_by_type.get("DATA_EGRESS"),
        "detection": event_by_type.get("SOC_DETECTION"), "contained": event_by_type.get("CONTAINMENT"),
        "process": event_by_type.get("PROCESS_ALERT"), "registry": event_by_type.get("PERSISTENCE_ALERT"),
        "c2": event_by_type.get("NETWORK_C2_SIMULATED"),
        "affected": affected, "fraudulent": fraudulent, "blocked": blocked,
        "fraud_cents": sum(int(t["amount_cents"]) for t in fraudulent),
        "blocked_cents": sum(int(t["amount_cents"]) for t in blocked),
        "phases": Counter(e["phase"] for e in evs),
        "high_count": sum(e["severity"] == "HIGH" for e in evs),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }


RISK_BG = {"HIGH": "ВИСОК", "MEDIUM": "СРЕДЕН", "INFO": "ИНФОРМАЦИОНЕН", "LOW": "НИСЪК"}
PAYMENT_STATUS_BG = {"SETTLED": "ОСЧЕТОВОДЕН", "REJECTED": "ОТХВЪРЛЕН"}


def bg_risk(value: str) -> str:
    return RISK_BG.get(value, value)


def bg_status(value: str) -> str:
    return PAYMENT_STATUS_BG.get(value, value)


def bg_event_description(event: dict) -> str:
    """Bulgarian display-only label; source evidence remains unchanged."""
    description = event.get("description", "")
    if event.get("type") != "BANK_TRANSACTION":
        return description
    parts = description.split(";", 2)
    if len(parts) != 3:
        return description
    direction, status, counterparty = (part.strip() for part in parts)
    if direction.startswith("OUT "):
        direction = "Изходящ превод: " + direction[4:]
    elif direction.startswith("IN "):
        direction = "Входящ превод: " + direction[3:]
    return f"{direction}; {bg_status(status).lower()}; контрагент: {counterparty}"


def fmt(value) -> str:
    if value is None or value == "":
        return "Няма запис"
    if isinstance(value, bool):
        return "Да" if value else "Не"
    return str(value)


def evtime(event: dict | None) -> str:
    return event["timestamp_utc"] if event else "Няма запис"


def evref(event: dict | None) -> str:
    return event["event_id"] if event else "—"


def event_of(data: dict, kind: str) -> dict | None:
    return next((e for e in data["events"] if e["type"] == kind), None)


def evidence_inventory(data: dict) -> list[dict]:
    """List only evidence that really exists in the case; never invent .E01/.raw/.pcap."""
    paths = [entry["path"] for entry in data["manifest"].get("files", [])]
    # The SHA manifest itself is useful to list, though it does not hash itself.
    if (data["case_dir"] / "evidence" / "sha256_manifest.json").exists():
        paths.append("evidence/sha256_manifest.json")
    result = []
    for idx, relative in enumerate(dict.fromkeys(paths), start=1):
        path = data["case_dir"] / relative
        if not path.is_file():
            continue
        result.append({
            "id": f"E-{idx:03d}", "relative": relative, "bytes": path.stat().st_size,
            "sha256": file_sha(path), "mtime": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"),
        })
    return result


def report_blocks(data: dict) -> list[dict]:
    """Evidence-grounded Bulgarian academic DFIR narrative for PDF, HTML and Markdown."""
    b = []
    def H(label): b.append({"type": "heading", "text": label})
    def S(label): b.append({"type": "subheading", "text": label})
    def P(text): b.append({"type": "paragraph", "text": str(text)})
    def L(items): b.append({"type": "list", "items": [str(x) for x in items]})
    def T(headers, rows, weight=None):
        b.append({"type": "table", "headers": headers,
                  "rows": [[fmt(x) for x in row] for row in rows], "weight": weight})

    inventory = evidence_inventory(data)
    evidence = {x["relative"].replace("\\", "/"): x["id"] for x in inventory}
    def e_ref(rel):
        return evidence.get(rel, f"няма наличен файл ({rel})")
    evs = data["events"]
    first, received, exfil = data["first"], data["received"], data["exfil"]
    process, registry, c2 = data["process"], data["registry"], data["c2"]
    copied = data["copy"]
    start = evs[0]["timestamp_utc"] if evs else "Не е записано"
    end = evs[-1]["timestamp_utc"] if evs else "Не е записано"
    host = first["target"] if first else "Не е установен"
    user = first["user_id"] if first else "Не е установен"
    host_ip = first["source_ip"] if first else "Не е установен"
    source_ip = received["source_ip"] if received else "Не е установен"
    src_host = received["target"] if received else "Няма запис"
    attempted = data["blocked"]
    posted = data["fraudulent"]
    first_posted = posted[0] if posted else None
    posted_actor = first_posted["user_id"] if first_posted else None
    distinct_user = bool(user and posted_actor and posted_actor != user)
    local_delivery = bool(exfil and exfil.get("details", {}).get("result") == "LOCAL_SIMULATED_DELIVERY")
    exported_ids = (exfil or {}).get("details", {}).get("simulated_leaked_account_ids", [])
    local_sink = (exfil or {}).get("details", {}).get("local_sink_file")
    copy_file = (copied or {}).get("details", {}).get("file")
    delivery_amount = len(exported_ids)
    access_events = [e for e in evs if e["type"] == "ACCOUNT_READ"]
    event_by_transaction = {
        e.get("details", {}).get("tx_id"): e for e in evs
        if e["type"] == "BANK_TRANSACTION" and e.get("details", {}).get("tx_id")
    }
    ledger = event_of(data, "LEDGER_ACCESS")
    lateral = event_of(data, "LATERAL_ACCESS")
    soc = data["detection"]
    contain = data["contained"]
    email_path = data["case_dir"] / "evidence" / "email_headers.json"
    email = json.loads(email_path.read_text(encoding="utf-8")) if email_path.is_file() else {}
    markers = [x for x in inventory if "training_artifacts" in x["relative"]]
    actual_copy_file = (data["case_dir"] / copy_file) if copy_file else None
    actual_sink_file = (data["case_dir"] / local_sink) if local_sink else None
    copy_verified = (actual_copy_file and actual_sink_file and
                     actual_copy_file.is_file() and actual_sink_file.is_file() and
                     file_sha(actual_copy_file) == file_sha(actual_sink_file))
    manifest_status = "има несъответствия: " + ", ".join(data["hash_errors"]) if data["hash_errors"] else "съвпадат"
    chain_status = "последователна" if data["chain_ok"] else "нарушена"
    def brief(e):
        if not e:
            return "не е регистрирано"
        return f"{e['timestamp_utc']} ({e['event_id']})"

    H("Данни за разследването")
    T(["Показател", "Стойност"], [
        ("Номер на дело", data["case_id"]),
        ("Вид", "Курсова работа – анализ на контролирана симулация"),
        ("Организация", "Northstar Group (учебна среда)"),
        ("Автор", f"{AUTHOR}, специалност {PROGRAMME}, фак. № {FACULTY}"),
        ("Доклад, създаден на (UTC)", data["created_at"]),
        ("Източник", "Локалните файлове от петминутната симулация"),
        ("Ниво на риск (сценарий)", "Високо" if data["affected"] else "Не е определено"),
        ("Статус", "Приключило упражнение" if data["state"].get("finished") else "Неприключило упражнение")
    ], weight=[0.35, 0.65])

    H("1. Резюме на разследването")
    P(f"За настоящата курсова работа е изследвано поведението на разработената система Northstar при "
      f"автоматично изпълнение на петминутен сценарий. Делото {data['case_id']} съдържа "
      f"{len(evs)} събития и {len(data['transactions'])} финансови операции. Началният сценарен момент е "
      f"{start}, а последният запис е от {end}. Всички времена в доклада са в UTC.")
    if first:
        P(f"Първият съществен индикатор е отварянето на прикачен файл от {user} на {host} "
          f"({host_ip}) в {brief(first)}. След него учебният журнал проследява процесна активност, "
          f"достъп до финансовата среда и прочитане на {len(data['affected'])} банкови записа. "
          f"При {brief(copied)} е създадено локално копие; опитът за извеждане на данни, "
          f"отчетен в {brief(exfil)}, е възпроизведен само чрез файлове на същата машина.")
    else:
        P("До момента в журнала няма запис за отваряне на подозрителен файл. Анализът е предварителен.")
    P(f"По финансовата част са отчетени осчетоводени подозрителни операции за "
      f"{money(data['fraud_cents'])} и отхвърлени заявки за {money(data['blocked_cents'])}. "
      "Отхвърлените суми не са включени в загубата. Изводите по-долу описват единствено резултатите "
      "от приложението, а не действителна зараза или банков инцидент.")

    H("2. Цели на разследването")
    P("Разследването има три конкретни задачи: да възстанови началото и движението на инцидента "
      "чрез времеви отметки и потребителски идентификатори; да установи точно кои учебни сметки са "
      "прочетени или копирани; и да отдели проверимите факти от предполагаемите последици. "
      "Всеки основен извод е съпоставен с номер на събитие или файл от доказателствения регистър.")

    H("3. Обхват на разследването")
    T(["Обект", "Данни от сценария"], [
        ("Работна станция", f"{host} / {host_ip}"),
        ("Първоначален потребител", user),
        ("Предполагаем външен източник", source_ip),
        ("Пощенска система", src_host),
        ("Финансова система", "FIN-SRV01 / 198.51.100.40 (учебен адрес)"),
        ("Период (UTC)", f"{start} – {end}"),
    ], weight=[0.34,0.66])
    P("Анализирани са логическите събития на симулатора, регистрите за плащания, записите за "
      "сметките и създадените локални файлове. Потребителите, системите и адресите са учебни. "
      "Реални процеси, Registry, RAM и мрежов трафик не са изследвани.")

    H("4. Събиране на цифрови доказателства")
    P(f"За делото са налични {len(inventory)} файла в доказателствения опис. Всяко доказателство "
      "получава номер E-xxx и може да бъде намерено по относителния път по-долу. "
      "Тези номера са вътрешни за Northstar, а не идентификатори от Belkasoft.")
    T(["№", "Файл", "Формат"], [
        (x["id"], x["relative"], Path(x["relative"]).suffix.upper().lstrip(".") or "Файл")
        for x in inventory
    ], weight=[0.13,0.72,0.15])
    S("4.1. Проверка на целостта на доказателствата")
    P(f"За файловете е приложен SHA-256. Съпоставянето със запазения опис показва, че хешовете "
      f"{manifest_status}. Проверената вътрешна хеш-верига на audit_events.jsonl е {chain_status}. "
      "Това установява последователност на учебните записи, но не представлява цифров подпис и не "
      "замества независима верига на съхранение. Пълните хешове са в Приложение Б.")
    S("4.2. Проследимост и съхранение на доказателствата")
    T(["Момент (UTC)", "Операция", "Извършена от"], [
        (start, "Начало на записването", "Northstar Simulator"),
        (end, "Край на записването", "Northstar Simulator"),
        (data["created_at"], "Прочит и хеширане за доклада", "Модул Forensics"),
    ], weight=[0.34,0.42,0.24])
    P("Първичните файлове остават в директорията на делото. Таблицата отчита действията на "
      "софтуера, а не физическо предаване между разследващи. Файлове memory.raw, network.pcapng, "
      "workstation.E01, Security.evtx и Sysmon.evtx не са събирани и не се представят като доказателства.")

    H("5. Цифрово-криминалистичен анализ")
    S("5.1. Електронна кореспонденция и първоначален достъп")
    P(f"В {e_ref('evidence/email_headers.json')} са записани полетата за писмото. "
      f"Събитие {evref(received)} е от {evtime(received)}, а {evref(first)} "
      f"отбелязва отварянето в {evtime(first)}.")
    T(["Поле", "Стойност"], [
        ("Подател", email.get("from", "Няма запис")),
        ("Получател", email.get("to_user_id", user)),
        ("Тема", email.get("subject", "Няма запис")),
        ("Прикачен файл", email.get("attachment", "Няма запис")),
        ("Начален хост", f"{host} ({host_ip})"),
        ("Източник на писмото", source_ip),
    ], weight=[0.30,0.70])
    if received and first:
        delta = first["offset_seconds"] - received["offset_seconds"]
        P(f"Между получаването и отварянето има {delta} секунди. Тази кратка последователност "
          "е причината писмото да бъде прието за начална точка в сценария. Данните сами по "
          "себе си не доказват изпълнение на зловреден файл.")

    S("5.2. Процесна и файлова активност")
    if process:
        pd = process.get("details", {})
        P(f"Записът {evref(process)} ({evtime(process)}) моделира необичайна процесна връзка "
          f"{pd.get('parent','непосочен процес')} → {pd.get('child','непосочен процес')} на {host}. "
          "Това е логически сигнал на симулатора; Windows не е стартирал описаната команда.")
    else:
        P("Не е наличен процесен сигнал за този етап.")
    T(["Локален артефакт", "Наблюдение"], [
        (x["relative"], f"{x['id']} · {x['bytes']} байта")
        for x in markers + [x for x in inventory if "mock_external_sink" in x["relative"]]
    ] or [("Няма данни", "Локални файлови артефакти не са налични")], weight=[0.74,0.26])
    P("Файловете съдържат учебни маркери и копия на тестови записи. Извод за реален QakBot "
      "изпълним файл не може да бъде направен.")

    S("5.3. Анализ на оперативната памет")
    P("Данни от оперативна памет не са придобивани. Поради това не могат да се проверят "
      "действителни заредени модули, процесни инжекции или активни сесии. Събитията за процесите "
      "се използват единствено за проследяване на сценария.")

    S("5.4. Мрежова активност")
    if c2:
        P(f"{evref(c2)} описва сценарна връзка от {c2['source_ip']} към {c2['target']} "
          f"през порт {c2.get('details',{}).get('port','непосочен')}. Източникът е "
          f"{e_ref('evidence/network_events.csv')}. Числото "
          f"{c2.get('details',{}).get('bytes_in_scenario', 0)} байта представлява параметър "
          "на симулацията, а не измерен сетеви трансфер. Не е създаван PCAP файл.")
    else:
        P("Няма регистрирано C2-подобно събитие в текущия набор.")

    S("5.5. Системен регистър и устойчивост")
    if registry:
        P(f"В {evref(registry)} на {evtime(registry)} е посочен ключ "
          f"{registry.get('details', {}).get('registry_path','не е указан')}. "
          f"Справката е в {e_ref('evidence/registry_events.json')}. "
          "Не е извършвана действителна промяна на Windows Registry.")
    else:
        P("В делото няма данни за симулиран запис за устойчивост.")

    S("5.6. Анализ на банковите сметки и финансовите транзакции")
    if access_events:
        first_account = access_events[0]
        last_account = access_events[-1]
        P(f"След събитията {evref(lateral)} и {evref(ledger)} журналът отчита "
          f"{len(access_events)} последователни прочитания на сметки между "
          f"{evtime(first_account)} и {evtime(last_account)}. "
          f"Те са приписани на {first_account['user_id']} от адрес {first_account['source_ip']}.")
    else:
        P("Няма регистрирани прочитания на банкови сметки.")
    T(["Сметка", "Титуляр", "Наличност", "Време (UTC)", "Event ID"], [
        (a["account_id"], a["owner"], money(int(a["balance_cents"])), a["read_time"], a["read_event"])
        for a in data["affected"]
    ] or [("Няма", "—", "—", "—", "—")], weight=[0.18,0.27,0.17,0.25,0.13])
    if copied:
        P(f"В {brief(copied)} е създаден файлът {fmt(copy_file)}, който съдържа "
          f"{len(data['affected'])} учебни записа. При {brief(exfil)} е отчетено копие в "
          f"{fmt(local_sink)}. "
          f"{'Сравнението на двата файла показва идентични SHA-256 хешове.' if copy_verified else 'Няма потвърдено съвпадение на двата файла.'} "
          "Няма доказателства за предаване през реална мрежа.")

    S("5.7. Финансови аномалии и връзка с потребителите")
    T(["Транзакция", "Час (UTC)", "Статус", "Сума", "Потребител", "Събитие"], [
        (t["tx_id"], t["utc_time"], bg_status(t["status"]), money(int(t["amount_cents"])),
         t["user_id"], evref(event_by_transaction.get(t["tx_id"])))
        for t in attempted + posted
    ] or [("Няма", "—", "—", "—", "—", "—")], weight=[0.13,0.23,0.14,0.17,0.17,0.16])
    if distinct_user:
        P(f"Съществено несъответствие: началното отваряне е свързано с {user}, но "
          f"осчетоведеният подозрителен превод {first_posted['tx_id']} е свързан с {posted_actor}. "
          "Журналът не доказва обща сесия или прехвърляне на права между тези идентификатори. "
          "Следователно преводът трябва да бъде разглеждан като отделна финансова аномалия, "
          "а не като потвърдено действие на първоначално засегнатия служител.")
    elif first_posted and user == posted_actor:
        P(f"Подозрителният превод {first_posted['tx_id']} използва същия идентификатор {user} "
          "като първоначалното събитие. Това е времева корелация, а не доказателство за "
          "действителен достъп или вина на потребител.")
    P(f"Общо осчетоводени сценарни загуби: {money(data['fraud_cents'])}; "
      f"отхвърлени заявки: {money(data['blocked_cents'])}. "
      "Балансите на прочетените сметки не представляват размер на загубата.")

    H("6. Хронология на инцидента")
    P("Основните моменти са подбрани по значение за реконструкцията. Пълният журнал, "
      "включително обичайните преводи, е в Приложение А и в audit_events.jsonl.")
    priority = {"EMAIL_RECEIVED", "EMAIL_OPENED", "PROCESS_ALERT", "PERSISTENCE_ALERT", "NETWORK_C2_SIMULATED",
                "LATERAL_ACCESS", "LEDGER_ACCESS", "LOCAL_COPY", "DATA_EGRESS", "RECONCILIATION_ALERT",
                "SOC_DETECTION", "CONTAINMENT", "RECOVERY"}
    key_events = [e for e in evs if e["type"] in priority]
    key_events += [event_by_transaction[t["tx_id"]] for t in attempted + posted if t["tx_id"] in event_by_transaction]
    key_events.sort(key=lambda e: (e["offset_seconds"], e["sequence"]))
    T(["Час (UTC)", "Event ID", "Наблюдение", "Потребител / IP"], [
        (e["timestamp_utc"], e["event_id"], bg_event_description(e), f"{e['user_id']} / {e['source_ip']}")
        for e in key_events
    ], weight=[0.23,0.13,0.43,0.21])
    if soc:
        P(f"Сигналът за корелация е от {brief(soc)}. Първият запис за ограничаване е "
          f"{brief(contain)}. Тези събития завършват хронологията на учебния инцидент, "
          "но не са операции по реална изолация на устройство.")

    H("7. Индикатори за компрометиране (IOC)")
    T(["Вид", "Индикатор", "Значение за делото"], [
        ("Адрес на източник", source_ip, "Писмо и предполагаема C2 инфраструктура"),
        ("Адрес на работна станция", host_ip, "Начално отваряне"),
        ("Прикачен файл", email.get("attachment", "Няма запис"), "Входен обект"),
        ("Домейн", event_of(data, "DNS_C2_SIMULATED")["target"] if event_of(data, "DNS_C2_SIMULATED") else "Няма запис", "Учебна DNS цел"),
        ("Локално копие", fmt(local_sink), "Файл, създаден при сценария"),
    ], weight=[0.24,0.42,0.34])
    P("Адресите са от резервирани за документация диапазони, а домейнът е от учебното пространство .example. "
      "Те не трябва да се използват като действителни индикатори за QakBot.")

    H("8. Класификация по MITRE ATT&CK")
    techniques = {}
    for e in evs:
        code = e.get("mitre_technique") or ""
        if code:
            techniques.setdefault(code, []).append(e["event_id"])
    tech_names = {
        "T1566.001":"Фишинг с прикачен файл", "T1204":"Изпълнение от потребител", "T1059":"Команден и скриптов интерпретатор",
        "T1547.001":"Автоматично стартиране чрез системния регистър", "T1082":"Проучване на системната информация",
        "T1555":"Достъп до съхранени идентификационни данни", "T1071.001":"Уеб протоколи",
        "T1021.002":"Отдалечен достъп чрез SMB", "T1213":"Информация от хранилища",
        "T1074.001":"Локална подготовка на данни", "T1041":"Извеждане през C2 канал", "T1490":"Възпрепятстване на възстановяването",
    }
    T(["Техника", "Поведение", "Основание"], [
        (code, tech_names.get(code, "Сценарна техника"), ", ".join(ids))
        for code, ids in sorted(techniques.items())
    ], weight=[0.18,0.42,0.40])
    P("Съпоставянето описва моделите на поведение в симулацията. Само по него не може да се "
      "идентифицира конкретно семейство зловреден софтуер.")

    H("9. Оценка на последствията")
    T(["Област", "Установено в учебната среда"], [
        ("Поверителност", f"Локално копирани {delivery_amount} банкови записа"),
        ("Цялост", f"Осчетоводена подозрителна операция за {money(data['fraud_cents'])}"),
        ("Наличност", "Симулирана грешка при архивиране" if event_of(data,"BACKUP_ALERT") else "Не е отчетено нарушение"),
        ("Отхвърлени операции", money(data["blocked_cents"])),
        ("Реални финансови вреди", "Няма – всички плащания са учебни"),
    ], weight=[0.32,0.68])
    P("Финансовото въздействие е изчислено от статуса на записите, а не от сбор на банковите "
      "наличности. Възможността за външна кражба на данни не е потвърдена, тъй като "
      "копирането е останало в локалната учебна директория.")

    H("10. Установени факти")
    facts = [
        f"Писмо с прикачен файл е отчетено в {brief(received)}, а отварянето – в {brief(first)}.",
        f"Времевият журнал съдържа {len(evs)} събития и се намира в {e_ref('evidence/audit_events.jsonl')}.",
        f"{len(data['affected'])} сметки имат индивидуални събития за прочитане.",
        f"Локалното копиране е отбелязано в {evref(copied)}; второто копие – в {evref(exfil)}.",
        f"Хешовете на двата файлови екземпляра {'съвпадат' if copy_verified else 'не са потвърдени като съвпадащи'}.",
        f"Проверка на доказателствения опис: {manifest_status}."
    ]
    if distinct_user:
        facts.append(f"Необичайната осчетоводена операция използва {posted_actor}, а входното събитие – {user}.")
    L(facts)

    H("11. Хипотези и алтернативни обяснения")
    P("Работният сценарий допуска, че отварянето на съмнителна фактура води до последваща "
      "подозрителна активност. Последователността е логически свързана в симулатора, но няма "
      "независим системен източник, който да потвърди действителна инфекция.")
    alts = [
        "Подобна последователност при реални данни би могла да се дължи и на друго malware семейство.",
        "Отделни процесни или Registry събития могат да имат административно обяснение.",
        "Наличие на външен IP адрес в лог не доказва осъществена мрежова сесия.",
    ]
    if distinct_user:
        alts.append("Различните потребителски идентификатори при входа и превода не позволяват да се установи един извършител.")
    L(alts)

    H("12. Мерки за ограничаване и възстановяване")
    P(f"Симулаторът маркира ограничаване в {brief(contain)}. Това означава край на съответния "
      "сценарен етап, а не реално изключване на мрежов интерфейс. При действителен инцидент "
      "аналогичната последователност би изисквала запазване на първичните данни, "
      "изолиране на засегнатата работна станция и независима проверка на потребителските сесии.")

    H("13. Препоръки за подобряване на защитата")
    L(["Централизиране на идентификаторите на потребители, устройства и сесии при запис на събития.",
       "Отделно проследяване на достъпа до финансовия регистър и на потвърдените платежни операции.",
       "Запазване на неизменяеми първични логове и запис на отговорното лице при събиране на доказателства.",
       "MFA, минимални права, контрол на прикачени файлове и ясни правила за финансови аномалии."])

    H("14. Ограничения на разследването")
    P("QakBot не е изпълняван. Windows Registry, RAM, мрежови пакети и реални банкови записи "
      "не са наблюдавани. Процесните и мрежовите събития са генерирани от самия сценарий; "
      "те не са независими данни от защитен инструмент. Хешовете потвърждават идентичността "
      "на наличните учебни файлове към момента на проверката, но не доказват произхода им.")

    H("15. Окончателно заключение")
    P(f"Въз основа на {e_ref('evidence/audit_events.jsonl')} и свързаните файлове е възстановен "
      f"последователен сценарий: получаване на писмо ({evref(received)}), "
      f"отваряне на файл ({evref(first)}), логически достъп до банковия регистър "
      f"({evref(ledger)}), прочитане на {len(data['affected'])} сметки и създаване на локално копие "
      f"({evref(copied)}). Събитие {evref(exfil)} удостоверява само локалното възпроизвеждане "
      "на предполагаемо извеждане на данни, а не външен мрежов трансфер.")
    if distinct_user:
        P(f"Осчетоведеният подозрителен превод е за {money(data['fraud_cents'])} и е свързан "
          f"с {posted_actor}, различен от {user}. Това несъответствие остава неизяснено в "
          "наличния набор. Не би било коректно операцията да се приписва на началното "
          "компрометиране като доказана последица.")
    P("Практическата стойност на разработката е възможността всяка констатация да се проследи "
      "до конкретен запис, файл и времеви момент. Резултатът представлява учебно "
      "цифрово-криминалистично изследване, а не потвърдена QakBot инфекция.")
    P("Изготвил: " + AUTHOR + "                         Подпис: ____________________")
    P("Проверил: ____________________                         Дата: ____________________")

    H("Приложение A – Пълен регистър на събитията")
    P("Оригиналните идентификатори и времена са запазени. Техническите детайли следват "
      "съхранените JSON записи, без редактиране на първичното доказателство.")
    for ev in evs:
        b.append({"type": "event", "event": ev})

    H("Приложение Б – SHA-256 опис на доказателствата")
    T(["Доказателство", "SHA-256", "Статус"], [
        (x["id"], x["sha256"], "Самостоятелен опис" if x["relative"].endswith("sha256_manifest.json")
         else "Несъответствие" if x["relative"] in data["hash_errors"] else "Съвпада")
        for x in inventory
    ], weight=[0.18,0.67,0.15])
    return b


def create_markdown(data: dict) -> str:
    lines = [f"# {DOCUMENT_TITLE}", f"## {TITLE}", "",
             f"**{INSTITUTION}**", f"**Изготвил:** {AUTHOR} · **Специалност:** {PROGRAMME} · **Факултетен №:** {FACULTY}",
             "", "**УЧЕБНА СИМУЛАЦИЯ — НЯМА РЕАЛНА QAKBOT АТАКА**", ""]
    for block in report_blocks(data):
        typ = block["type"]
        if typ == "heading": lines += ["", "## " + block["text"], ""]
        elif typ == "subheading": lines += ["", "### " + block["text"], ""]
        elif typ == "paragraph": lines += [block["text"], ""]
        elif typ == "list": lines += ["- " + x for x in block["items"]] + [""]
        elif typ == "table":
            headers = block["headers"]
            clean = lambda x: str(x).replace("|", "/").replace("\n", " ")
            lines += ["| " + " | ".join(map(clean, headers)) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
            lines += ["| " + " | ".join(map(clean, row)) + " |" for row in block["rows"]] + [""]
        elif typ == "event":
            ev = block["event"]
            lines += [f"### {ev['event_id']} — {bg_event_description(ev)}", "",
                      f"- UTC: {ev['timestamp_utc']} · t+{ev['offset_seconds']} сек. · риск: {bg_risk(ev['severity'])}",
                      f"- Потребител: `{ev['user_id']}` · IP: `{ev['source_ip']}` · Целева система: `{ev['target']}`",
                      f"- Тип: `{ev['type']}` · MITRE: `{ev.get('mitre_technique') or '—'}`",
                      f"- Event SHA-256: `{ev['sha256']}`", "", "```json",
                      json.dumps(ev.get("details",{}), ensure_ascii=False, indent=2), "```", ""]
    return "\n".join(lines).strip() + "\n"


def create_html(data: dict) -> str:
    items = []
    esc = lambda x: html.escape(str(x), quote=True)
    for b in report_blocks(data):
        kind = b["type"]
        if kind == "heading": items.append("<h2>" + esc(b["text"]) + "</h2>")
        elif kind == "subheading": items.append("<h3>" + esc(b["text"]) + "</h3>")
        elif kind == "paragraph": items.append("<p>" + esc(b["text"]) + "</p>")
        elif kind == "list": items.append("<ul>" + "".join("<li>"+esc(x)+"</li>" for x in b["items"]) + "</ul>")
        elif kind == "table":
            head = "".join("<th>"+esc(x)+"</th>" for x in b["headers"])
            rows = "".join("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in row)+"</tr>" for row in b["rows"])
            items.append("<table><thead><tr>"+head+"</tr></thead><tbody>"+rows+"</tbody></table>")
        elif kind == "event":
            e = b["event"]
            items.append("<h3>"+esc(e["event_id"]+" — "+bg_event_description(e))+"</h3>"+
                         "<p>"+esc(f"UTC {e['timestamp_utc']} | Потребител {e['user_id']} | IP {e['source_ip']} | Цел {e['target']} | Тип {e['type']} | MITRE {e.get('mitre_technique','')}")+"</p>"+
                         "<pre>"+esc(json.dumps(e.get("details",{}),ensure_ascii=False,indent=2))+"</pre>"+
                         "<p class='hash'>SHA-256: "+esc(e["sha256"])+"</p>")
    return ("<!doctype html><html lang='bg'><head><meta charset='utf-8'><title>Доклад за цифрово-криминалистично разследване</title>"
            "<style>body{font-family:Arial,sans-serif;max-width:1080px;margin:40px auto;padding:0 20px;line-height:1.55;color:#18324b;}"
            "h1,h2,h3{color:#19385c}h2{border-bottom:1px solid #d5dfeb;padding-bottom:7px;margin-top:30px;}"
            "table{width:100%;border-collapse:collapse;font-size:13px;margin:14px 0;table-layout:auto;}"
            "th,td{border-bottom:1px solid #dce5ed;padding:7px 9px;vertical-align:top;overflow-wrap:anywhere;}"
            "th{background:#edf3f9;text-align:left}tr:nth-child(even){background:#f8fafc;}"
            "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7fb;padding:12px;}"
            ".hash{font-size:11px;overflow-wrap:anywhere;color:#65798c;} .cover{text-align:center;padding:80px 0 100px;border-bottom:2px solid #17324f;margin-bottom:32px;}"
            "</style></head><body><div class='cover'><h3>"+html.escape(INSTITUTION)+"</h3><h1>КУРСОВА РАБОТА</h1>"
            "<h2>"+html.escape(DOCUMENT_TITLE)+"</h2><h3>"+html.escape(TITLE)+"</h3><p>"+html.escape(AUTHOR)+" · "+html.escape(PROGRAMME)+" · № "+FACULTY+"</p>"
            "<p>УЧЕБНА СИМУЛАЦИЯ — НЕ Е РЕАЛЕН ИНЦИДЕНТ</p></div>"+"\n".join(items)+"</body></html>")


def create_pdf(data: dict, output: Path) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle, PageBreak, KeepTogether
    except ImportError as exc:
        raise RuntimeError("Липсва reportlab. Инсталирай: py -m pip install -r requirements.txt") from exc

    def font_file(bold):
        import os
        windir = os.environ.get("WINDIR", "C:/Windows")
        candidates = ([f"{windir}/Fonts/arialbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"] if bold else
                      [f"{windir}/Fonts/arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"])
        return next((f for f in candidates if Path(f).is_file()), None)
    if "NorthstarCyr" not in pdfmetrics.getRegisteredFontNames():
        normal, bold = font_file(False), font_file(True)
        if not normal or not bold:
            raise RuntimeError("Не е намерен шрифт с поддръжка на кирилица (Windows Arial или DejaVu Sans)")
        pdfmetrics.registerFont(TTFont("NorthstarCyr", normal))
        pdfmetrics.registerFont(TTFont("NorthstarCyrBold", bold))
        pdfmetrics.registerFontFamily("NorthstarCyr",normal="NorthstarCyr",bold="NorthstarCyrBold")
    navy = colors.HexColor("#17324F")
    pale = colors.HexColor("#ECF2F9")
    muted = colors.HexColor("#596F85")
    styles = getSampleStyleSheet()
    configs = [
        ("CoverInst", "NorthstarCyrBold", 14, 22, TA_CENTER, 12, 0),
        ("CoverTitle", "NorthstarCyrBold", 20, 29, TA_CENTER, 13, 0),
        ("CoverSubtitle", "NorthstarCyrBold", 13, 20, TA_CENTER, 12, 0),
        ("CoverDetails", "NorthstarCyr", 10, 17, TA_CENTER, 7, 0),
        ("Heading", "NorthstarCyrBold", 11.6, 17.2, TA_LEFT, 9, 15),
        ("Subheading", "NorthstarCyrBold", 9.7, 14.5, TA_LEFT, 7, 9),
        ("Body", "NorthstarCyr", 9.0, 14.8, TA_LEFT, 8, 0),
        ("Cell", "NorthstarCyr", 7.15, 10.5, TA_LEFT, 2, 0),
        ("CellHead", "NorthstarCyrBold", 7.35, 11.0, TA_LEFT, 2, 0),
        ("Event", "NorthstarCyr", 7.55, 11.5, TA_LEFT, 3, 0),
        ("EventHead", "NorthstarCyrBold", 8.65, 12.5, TA_LEFT, 5, 9),
        ("Tiny", "NorthstarCyr", 6.8, 9.8, TA_LEFT, 1, 0),
    ]
    for name,font,size,leading,align,after,before in configs:
        styles.add(ParagraphStyle(name="DFIR_"+name,fontName=font,fontSize=size,leading=leading,
                                  alignment=align,textColor=navy,spaceAfter=after,spaceBefore=before,
                                  keepWithNext=name in {"Heading","Subheading","EventHead"},
                                  wordWrap="CJK" if name in {"Cell","Tiny"} else None))
    doc = SimpleDocTemplate(str(output),pagesize=A4,leftMargin=16*mm,rightMargin=16*mm,
                            topMargin=17*mm,bottomMargin=18*mm,title="Доклад за цифрово-криминалистично разследване",
                            author=AUTHOR)
    page_width = A4[0] - 32*mm
    from xml.sax.saxutils import escape
    def p(value, kind="Body"):
        return Paragraph(escape(str(value)).replace("\n","<br/>"),styles["DFIR_"+kind])
    story = [Spacer(1,28*mm), p(INSTITUTION,"CoverInst"),Spacer(1,14*mm),
             p("КУРСОВА РАБОТА","CoverTitle"),p(DOCUMENT_TITLE,"CoverTitle"),
             p(TITLE,"CoverSubtitle"),Spacer(1,15*mm),
             p("Изготвил: "+AUTHOR,"CoverDetails"),p("Специалност: "+PROGRAMME,"CoverDetails"),
             p("Факултетен №: "+FACULTY,"CoverDetails"),Spacer(1,18*mm),
             p("Дело: "+data["case_id"],"CoverDetails"),
             p("УЧЕБНА СИМУЛАЦИЯ · БЕЗ РЕАЛЕН ЗЛОВРЕДЕН СОФТУЕР","CoverDetails"),
             Spacer(1,14*mm),p("Варна, 2026 г.","CoverDetails"),PageBreak()]

    for block in report_blocks(data):
        kind = block["type"]
        if kind == "heading":
            if block["text"].startswith(("Приложение A", "Приложение Б")):
                story.append(PageBreak())
            story.append(p(block["text"],"Heading"))
        elif kind == "subheading": story.append(p(block["text"],"Subheading"))
        elif kind == "paragraph": story.append(p(block["text"],"Body"))
        elif kind == "list":
            for i, t in enumerate(block["items"],start=1):
                story.append(p("•  "+t,"Body"))
        elif kind == "table":
            h = block["headers"]
            n = len(h)
            weight = block.get("weight") or ([1/n]*n)
            weight = [float(x)/sum(weight) for x in weight]
            widths = [page_width * w for w in weight]
            table_rows = [[p(x,"CellHead") for x in h]]
            table_rows += [[p(x,"Cell") for x in row] for row in block["rows"]]
            obj = LongTable(table_rows,colWidths=widths,repeatRows=1,hAlign="LEFT")
            obj.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,0),pale),
                ("LINEBELOW",(0,0),(-1,0),0.7,navy),
                ("VALIGN",(0,0),(-1,-1),"TOP"),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#F8FAFC")]),
                ("TOPPADDING",(0,0),(-1,-1),5), ("BOTTOMPADDING",(0,0),(-1,-1),5),
                ("LEFTPADDING",(0,0),(-1,-1),4), ("RIGHTPADDING",(0,0),(-1,-1),4),
            ]))
            story += [obj,Spacer(1,7)]
        elif kind == "event":
            e = block["event"]
            details = json.dumps(e.get("details",{}),ensure_ascii=False,sort_keys=True)
            # Break long JSON into lines only at commas; WordWrap lets very long hashes wrap.
            details = details.replace(", ",",\n")
            story.append(p(e["event_id"]+" — "+bg_event_description(e),"EventHead"))
            story.append(p(f"UTC: {e['timestamp_utc']}  |  t+{e['offset_seconds']} сек.  |  Тип: {e['type']}  |  Риск: {bg_risk(e['severity'])}","Event"))
            story.append(p(f"Потребител: {e['user_id'] or '—'}  |  IP: {e['source_ip'] or '—'}  |  Цел: {e['target'] or '—'}  |  MITRE: {e.get('mitre_technique') or '—'}","Event"))
            story.append(p("Детайли: "+details,"Tiny"))
            story.append(p("SHA-256: "+e["sha256"],"Tiny"))
            story.append(Spacer(1,5))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#C7D3DF"))
        canvas.line(16*mm, 14*mm, A4[0]-16*mm,14*mm)
        canvas.setFillColor(muted)
        canvas.setFont("NorthstarCyr",7)
        canvas.drawString(16*mm,10*mm,"Northstar · Цифрово разследване · "+data["case_id"]+" · СИМУЛАЦИЯ")
        canvas.drawRightString(A4[0]-16*mm,10*mm,"Стр. "+str(doc.page))
        canvas.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)


def generate_report(case_dir: Path | str) -> tuple[Path, Path, Path]:
    data = load_case(case_dir)
    reports = Path(case_dir)/"reports"
    reports.mkdir(parents=True,exist_ok=True)
    stem = "Forensic_BG_"+data["case_id"]
    md = reports/(stem+".md")
    html_file = reports/(stem+".html")
    pdf = reports/(stem+".pdf")
    md.write_text(create_markdown(data),encoding="utf-8")
    html_file.write_text(create_html(data),encoding="utf-8")
    create_pdf(data,pdf)
    return pdf,md,html_file
