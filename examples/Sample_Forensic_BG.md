# Цифрово-криминалистично разследване на QakBot-подобен инцидент в симулирана корпоративна среда

**ВИСШЕ ВОЕННОМОРСКО УЧИЛИЩЕ „НИКОЛА ЙОНКОВ ВАПЦАРОВ“**
**Автор:** Симеон Чавдаров Букуров
**Специалност:** Киберсигурност · **Факултетен №:** 626426116

**УЧЕБНА СИМУЛАЦИЯ — НЯМА РЕАЛЕН QAKBOT ИНЦИДЕНТ**

**Дело:** NS-20261130-2527F9A3 · **Дата:** 2026-11-30T14:38:31Z

## 1. Резюме и установени факти

- Делото NS-20261130-2527F9A3 съдържа 39 регистрирани синтетични събития, 11 фиктивни транзакции и 7 прочетени учебни банкови сметки.
- Първоначалният вход е фиктивен имейл от 203.0.113.45 към USR-0142 на 2026-11-30T14:39:07Z (събитие EV-0004).
- Потребителят USR-0142 отваря учебния прикачен файл на 2026-11-30T14:39:14Z от работната си станция FIN-WS01 и адрес 198.51.100.11 (EV-0005). Това е сценарният момент на начално компрометиране.
- Локално са отчетени 7 прочитания на фиктивни записи. За всеки запис са запазени номер на сметка, титуляр, баланс, час и Event ID.
- Етапът по извеждане на данни е локална учебна доставка (без мрежа) в 2026-11-30T14:41:12Z (събитие EV-0027). Реален мрежов трансфер няма.
- Сценарно осчетоводен неоторизиран превод: 17,005.37 EUR. Блокирани фиктивни заявки: 6,017.36 EUR; те не се считат за загуба.

## 2. Засегнати системи и идентификации

Начален работен компютър, потребител, IP адрес и време се извличат от регистрираните събития.

| Параметър | Наблюдавана стойност |
|---|---|
| Начален потребител | USR-0142 |
| Начална работна станция | FIN-WS01 |
| IP на служителя | 198.51.100.11 |
| IP на фиктивния външен подател | 203.0.113.45 |

## 3. Прочетени и копирани учебни сметки

| Event ID | Прочетена UTC | Сметка | Титуляр | Баланс |
|---|---|---|---|---:|
| EV-0018 | 2026-11-30T14:40:35Z | TEST-ACC-1002 | Atlas Logistics DEMO | 247,500.00 EUR |
| EV-0019 | 2026-11-30T14:40:39Z | TEST-ACC-1004 | Fjord Wholesale DEMO | 74,600.00 EUR |
| EV-0020 | 2026-11-30T14:40:42Z | TEST-ACC-1005 | Meridian Services DEMO | 93,200.00 EUR |
| EV-0021 | 2026-11-30T14:40:44Z | TEST-ACC-1006 | NovaCloud DEMO | 163,400.00 EUR |
| EV-0022 | 2026-11-30T14:40:47Z | TEST-ACC-1007 | Eclipse Manufacturing DEMO | 287,000.00 EUR |
| EV-0023 | 2026-11-30T14:40:50Z | TEST-ACC-1008 | Copperline Tech DEMO | 56,900.00 EUR |
| EV-0024 | 2026-11-30T14:40:53Z | TEST-ACC-1009 | Silver Coast Imports DEMO | 142,600.00 EUR |

## 4. Резултат от предполагаемо извеждане

**Статус:** Локална учебна доставка (без мрежа)

```json
{
  "copied_file_sha256": "fdd1de7d13275aef84299d765f746b9edddb5ff24a973cc6ee0f6605400b795a",
  "documented_external_ip": "203.0.113.45",
  "local_sink_file": "evidence/mock_external_sink/received_accounts.json",
  "real_network_transfer": false,
  "result": "LOCAL_SIMULATED_DELIVERY",
  "simulated_leaked_account_ids": [
    "TEST-ACC-1002",
    "TEST-ACC-1004",
    "TEST-ACC-1005",
    "TEST-ACC-1006",
    "TEST-ACC-1007",
    "TEST-ACC-1008",
    "TEST-ACC-1009"
  ],
  "simulated_leaked_count": 7
}
```

## 5. Финансови аномалии

| Транзакция | Състояние | Потребител | Сума |
|---|---|---|---:|
| TX-00008 | SETTLED | USR-0142 | 17,005.37 EUR |
| TX-00006 | REJECTED | USR-0142 | 6,017.36 EUR |

## 6. Пълна хронология

| Event ID | UTC | Етап | Потребител | IP | Цел | Действие |
|---|---|---|---|---|---|---|
| EV-0001 | 2026-11-30T14:38:31Z | Нормална работа | SYSTEM | APP | FIN-SRV01 | Създадено учебно дело; системата обработва фиктивни преводи |
| EV-0002 | 2026-11-30T14:38:32Z | Нормална работа | USR-0142 | 198.51.100.11 | FIN-WS01 | Успешно влизане в корпоративното приложение |
| EV-0003 | 2026-11-30T14:39:01Z | Нормална работа | USR-0319 | 198.51.100.13 | FIN-SRV01 | IN 7,130.17 EUR; SETTLED; Aurora Retail DEMO |
| EV-0004 | 2026-11-30T14:39:07Z | Начален достъп | USR-0142 | 203.0.113.45 | MAIL-SRV01 | Фиктивно входящо писмо за USR-0142 с прикачен файл Supplier_Statement_Nov.zip |
| EV-0005 | 2026-11-30T14:39:14Z | Начален достъп | USR-0142 | 198.51.100.11 | FIN-WS01 | USR-0142 отваря подозрителна фактура Supplier_Statement_Nov.zip на FIN-WS01 |
| EV-0006 | 2026-11-30T14:39:24Z | Изпълнение | USR-0142 | 198.51.100.11 | FIN-WS01 | Синтетичен процесен сигнал: документ -> необичайно дъщерно изпълнение |
| EV-0007 | 2026-11-30T14:39:28Z | Изпълнение | USR-0142 | 198.51.100.11 | FIN-WS01 | Създаден е безвреден локален маркер на предполагаем компонент |
| EV-0008 | 2026-11-30T14:39:31Z | Нормална работа | USR-0319 | 198.51.100.13 | FIN-SRV01 | IN 9,504.54 EUR; SETTLED; Atlas Logistics DEMO |
| EV-0009 | 2026-11-30T14:39:35Z | Устойчивост | USR-0142 | 198.51.100.11 | FIN-WS01 | Синтетичен запис за предполагаема устойчивост в Registry |
| EV-0010 | 2026-11-30T14:39:44Z | Проучване | USR-0142 | 198.51.100.11 | FIN-WS01 | Отчетено е фиктивно събиране на системна информация от FIN-WS01 |
| EV-0011 | 2026-11-30T14:39:49Z | Идентификационни данни | USR-0142 | 198.51.100.11 | FIN-WS01 | Синтетичен сигнал за опит за достъп до тестови идентификационни данни |
| EV-0012 | 2026-11-30T14:40:01Z | Нормална работа | USR-0521 | 198.51.100.15 | FIN-SRV01 | IN 3,092.09 EUR; SETTLED; Eclipse Manufacturing DEMO |
| EV-0013 | 2026-11-30T14:40:04Z | C2 | USR-0142 | 198.51.100.11 | update-audit.example | Фиктивна DNS заявка към update-audit.example |
| EV-0014 | 2026-11-30T14:40:08Z | C2 | USR-0142 | 198.51.100.11 | 203.0.113.45 | Фиктивна C2 комуникация 198.51.100.11 -> 203.0.113.45:443 |
| EV-0015 | 2026-11-30T14:40:21Z | Странично придвижване | USR-0142 | 198.51.100.11 | FIN-SRV01 (198.51.100.40) | Предполагаем логически достъп от FIN-WS01 към FIN-SRV01 |
| EV-0016 | 2026-11-30T14:40:31Z | Нормална работа | USR-0521 | 198.51.100.15 | FIN-SRV01 | OUT 8,999.77 EUR; SETTLED; Silver Coast Imports DEMO |
| EV-0017 | 2026-11-30T14:40:32Z | Достъп до регистъра | USR-0142 | 198.51.100.11 | FIN-SRV01/198.51.100.40 | Фиктивна заявка към учебния банков регистър на FIN-SRV01 |
| EV-0018 | 2026-11-30T14:40:35Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1002 (Atlas Logistics DEMO) |
| EV-0019 | 2026-11-30T14:40:39Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1004 (Fjord Wholesale DEMO) |
| EV-0020 | 2026-11-30T14:40:42Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1005 (Meridian Services DEMO) |
| EV-0021 | 2026-11-30T14:40:44Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1006 (NovaCloud DEMO) |
| EV-0022 | 2026-11-30T14:40:47Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1007 (Eclipse Manufacturing DEMO) |
| EV-0023 | 2026-11-30T14:40:50Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1008 (Copperline Tech DEMO) |
| EV-0024 | 2026-11-30T14:40:53Z | Събиране на данни | USR-0142 | 198.51.100.11 | FIN-SRV01 | Прочетен учебен запис TEST-ACC-1009 (Silver Coast Imports DEMO) |
| EV-0025 | 2026-11-30T14:40:58Z | Локално копиране | USR-0142 | 198.51.100.11 | LOCAL_TRAINING_FILE | Локално копирани 7 измислени банкови сметки в учебен файл |
| EV-0026 | 2026-11-30T14:41:01Z | Нормална работа | USR-0142 | 198.51.100.11 | FIN-SRV01 | IN 10,699.34 EUR; SETTLED; Silver Coast Imports DEMO |
| EV-0027 | 2026-11-30T14:41:12Z | Симулирано изтичане | USR-0142 | 198.51.100.11 | 203.0.113.45 | Учебно 'изтичане': копие на 7 фиктивни сметки в локална папка mock_external_sink |
| EV-0028 | 2026-11-30T14:41:22Z | Финансово въздействие | USR-0142 | 198.51.100.11 | FIN-SRV01 | OUT 6,017.36 EUR; REJECTED; UNRECOGNIZED PAYEE - DEMO |
| EV-0029 | 2026-11-30T14:41:31Z | Нормална работа | USR-0142 | 198.51.100.11 | FIN-SRV01 | IN 1,675.24 EUR; SETTLED; Silver Coast Imports DEMO |
| EV-0030 | 2026-11-30T14:41:31Z | Финансово въздействие | USR-0142 | 198.51.100.11 | FIN-SRV01 | OUT 17,005.37 EUR; SETTLED; UNRECOGNIZED PAYEE - DEMO |
| EV-0031 | 2026-11-30T14:41:41Z | Финансово въздействие | SOC-0001 | 198.51.100.90 | FIN-SRV01 | Несъответствие между фиктивни плащания и очакван счетоводен баланс |
| EV-0032 | 2026-11-30T14:41:45Z | Нарушена отчетност | SYSTEM | 198.51.100.40 | FIN-SRV01 | Фиктивен сигнал за прекъсната задача по архивиране |
| EV-0033 | 2026-11-30T14:41:58Z | Откриване | SOC-0001 | 198.51.100.90 | FIN-WS01 | SOC установява корелирана аномалия: имейл, процес, регистър, данни и плащания |
| EV-0034 | 2026-11-30T14:42:01Z | Нормална работа | USR-0405 | 198.51.100.14 | FIN-SRV01 | OUT 3,208.80 EUR; SETTLED; Copperline Tech DEMO |
| EV-0035 | 2026-11-30T14:42:06Z | Ограничаване | SOC-0001 | 198.51.100.90 | FIN-WS01 | Учебният инцидент е ограничен; не се засягат реални системи |
| EV-0036 | 2026-11-30T14:42:18Z | Възстановяване | SOC-0001 | 198.51.100.90 | FIN-SRV01 | Възстановена е нормалната учебна оперативна дейност |
| EV-0037 | 2026-11-30T14:42:31Z | Нормална работа | USR-0521 | 198.51.100.15 | FIN-SRV01 | IN 9,082.23 EUR; SETTLED; Meridian Services DEMO |
| EV-0038 | 2026-11-30T14:43:01Z | Нормална работа | USR-0521 | 198.51.100.15 | FIN-SRV01 | IN 9,079.46 EUR; SETTLED; Eclipse Manufacturing DEMO |
| EV-0039 | 2026-11-30T14:43:31Z | Приключено | SYSTEM | APP | FORENSIC_REPORT | Петминутната демонстрация е завършена; запазени са доказателствата |

## 7. Подробни доказателства по всяко действие

### EV-0001 — Създадено учебно дело; системата обработва фиктивни преводи

- Време UTC: 2026-11-30T14:38:31Z (t+0 s)
- Тип: `CASE_STARTED` · Риск: `INFO` · MITRE: `—`
- Актор: `SYSTEM` · IP: `APP` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `604a7e9f3903b3030f2a60375dfba8af4cd5572c71ef863e936cea91edfc6fb3`
- Полета:
```json
{
  "duration_seconds": 300
}
```

### EV-0002 — Успешно влизане в корпоративното приложение

- Време UTC: 2026-11-30T14:38:32Z (t+1 s)
- Тип: `USER_LOGIN` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `ab5f3567037095843a491d6539ae85627e4b0e286eb1894900a79c5f573942c4`
- Полета:
```json
{
  "real_authentication": false,
  "role": "Счетоводител"
}
```

### EV-0003 — IN 7,130.17 EUR; SETTLED; Aurora Retail DEMO

- Време UTC: 2026-11-30T14:39:01Z (t+30 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0319` · IP: `198.51.100.13` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `d83b58b72e3db3e728d64cd98e3ad6e76235c598e0ff500f6b45d85542ee219c`
- Полета:
```json
{
  "amount_cents": 713017,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000001",
  "status": "SETTLED",
  "tx_id": "TX-00001"
}
```

### EV-0004 — Фиктивно входящо писмо за USR-0142 с прикачен файл Supplier_Statement_Nov.zip

- Време UTC: 2026-11-30T14:39:07Z (t+36 s)
- Тип: `EMAIL_RECEIVED` · Риск: `MEDIUM` · MITRE: `T1566.001`
- Актор: `USR-0142` · IP: `203.0.113.45` · Цел: `MAIL-SRV01`
- SHA-256 на събитието: `56ed1352fcddbcf571423b4d4161bd40d45cba837960764daf492fc9ec26cf4a`
- Полета:
```json
{
  "attachment": "Supplier_Statement_Nov.zip",
  "mail_id": "<training.NS-20261130-2527F9A3@billing.example>"
}
```

### EV-0005 — USR-0142 отваря подозрителна фактура Supplier_Statement_Nov.zip на FIN-WS01

- Време UTC: 2026-11-30T14:39:14Z (t+43 s)
- Тип: `EMAIL_OPENED` · Риск: `HIGH` · MITRE: `T1204`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `850e05bbf72e6f465c8bb8990d1fffaa0b190a71c8d85b12c73972bc63af37a8`
- Полета:
```json
{
  "attachment": "Supplier_Statement_Nov.zip",
  "real_attachment_executed": false,
  "user_action": "OPENED"
}
```

### EV-0006 — Синтетичен процесен сигнал: документ -> необичайно дъщерно изпълнение

- Време UTC: 2026-11-30T14:39:24Z (t+53 s)
- Тип: `PROCESS_ALERT` · Риск: `HIGH` · MITRE: `T1059`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `eefc725873cd20b6b964e2dbb3ad1bfc5ac27bf4e67afc81fa738429d1f95302`
- Полета:
```json
{
  "child": "powershell.exe",
  "command": "[НЕ Е ИЗПЪЛНЯВАНА КОМАНДА]",
  "parent": "OUTLOOK.EXE",
  "real_process_started": false
}
```

### EV-0007 — Създаден е безвреден локален маркер на предполагаем компонент

- Време UTC: 2026-11-30T14:39:28Z (t+57 s)
- Тип: `FILE_MARKER` · Риск: `MEDIUM` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `1bb6a1e80bed186c9677baeaebe4b87f53961b0e749f46bead052894ff5f094d`
- Полета:
```json
{
  "path": "evidence/training_artifacts/mock_component_marker.txt",
  "real_malware": false,
  "sha256": "40c918476fe59db621e40f9095d6a7d46ae9fac546bc8570be6b526de1bfb046"
}
```

### EV-0008 — IN 9,504.54 EUR; SETTLED; Atlas Logistics DEMO

- Време UTC: 2026-11-30T14:39:31Z (t+60 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0319` · IP: `198.51.100.13` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `66f9805fae1530ddf27ec1f81a8da4b6b072fc9027f48cd07230c42d8b141967`
- Полета:
```json
{
  "amount_cents": 950454,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000002",
  "status": "SETTLED",
  "tx_id": "TX-00002"
}
```

### EV-0009 — Синтетичен запис за предполагаема устойчивост в Registry

- Време UTC: 2026-11-30T14:39:35Z (t+64 s)
- Тип: `PERSISTENCE_ALERT` · Риск: `HIGH` · MITRE: `T1547.001`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `b4090439e64f0a374c2b4ad1ec9fb3a3099ad0ddd3af68f26315729eb51fbc06`
- Полета:
```json
{
  "actual_registry_change": false,
  "registry_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\DemoHelper"
}
```

### EV-0010 — Отчетено е фиктивно събиране на системна информация от FIN-WS01

- Време UTC: 2026-11-30T14:39:44Z (t+73 s)
- Тип: `HOST_DISCOVERY` · Риск: `MEDIUM` · MITRE: `T1082`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `b81feb78614563bc94a78abd65e62529c683fb67247a95e55332712953fe166f`
- Полета:
```json
{
  "OS": "Windows 11 (fictional)",
  "nearby_hosts": [
    "FIN-SRV01",
    "MAIL-SRV01"
  ],
  "real_scan": false
}
```

### EV-0011 — Синтетичен сигнал за опит за достъп до тестови идентификационни данни

- Време UTC: 2026-11-30T14:39:49Z (t+78 s)
- Тип: `CREDENTIAL_ALERT` · Риск: `HIGH` · MITRE: `T1555`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-WS01`
- SHA-256 на събитието: `227603cc581c6855969328008df1fa686e4db58e7e055ad9b61ef86a7530cdb9`
- Полета:
```json
{
  "mock_credential_ids": [
    "DEMO-KEY-01",
    "DEMO-KEY-02"
  ],
  "real_secrets_accessed": false
}
```

### EV-0012 — IN 3,092.09 EUR; SETTLED; Eclipse Manufacturing DEMO

- Време UTC: 2026-11-30T14:40:01Z (t+90 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0521` · IP: `198.51.100.15` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `3c9eb2d79d22ceedd5477da219cadccc3f13a7f1a14df4683eadc9c275041d06`
- Полета:
```json
{
  "amount_cents": 309209,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000003",
  "status": "SETTLED",
  "tx_id": "TX-00003"
}
```

### EV-0013 — Фиктивна DNS заявка към update-audit.example

- Време UTC: 2026-11-30T14:40:04Z (t+93 s)
- Тип: `DNS_C2_SIMULATED` · Риск: `MEDIUM` · MITRE: `T1071.001`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `update-audit.example`
- SHA-256 на събитието: `b9399263919c5dc149af0900583abf1b52115537984109efbf8a6989af55cb5c`
- Полета:
```json
{
  "documentation_domain": true,
  "real_dns_query": false
}
```

### EV-0014 — Фиктивна C2 комуникация 198.51.100.11 -> 203.0.113.45:443

- Време UTC: 2026-11-30T14:40:08Z (t+97 s)
- Тип: `NETWORK_C2_SIMULATED` · Риск: `HIGH` · MITRE: `T1071.001`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `203.0.113.45`
- SHA-256 на събитието: `a24f0ccea3ccbf67c793c664832f5f39ebf07de58357ee1f660f8b16581c6db3`
- Полета:
```json
{
  "bytes_in_scenario": 2974,
  "port": 443,
  "real_network_connection": false
}
```

### EV-0015 — Предполагаем логически достъп от FIN-WS01 към FIN-SRV01

- Време UTC: 2026-11-30T14:40:21Z (t+110 s)
- Тип: `LATERAL_ACCESS` · Риск: `HIGH` · MITRE: `T1021.002`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01 (198.51.100.40)`
- SHA-256 на събитието: `122a8718c8a64b782739255d381972ce391d4ce1cf0a64c98b889b0dd57aa3b9`
- Полета:
```json
{
  "protocol_label": "SMB",
  "real_smb_connection": false
}
```

### EV-0016 — OUT 8,999.77 EUR; SETTLED; Silver Coast Imports DEMO

- Време UTC: 2026-11-30T14:40:31Z (t+120 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0521` · IP: `198.51.100.15` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `ade6fa7bf489714945351a5421e41b9e869e6b1e7837109d351bb5f2d93ad003`
- Полета:
```json
{
  "amount_cents": 899977,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000004",
  "status": "SETTLED",
  "tx_id": "TX-00004"
}
```

### EV-0017 — Фиктивна заявка към учебния банков регистър на FIN-SRV01

- Време UTC: 2026-11-30T14:40:32Z (t+121 s)
- Тип: `LEDGER_ACCESS` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01/198.51.100.40`
- SHA-256 на събитието: `eb14c96af3e922578f9fa190788317ea35873ceea4fabbf1cc752c6f040d5208`
- Полета:
```json
{
  "dataset": "DEMO_LEDGER.accounts",
  "real_database_query": false
}
```

### EV-0018 — Прочетен учебен запис TEST-ACC-1002 (Atlas Logistics DEMO)

- Време UTC: 2026-11-30T14:40:35Z (t+124 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `1ed7099be6e42c6abed3a15c5cb24c116e48a2acc4cb6d4eae8dfe247bd4c0ab`
- Полета:
```json
{
  "account_id": "TEST-ACC-1002",
  "balance_cents": 24750000,
  "currency": "EUR",
  "owner": "Atlas Logistics DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0019 — Прочетен учебен запис TEST-ACC-1004 (Fjord Wholesale DEMO)

- Време UTC: 2026-11-30T14:40:39Z (t+128 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `d8f40d3041e7c051ecebbde6c2c987dd552c8b1bd2f211ec906f5c722b916d5a`
- Полета:
```json
{
  "account_id": "TEST-ACC-1004",
  "balance_cents": 7460000,
  "currency": "EUR",
  "owner": "Fjord Wholesale DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0020 — Прочетен учебен запис TEST-ACC-1005 (Meridian Services DEMO)

- Време UTC: 2026-11-30T14:40:42Z (t+131 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `45528c17c6040743c5ce00112f6a85a30d9f82a6957b6ee4cbe542a287efab94`
- Полета:
```json
{
  "account_id": "TEST-ACC-1005",
  "balance_cents": 9320000,
  "currency": "EUR",
  "owner": "Meridian Services DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0021 — Прочетен учебен запис TEST-ACC-1006 (NovaCloud DEMO)

- Време UTC: 2026-11-30T14:40:44Z (t+133 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `df748bf24fa32c021d0461fcce89ce00567e1a6fdfc0040396df419a9773f487`
- Полета:
```json
{
  "account_id": "TEST-ACC-1006",
  "balance_cents": 16340000,
  "currency": "EUR",
  "owner": "NovaCloud DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0022 — Прочетен учебен запис TEST-ACC-1007 (Eclipse Manufacturing DEMO)

- Време UTC: 2026-11-30T14:40:47Z (t+136 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `a217cbdf5ee240a8f7cc9902dc01dc1681c0d0a1e96d6cd3cfefceaa3410bb40`
- Полета:
```json
{
  "account_id": "TEST-ACC-1007",
  "balance_cents": 28700000,
  "currency": "EUR",
  "owner": "Eclipse Manufacturing DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0023 — Прочетен учебен запис TEST-ACC-1008 (Copperline Tech DEMO)

- Време UTC: 2026-11-30T14:40:50Z (t+139 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `446cce92635d5e3a068806bdab69a7c059eb255879d2171a93fad48794332958`
- Полета:
```json
{
  "account_id": "TEST-ACC-1008",
  "balance_cents": 5690000,
  "currency": "EUR",
  "owner": "Copperline Tech DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0024 — Прочетен учебен запис TEST-ACC-1009 (Silver Coast Imports DEMO)

- Време UTC: 2026-11-30T14:40:53Z (t+142 s)
- Тип: `ACCOUNT_READ` · Риск: `HIGH` · MITRE: `T1213`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `676ec80f27cc5b52e1705b675252a07dc381ef54eb5f3129b5c07fe8ff580856`
- Полета:
```json
{
  "account_id": "TEST-ACC-1009",
  "balance_cents": 14260000,
  "currency": "EUR",
  "owner": "Silver Coast Imports DEMO",
  "real_bank_data": false,
  "record_type": "synthetic bank account"
}
```

### EV-0025 — Локално копирани 7 измислени банкови сметки в учебен файл

- Време UTC: 2026-11-30T14:40:58Z (t+147 s)
- Тип: `LOCAL_COPY` · Риск: `HIGH` · MITRE: `T1074.001`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `LOCAL_TRAINING_FILE`
- SHA-256 на събитието: `42f6d73260d623cd93a2df9af337455a003e3b694b107be89b022e25f01ad6e0`
- Полета:
```json
{
  "account_ids": [
    "TEST-ACC-1002",
    "TEST-ACC-1004",
    "TEST-ACC-1005",
    "TEST-ACC-1006",
    "TEST-ACC-1007",
    "TEST-ACC-1008",
    "TEST-ACC-1009"
  ],
  "actually_copied_locally": true,
  "file": "evidence/training_artifacts/copied_accounts.json",
  "sha256": "fdd1de7d13275aef84299d765f746b9edddb5ff24a973cc6ee0f6605400b795a"
}
```

### EV-0026 — IN 10,699.34 EUR; SETTLED; Silver Coast Imports DEMO

- Време UTC: 2026-11-30T14:41:01Z (t+150 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `a17164509d58f1fc85b46f8389408a8e86a03d92f2f83c33afaf0513f0dd6a53`
- Полета:
```json
{
  "amount_cents": 1069934,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000005",
  "status": "SETTLED",
  "tx_id": "TX-00005"
}
```

### EV-0027 — Учебно 'изтичане': копие на 7 фиктивни сметки в локална папка mock_external_sink

- Време UTC: 2026-11-30T14:41:12Z (t+161 s)
- Тип: `DATA_EGRESS` · Риск: `HIGH` · MITRE: `T1041`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `203.0.113.45`
- SHA-256 на събитието: `9ff41bb14986b362874d12bc5907550c5dea18a6fa98a381f0f013e6f3925388`
- Полета:
```json
{
  "copied_file_sha256": "fdd1de7d13275aef84299d765f746b9edddb5ff24a973cc6ee0f6605400b795a",
  "documented_external_ip": "203.0.113.45",
  "local_sink_file": "evidence/mock_external_sink/received_accounts.json",
  "real_network_transfer": false,
  "result": "LOCAL_SIMULATED_DELIVERY",
  "simulated_leaked_account_ids": [
    "TEST-ACC-1002",
    "TEST-ACC-1004",
    "TEST-ACC-1005",
    "TEST-ACC-1006",
    "TEST-ACC-1007",
    "TEST-ACC-1008",
    "TEST-ACC-1009"
  ],
  "simulated_leaked_count": 7
}
```

### EV-0028 — OUT 6,017.36 EUR; REJECTED; UNRECOGNIZED PAYEE - DEMO

- Време UTC: 2026-11-30T14:41:22Z (t+171 s)
- Тип: `BANK_TRANSACTION` · Риск: `HIGH` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `d842b00475b417da863a798b71f110354267bc9c61f32fd3d6503e59d503808d`
- Полета:
```json
{
  "amount_cents": 601736,
  "origin": "SYNTHETIC_ATTEMPT",
  "reference": "SIM-0000006",
  "status": "REJECTED",
  "tx_id": "TX-00006"
}
```

### EV-0029 — IN 1,675.24 EUR; SETTLED; Silver Coast Imports DEMO

- Време UTC: 2026-11-30T14:41:31Z (t+180 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `0f89ddeb051ca0d20536f94a8629de5c6e4aacfca76f65ce00ec99ecb98c02ca`
- Полета:
```json
{
  "amount_cents": 167524,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000007",
  "status": "SETTLED",
  "tx_id": "TX-00007"
}
```

### EV-0030 — OUT 17,005.37 EUR; SETTLED; UNRECOGNIZED PAYEE - DEMO

- Време UTC: 2026-11-30T14:41:31Z (t+180 s)
- Тип: `BANK_TRANSACTION` · Риск: `HIGH` · MITRE: `—`
- Актор: `USR-0142` · IP: `198.51.100.11` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `35b464b5e66a6da8414560d78b35944e3c542ea42583c47123acfe4cf55c18e7`
- Полета:
```json
{
  "amount_cents": 1700537,
  "origin": "SYNTHETIC_FRAUD",
  "reference": "SIM-0000008",
  "status": "SETTLED",
  "tx_id": "TX-00008"
}
```

### EV-0031 — Несъответствие между фиктивни плащания и очакван счетоводен баланс

- Време UTC: 2026-11-30T14:41:41Z (t+190 s)
- Тип: `RECONCILIATION_ALERT` · Риск: `HIGH` · MITRE: `—`
- Актор: `SOC-0001` · IP: `198.51.100.90` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `6cc7b439798f7fd2fd6a33847195d0c6b210a4e0812214ee815d3796fe17ca9f`
- Полета:
```json
{
  "blocked_cents": 601736,
  "simulated_fraud_cents": 1700537
}
```

### EV-0032 — Фиктивен сигнал за прекъсната задача по архивиране

- Време UTC: 2026-11-30T14:41:45Z (t+194 s)
- Тип: `BACKUP_ALERT` · Риск: `MEDIUM` · MITRE: `T1490`
- Актор: `SYSTEM` · IP: `198.51.100.40` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `ac0a844a711bfdcb8c2e21241c2d991e55567be173bdd6ca06bda10ade386264`
- Полета:
```json
{
  "assumed_downtime_minutes": 15,
  "real_backup_modified": false
}
```

### EV-0033 — SOC установява корелирана аномалия: имейл, процес, регистър, данни и плащания

- Време UTC: 2026-11-30T14:41:58Z (t+207 s)
- Тип: `SOC_DETECTION` · Риск: `HIGH` · MITRE: `—`
- Актор: `SOC-0001` · IP: `198.51.100.90` · Цел: `FIN-WS01`
- SHA-256 на събитието: `2b0898f4c4843b453177c84a03d6468835e90bd5fad177b9556dd5c341c03cd9`
- Полета:
```json
{
  "trigger_event_ids": [
    "EV-0022",
    "EV-0023",
    "EV-0024",
    "EV-0025",
    "EV-0027",
    "EV-0028",
    "EV-0030",
    "EV-0031"
  ]
}
```

### EV-0034 — OUT 3,208.80 EUR; SETTLED; Copperline Tech DEMO

- Време UTC: 2026-11-30T14:42:01Z (t+210 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0405` · IP: `198.51.100.14` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `84dedb6633715b42589213d99f42a34c10a82da9dd041558f9e8d61783220af9`
- Полета:
```json
{
  "amount_cents": 320880,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000009",
  "status": "SETTLED",
  "tx_id": "TX-00009"
}
```

### EV-0035 — Учебният инцидент е ограничен; не се засягат реални системи

- Време UTC: 2026-11-30T14:42:06Z (t+215 s)
- Тип: `CONTAINMENT` · Риск: `INFO` · MITRE: `—`
- Актор: `SOC-0001` · IP: `198.51.100.90` · Цел: `FIN-WS01`
- SHA-256 на събитието: `3039df8be9f1829c34942b5a95d7b31aa27ef3c0cafa171ccaec7f8151828603`
- Полета:
```json
{
  "fictional_isolation": true,
  "real_host_isolated": false
}
```

### EV-0036 — Възстановена е нормалната учебна оперативна дейност

- Време UTC: 2026-11-30T14:42:18Z (t+227 s)
- Тип: `RECOVERY` · Риск: `INFO` · MITRE: `—`
- Актор: `SOC-0001` · IP: `198.51.100.90` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `c5265bae9a69a0e9d7fca1d119aece887ad94ef01da59d15e569174c3adad330`
- Полета:
```json
{
  "real_system_changes": false,
  "simulation_only": true
}
```

### EV-0037 — IN 9,082.23 EUR; SETTLED; Meridian Services DEMO

- Време UTC: 2026-11-30T14:42:31Z (t+240 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0521` · IP: `198.51.100.15` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `70ce3c1cef1cc52f693b8ce8d35a3cd7fa79e6298dae45acc3f8ce187b24a862`
- Полета:
```json
{
  "amount_cents": 908223,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000010",
  "status": "SETTLED",
  "tx_id": "TX-00010"
}
```

### EV-0038 — IN 9,079.46 EUR; SETTLED; Eclipse Manufacturing DEMO

- Време UTC: 2026-11-30T14:43:01Z (t+270 s)
- Тип: `BANK_TRANSACTION` · Риск: `INFO` · MITRE: `—`
- Актор: `USR-0521` · IP: `198.51.100.15` · Цел: `FIN-SRV01`
- SHA-256 на събитието: `13c149184266761e6db73058d5a29e8013b6ede59b0d2a678d488bd7029e485c`
- Полета:
```json
{
  "amount_cents": 907946,
  "origin": "LEGITIMATE",
  "reference": "SIM-0000011",
  "status": "SETTLED",
  "tx_id": "TX-00011"
}
```

### EV-0039 — Петминутната демонстрация е завършена; запазени са доказателствата

- Време UTC: 2026-11-30T14:43:31Z (t+300 s)
- Тип: `FINALIZE` · Риск: `INFO` · MITRE: `—`
- Актор: `SYSTEM` · IP: `APP` · Цел: `FORENSIC_REPORT`
- SHA-256 на събитието: `8d23d098dd5194c7f1d57fa63c63278e76f7c59429a7b631162ea29fa67c4c90`
- Полета:
```json
{}
```

## 8. Цялост на доказателствата

- Вътрешна SHA-256 верига: OK — Хеш-веригата е вътрешно последователна (не е цифров подпис)
- Файлове с променен хеш спрямо записа: няма

| Файл | Байтове | SHA-256 |
|---|---:|---|
| `evidence/accounts_demo.csv` | 818 | `a696bdf5884ef40403e122d51e8e8ec65105f0e2e322f226bc13bb97945fccba` |
| `evidence/audit_events.jsonl` | 29557 | `1b1f6240c356e1d2f6ae328648548f61cfdf16240f811ac3d6a1addb54125361` |
| `evidence/email_headers.json` | 454 | `d153be181f4593ab206740b89856fce824fac7425fbf11de116d7f331fe937e3` |
| `evidence/exposed_data_manifest.json` | 628 | `0aa15c168ef0c2b78677574bd38ac9a6eb28b2451c2ffe7c56d4c22f7ad24c76` |
| `evidence/mock_external_sink/received_accounts.json` | 1669 | `fdd1de7d13275aef84299d765f746b9edddb5ff24a973cc6ee0f6605400b795a` |
| `evidence/network_events.csv` | 450 | `cd2bfc2f934cf3485aff70c5f3366751155d53d34e0127a9273bd8f73120ea40` |
| `evidence/process_events.json` | 918 | `9eb4402f799d2c194c0d01302f3aa237754ee5eb7a79ae8659913077b79a9d44` |
| `evidence/registry_events.json` | 862 | `4be1c300c68c87aa56c7ff1b2835c42ca4b27eb98b062e22db162d2334d8298f` |
| `evidence/scenario_config.json` | 267 | `f32ab7aac3f053201ee1c96233bcb60b534612fd044b37fab3d768ac6e6826e5` |
| `evidence/state.json` | 637 | `f076bb6c651422372512afc2ca902d02dd8ce7106b8ec7d30e49fce7c26354f0` |
| `evidence/timeline.csv` | 6881 | `3c57397e73b1856ebcaf299da0c87a278e892ec47d368dc0adf65bd4a06ca103` |
| `evidence/training_artifacts/copied_accounts.json` | 1669 | `fdd1de7d13275aef84299d765f746b9edddb5ff24a973cc6ee0f6605400b795a` |
| `evidence/training_artifacts/mock_component_marker.txt` | 117 | `40c918476fe59db621e40f9095d6a7d46ae9fac546bc8570be6b526de1bfb046` |
| `evidence/transactions.csv` | 1419 | `8d7f4b591816a86c11a59920926cb8e80abf25489a7f3badddfc048bdd76f3fa` |
| `evidence/users_demo.json` | 922 | `a56cc5e7448fbc5e0346f4d8a3892ad6a285cad13ef4e95ab06b4537107c06c2` |

## 9. Изводи и ограничения

Това е контролирано софтуерно упражнение, а не реален криминалистичен образ на заразена машина. Процеси, имейли, DNS, Registry, SMB, C2 и идентификационни данни са описани само в синтетични записи. Реални са единствено генерираните локални текстови/JSON/CSV доказателствени файлове.

Адресите са от документационни IPv4 диапазони; сметките са невалидни учебни идентификатори. Извеждането на данни означава копиране в локална учебна папка или блокиран опит, никога външна мрежова връзка.

MITRE ATT&CK етикетите са аналитични съпоставки, а не доказателство за атрибуция към QakBot. SHA-256 хешовете доказват само вътрешна съгласуваност на файловете в примера, не независима chain of custody.

За реален инцидент са нужни независими Windows/Sysmon/EDR, мрежови, RAM и банкови доказателства.

**Докладът е създаден от Northstar Training Lab, не от Belkasoft.**
