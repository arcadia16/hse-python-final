# hse-python-final — мини-SOC: анализ сетевых атак

Мини-SOC — собирает события из двух источников, ищет подозрительные IP, обогащает их данными из внешних API,
имитирует блокировку и сохраняет отчёт с визуализацией.

## Что делает

Пайплайн (`main.py`) проходит семь шагов:

1. **Preflight** — проверка входных данных (`data/capture.pcap`, `data/auth.log`)
   и API-ключей из `.env`; без них запуск останавливается.
2. **Сбор событий** — два источника:
   - `ScapyPCAPWrapper` (scapy) — разбор pcap-дампа: SSH-трафик определяется
     эвристическим классификатором по payload (скоринг токенов, а не только порт),
     отслеживаются TCP-handshake'и и частые попытки соединений с одного IP;
   - `AuthLogWrapper` — парсинг auth.log: неудачные входы («Invalid user …»).
   Оба источника возвращают события единого типа `Event`.
3. **Анализ** (pandas) — топ-5 подозрительных IP, топ-10 перебираемых
   username'ов, список приватных IP отсекается перед обогащением.
4. **Enrichment** — параллельно два API:
   - **Vulners** — аудит найденных сервисов (баннеры вида `SSH-2.0-OpenSSH_9.3p1`),
     отбор CVE с score >= 7 и пометка эксплойтов;
   - **AbuseIPDB** — проверка репутации IP с вердиктами
     BLOCK (>= 75) / REVIEW (>= 25) / CLEAN, с соблюдением rate limit.
5. **Реагирование** — IP с вердиктом BLOCK имитируется как заблокированный.
6. **Уведомление** — список заблокированных IP отправляется на email
   (Yandex SMTP + пароль приложения).
7. **Отчёт** — `report.json` + `report.csv` и три графика PNG:
   топ-IP с вердиктами, топ-username'ов, распределение CVSS-баллов.

## Структура

    main.py                     — пайплайн и связка всех этапов
    config.py                   — пути, ключи, порт SSH
    data_processors/
      models.py                 — Event, EventSeverity, базовый Source
      pcap.py                   — источник capture.pcap (получен через tcpdump на продовой машине)
      auth.py                   — источник auth.log
      pcap_utils/
        payload_checker.py      — эвристический SSH-классификатор payload
        session.py              — машина состояний TCP-handshake
    enrichment/
      vulners.py                — клиент Vulners (уязвимости)
      abuseipdb.py              — клиент AbuseIPDB (репутация IP)
    utils/
      checker.py                — preflight-проверки
      processor.py              — pandas-анализ событий
      reporter.py               — вердикты, блокировки, отчёт JSON/CSV
      plotter.py                — графики PNG
      yamail.py                 — email-уведомления (Yandex SMTP)

## Перед запуском

1. `pip install -r requirements.txt`
2. Положить в `data/`: `capture.pcap` и `auth.log`. (`tcpdump -w capture.pcap -n not host <your-ipv4> and port 22`, `/var/log/auth.log`)
3. Переименовать `env` в `.env`
4. Внести свои ключи в `.env`

## Данные по этапу 4 будут выгружены на диск со ссылкой в ответе на задание