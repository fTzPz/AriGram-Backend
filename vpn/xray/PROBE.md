# Проверка настоящего узла AriVPN

`probe.py` измеряет доступность операторского HTTPS-ресурса через выбранный
VLESS + REALITY + Vision узел и задержку запроса. Он запускает настоящий
Xray **26.11.9**, передаёт имя HTTPS-сервера через SOCKS для разрешения на узле
и проверяет CA/имя в сертификате. Успешный ACK node-agent означает применение
конфигурации и локальный listener; эта проверка отдельно подтверждает передачу
данных. Она не измеряет скорость, не устанавливает системный VPN и не проверяет
Android/Windows TUN, блокировку трафика вне VPN или доступность из другой сети.

## Запуск оператором

Нужны Linux, Python 3.10+ и официальный Xray 26.11.9 для нужной архитектуры.
Проверьте архив по опубликованному upstream digest, затем зафиксируйте SHA-256
извлечённого исполняемого файла. SHA-256 архива и бинарного файла различаются.
Бинарь не должен быть symlink, доступным для записи группе/остальным, setuid,
setgid или иметь file capabilities. Проверка слушает только loopback на
случайном непривилегированном порту.

Сохраните ответ собственного `/v1/vpn/sub/<token>?format=arigram` как
`profile.json` с правами **0600** для текущего пользователя. Файл содержит
UUID доступа; не добавляйте его в git. Ссылка подписки и UUID не передаются
в аргументах probe. Программа не скачивает подписку и не принимает произвольный
Xray JSON. Она разрешает только текущий строгий формат AriGram с
`type=tcp`, `security=reality`, `flow=xtls-rprx-vision`, `fp=chrome` и
`encryption=none`, каноническими ключами и UUID4. Дубли ключей JSON/query,
неизвестные поля, истёкшие подписки и небезопасные права файла отклоняются.

Из корня Backend:

```sh
python3 -m vpn.xray.probe \
  --profile /secure/path/profile.json \
  --node-id own-node-id \
  --xray /opt/arivpn/xray \
  --xray-sha256 OPERATOR_VERIFIED_BINARY_SHA256 \
  --url https://probe.your-domain.example/health \
  --expected-status 204 \
  --timeout 10
```

Замените пример своими адресами и закреплённым digest. URL проверки должен
принадлежать оператору, использовать HTTPS и не содержать логин, пароль,
query или fragment. Перенаправления не выполняются. Допускается ровно выбранный
статус 200 или 204. Проверка сертификата и имени обязательна; параметра
`allowInsecure` нет.

В stdout выводится один JSON-объект с полями `node_id`, `ok`, `latency_ms`,
`error_code`. При успехе `error_code` равен `null`, код выхода — 0. При ошибке
код выхода — 1, выводится фиксированный код без UUID, ключа, URI, URL подписки
или сырых сообщений core/TLS. `latency_ms` измеряет SOCKS + TLS + HTTPS обмен,
не включает проверку/запуск бинаря; это один запрос, а не статистическая оценка
пропускной способности. Если запрос ещё не начат, задержка равна `null`.

Общий срок SOCKS/TLS/HTTP обмена ограничен 1–30 секундами, даже если сервер
передаёт ответ медленно по частям. Версия бинаря, проверка конфигурации и старт
listener имеют отдельные границы по 3 секунды. Тело ограничено 64 КиБ,
общий поток HTTP-ответа — 80 КиБ. Core получает временный JSON с правами 0600
в каталоге 0700; по завершении процесс прекращается, каталог удаляется.
Linux parent-death wrapper прекращает core и при аварийной смерти probe.

## Воспроизводимая локальная проверка без внешнего узла

Из корня Backend:

```sh
ARIGRAM_XRAY_BINARY=/absolute/path/to/verified/xray \
  python3 -m unittest discover -s vpn/xray/tests -p test_reality_smoke.py -v

python3 -m unittest discover -s vpn/xray/tests -p test_probe.py -v
```

Smoke требует OpenSSL CLI, TLS 1.3/X25519 и IPv4/IPv6 loopback. Без
`ARIGRAM_XRAY_BINARY` smoke помечается `skipped`, а не как выполненная передача
данных. Тест создаёт временные ключи и доверенный локальный сертификат,
camouflage TLS target, HTTPS origin и настоящие процессы Xray client/server.
Сервер собирается **производственным `compile_server_config`**. Для положительного
локального случая тест разрешает только свой порт origin на `127.0.0.1` и
`::1` в routing и в `freedom.finalRules`. Вторая оговорка нужна из-за встроенного
запрета private egress в Xray 26.11.9; в production compiler этих исключений нет.

Шесть сценариев проверяют:

- точный случайный HTTPS body через правильные UUID и REALITY public key;
- отказ неверному UUID;
- отказ неверному REALITY public key;
- запрет private egress на неизменённой производственной конфигурации для
  IPv4, IPv6, IPv4-mapped IPv6 и DNS-имени `localhost`;
- настоящий операторский probe с разрешением DNS на узле: локальный Python
  lookup origin специально запрещён;
- отказ probe недоверенному HTTPS-сертификату без доверенного тестового CA.

Быстрые проверки дополнительно подтверждают строгий импорт, права файла,
отказ symlink, дубликатам JSON/query, истёкшим профилям, произвольной конфигурации
и отключению TLS verification. Отдельные регрессии проверяют немедленный отказ
FIFO вместо зависания verifier и обязательный `ok:false`/код выхода 1 при сбое
остановки процесса или удаления временного каталога после успешного запроса.
Они не заменяют реальные сетевые сценарии.

## Upstream

- [Официальный выпуск Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)
- [Закреплённый VLESS/REALITY client transport](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/reality/reality.go)
- [Закреплённые freedom finalRules](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/freedom/freedom.go)
- [Спецификация VLESS URI](https://github.com/XTLS/Xray-core/discussions/716)
