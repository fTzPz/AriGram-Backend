# AriCord

Отдельный сервис входа через Discord. Запускается независимо от AriGram Backend
и хранит сессии в собственной SQLite. Использует официальный OAuth2
authorization code flow с PKCE S256, одноразовым состоянием и привязкой
к браузеру. Сервис запрашивает только `identify`, получает Discord ID через
`/users/@me` и отзывает разрешение после запроса. Для следующих действий
используется локальная сессия AriCord. Срок этой сессии составляет 12 часов.

## Запуск тестового стенда

1. Зарегистрируйте приложение в Discord Developer Portal и добавьте точный
   HTTPS callback `https://<ваш-тестовый-домен>/oauth/discord/callback`.
2. Задайте через закрытые настройки сервиса `ARICORD_DISCORD_CLIENT_ID`,
   `ARICORD_DISCORD_CLIENT_SECRET`, `ARICORD_DISCORD_REDIRECT_URI` и
   `ARICORD_DB` с путём в закрытом каталоге с постоянным хранилищем.
3. Установите зависимости из корневого `requirements.txt`. Запустите сервис
   на loopback за HTTPS-прокси на том же домене.

```bash
uvicorn aricord.server:create_app --factory --host 127.0.0.1 --port 8001 \
  --proxy-headers --forwarded-allow-ips=127.0.0.1 --no-access-log
```

HTTPS-прокси должен устанавливать исходную схему HTTPS, передавать исходный
Host, формировать доверенный адрес клиента и не журналировать строку запроса
callback. Ограничьте входящий трафик на прокси. Сервис ограничивает запуск OAuth
десятью запросами в минуту для каждого адреса. Откройте корневой URL, нажмите
«Войти через Discord» и после возврата проверьте `GET /session`. Выход
аннулирует только сессию AriCord.

```bash
python -m unittest discover -s tests -p 'test_aricord*.py' -v
```

Тесты используют локальный ответ транспорта Discord. Для проверки с реальным
аккаунтом нужен зарегистрированный клиент. Файл `branding.json` сохраняет
общую палитру. Нативные клиенты, связывание аккаунтов, боты и доступ к серверам
Discord требуют отдельной реализации.

[Discord OAuth2](https://docs.discord.com/developers/topics/oauth2)
