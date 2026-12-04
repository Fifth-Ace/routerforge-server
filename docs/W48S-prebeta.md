# W4.8-S: предбета-стабилизация серверных операций

База: 8c51a4126a21f30a0bfa0a41d23a2f0172a9c593. DEV only.

- В прежней ревизии `update_allowed()` уже проверяет пакетное состояние. Дополнительная проверка нужна в worker и при прямом применении Reverse Proxy. План RFS повторно проверяется при захваченных блокировках update → bootstrap → proxy. Worker ограниченно ожидает передачу блокировки от запускающей команды. Состояния pending/recovery не обходятся. Явное восстановление остаётся доступным.
- До проверки реальной установки пакетов отключён запуск APT-транзакций, включая вызов RPC напрямую. Инвентарь, симуляция, история и согласование ранее начатых операций остаются. Это не удаление Software Manager.
- Из-за изменения managed_proxy.py используется ручная точечная активация исходников с проверкой Git blob, backup и rollback; прежний updater намеренно отклонит несовместимый план. Нет установки пакетов, изменения конфигурации Nginx или перезапуска служб.
- Приёмка: Linux fixtures, отдельный экземпляр Nginx с TLS и rollback, проверка работающих RPC на Kyrtizanki и Master. Не равнозначно доказанному восстановлению после принудительного прерывания реального systemd-worker. Beta публикуется отдельно после полной регрессии.

EN: Pre-beta hardening. The existing update_allowed package gate is retained and extended at mutation/worker boundaries. Package installation is disabled; read-only planning and recovery remain. Manual source activation is required because the existing self-updater deliberately rejects changes to managed_proxy.py. No production proxy reload or APT action is performed by acceptance.
