# Social API
REST API для мобильной соцсети: регистрация, профиль, посты, админка. PHP 8, MySQL, JWT.

## Запуск (XAMPP)
1. Папку `api` положить в `htdocs`, включить Apache и MySQL.
2. В phpMyAdmin импортировать `schema.sql`.
3. В `config.php` заменить `secret`.
4. Админ: зарегистрироваться через API, затем `UPDATE users SET role='admin' WHERE email='ваш@email';`
5. Админка: http://localhost/api/public/admin/
6. Тесты: импортировать `postman_collection.json` в Postman и запустить Run collection. Сначала создайте админа (пункт 4); его почта и пароль задаются в переменных `adminEmail`, `adminPassword`.

## Методы
| Метод | Путь | Доступ |
|---|---|---|
| POST | /auth/register (name, email, password), /auth/login | все |
| GET, PUT (name, bio), DELETE | /profile | токен |
| GET | /posts?page=1, /posts/{id} | все |
| POST, PUT, DELETE (body) | /posts, /posts/{id} | автор; удалить может и админ |
| GET, DELETE | /admin/stats, /admin/users, /admin/users/{id} | админ |

Токен: `Authorization: Bearer <token>`. Лимит: 60 запросов в минуту, вход: 10.

## Размещение
Корень сайта должен указывать на `public/`, чтобы `config.php` не был доступен снаружи. Для Nginx: `nginx.conf`, для Apache: `.htaccess`. Включить HTTPS.
