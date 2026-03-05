/**
 * Лабораторная работа 4: SQL-инъекции
 * Демонстрация уязвимости и методов защиты
 */

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();

// Подключение к БД (в памяти)
const db = new sqlite3.Database(':memory:');

// Инициализация тестовой БД
db.serialize(() => {
  db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('admin', 'secret123', 1)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('user1', 'qwerty', 0)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('user2', 'password', 0)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('testuser', 'test123', 0)");
  
  console.log('✓ База данных инициализирована');
  console.log('✓ Таблица users создана с тестовыми данными');
});

// Логирование запросов (дополнительное задание)
const fs = require('fs');
const logFile = path.join(__dirname, 'queries.log');

function logQuery(query, params = []) {
  const timestamp = new Date().toISOString();
  const logEntry = `[${timestamp}] Query: ${query} | Params: ${JSON.stringify(params)}\n`;
  fs.appendFileSync(logFile, logEntry);
  
  // Проверка на попытку SQL-инъекции
  const suspiciousPatterns = ["'", '"', '--', 'UNION', 'OR 1=1', 'DROP', 'DELETE', 'INSERT'];
  const isSuspicious = suspiciousPatterns.some(pattern => 
    query.toUpperCase().includes(pattern.toUpperCase())
  );
  
  if (isSuspicious) {
    console.log(`⚠️ Подозрительный запрос: ${query}`);
  }
}

// ============================================
// ЧАСТЬ 1: УЯЗВИМОЕ ПРИЛОЖЕНИЕ
// ============================================

/**
 * Уязвимый поиск пользователей - НЕ ИСПОЛЬЗОВАТЬ В ПРОДАКШЕНЕ!
 * Уязвимость: конкатенация строк в SQL-запросе
 */
app.get('/vulnerable/search', (req, res) => {
  const username = req.query.username || '';
  
  console.log('\n=== УЯЗВИМЫЙ ЗАПРОС ===');
  console.log(`Параметр username: ${username}`);
  
  // Уязвимость: конкатенация строк вместо параметризованного запроса
  const sql = `SELECT * FROM users WHERE username = '${username}'`;
  console.log(`SQL-запрос: ${sql}`);
  
  logQuery(sql);
  
  db.all(sql, (err, rows) => {
    if (err) {
      console.error('Ошибка БД:', err.message);
      return res.status(500).json({ error: 'Ошибка БД', details: err.message });
    }
    console.log(`Найдено записей: ${rows.length}`);
    res.json(rows);
  });
});

// ============================================
// ЧАСТЬ 3: ЗАЩИЩЕННОЕ ПРИЛОЖЕНИЕ
// ============================================

/**
 * Проверка входных данных
 */
function validateInput(username) {
  // Проверка на допустимые символы (только буквы и цифры)
  if (!/^[a-zA-Z0-9]+$/.test(username)) {
    return { valid: false, message: 'Недопустимые символы в имени. Разрешены только a, 0-9' };
  }
  
  //-z, A-Z Проверка минимальной и максимальной длины
  if (username.length < 1 || username.length > 50) {
    return { valid: false, message: 'Длина имени должна быть от 1 до 50 символов' };
  }
  
  return { valid: true };
}

/**
 * Защищенный поиск пользователей с использованием параметризованных запросов
 */
app.get('/secure/search', (req, res) => {
  const username = req.query.username || '';
  
  console.log('\n=== ЗАЩИЩЕННЫЙ ЗАПРОС ===');
  console.log(`Параметр username: ${username}`);
  
  // Валидация входных данных
  const validation = validateInput(username);
  if (!validation.valid) {
    console.log(`❌ Валидация не прошла: ${validation.message}`);
    return res.status(400).json({ error: validation.message });
  }
  
  // Безопасный параметризованный запрос
  const sql = "SELECT * FROM users WHERE username = ?";
  console.log(`SQL-запрос: ${sql} с параметром: [${username}]`);
  
  logQuery(sql, [username]);
  
  db.all(sql, [username], (err, rows) => {
    if (err) {
      console.error('Ошибка БД:', err.message);
      return res.status(500).json({ error: 'Ошибка БД', details: err.message });
    }
    console.log(`✓ Запрос выполнен безопасно. Найдено записей: ${rows.length}`);
    res.json(rows);
  });
});

// ============================================
// ДОПОЛНИТЕЛЬНО: Эндпоинт для просмотра логов
// ============================================

app.get('/logs', (req, res) => {
  try {
    if (fs.existsSync(logFile)) {
      const logs = fs.readFileSync(logFile, 'utf8');
      res.type('text/plain').send(logs);
    } else {
      res.send('Логов пока нет');
    }
  } catch (err) {
    res.status(500).send('Ошибка чтения логов');
  }
});

// ============================================
// Главная страница с инструкциями
// ============================================

app.get('/', (req, res) => {
  const html = `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Лабораторная работа 4: SQL-инъекции</title>
  <style>
    body {
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
      max-width: 900px;
      margin: 0 auto;
      padding: 20px;
      background: #f5f5f5;
    }
    h1 { color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }
    h2 { color: #555; margin-top: 30px; }
    .section {
      background: white;
      padding: 20px;
      border-radius: 8px;
      margin: 20px 0;
      box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    .vulnerable { border-left: 4px solid #dc3545; }
    .secure { border-left: 4px solid #28a745; }
    code {
      background: #e9ecef;
      padding: 2px 6px;
      border-radius: 3px;
      font-family: 'Courier New', monospace;
    }
    pre {
      background: #272822;
      color: #f8f8f2;
      padding: 15px;
      border-radius: 5px;
      overflow-x: auto;
    }
    .attack { color: #dc3545; font-weight: bold; }
    .success { color: #28a745; }
    a { color: #007bff; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin: 15px 0;
    }
    th, td {
      border: 1px solid #ddd;
      padding: 10px;
      text-align: left;
    }
    th { background: #007bff; color: white; }
  </style>
</head>
<body>
  <h1>🔬 Лабораторная работа 4: SQL-инъекции</h1>
  
  <div class="section vulnerable">
    <h2>⚠️ Часть 1: Уязвимое приложение</h2>
    <p>Этот эндпоинт использует конкатенацию строк для построения SQL-запроса:</p>
    <pre>GET /vulnerable/search?username=ИМЯ_ПОЛЬЗОВАТЕЛЯ</pre>
    
    <h3>Примеры атак:</h3>
    <table>
      <tr>
        <th>Описание</th>
        <th>URL</th>
      </tr>
      <tr>
        <td>Обычный поиск</td>
        <td><a href="/vulnerable/search?username=admin">/vulnerable/search?username=admin</a></td>
      </tr>
      <tr>
        <td class="attack">SQL-инъекция (вывод всех пользователей)</td>
        <td><a href="/vulnerable/search?username=' OR 1=1 --">/vulnerable/search?username=' OR 1=1 --</a></td>
      </tr>
      <tr>
        <td class="attack">UNION-атака</td>
        <td><a href="/vulnerable/search?username=' UNION SELECT id, username, password, is_admin FROM users --">/vulnerable/search?username=' UNION SELECT id, username, password, is_admin FROM users --</a></td>
      </tr>
    </table>
  </div>
  
  <div class="section secure">
    <h2>✅ Часть 3: Защищенное приложение</h2>
    <p>Этот эндпоинт использует параметризованные запросы и валидацию ввода:</p>
    <pre>GET /secure/search?username=ИМЯ_ПОЛЬЗОВАТЕЛЯ</pre>
    
    <h3>Примеры (атаки теперь не работают):</h3>
    <table>
      <tr>
        <th>Описание</th>
        <th>URL</th>
      </tr>
      <tr>
        <td>Обычный поиск</td>
        <td><a href="/secure/search?username=admin">/secure/search?username=admin</a></td>
      </tr>
      <tr>
        <td class="attack">SQL-инъекция (заблокирована)</td>
        <td><a href="/secure/search?username=' OR 1=1 --">/secure/search?username=' OR 1=1 --</a></td>
      </tr>
      <tr>
        <td class="attack">UNION-атака (заблокирована)</td>
        <td><a href="/secure/search?username=' UNION SELECT id, username, password, is_admin FROM users --">/secure/search?username=' UNION SELECT id, username, password, is_admin FROM users --</a></td>
      </tr>
    </table>
  </div>
  
  <div class="section">
    <h2>📋 Просмотр логов запросов</h2>
    <p><a href="/logs">/logs</a> - все выполненные запросы</p>
  </div>
  
  <div class="section">
    <h2>📊 Тестовые данные в БД</h2>
    <table>
      <tr>
        <th>ID</th>
        <th>Username</th>
        <th>Password</th>
        <th>is_admin</th>
      </tr>
      <tr>
        <td>1</td>
        <td>admin</td>
        <td>secret123</td>
        <td>1</td>
      </tr>
      <tr>
        <td>2</td>
        <td>user1</td>
        <td>qwerty</td>
        <td>0</td>
      </tr>
      <tr>
        <td>3</td>
        <td>user2</td>
        <td>password</td>
        <td>0</td>
      </tr>
      <tr>
        <td>4</td>
        <td>testuser</td>
        <td>test123</td>
        <td>0</td>
      </tr>
    </table>
  </div>
</body>
</html>
  `;
  res.send(html);
});

// Запуск сервера
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════════╗
║     Сервер запущен на http://localhost:${PORT}               ║
╠══════════════════════════════════════════════════════════╣
║  Доступные эндпоинты:                                    ║
║  • http://localhost:${PORT}/ - Главная страница               ║
║  • http://localhost:${PORT}/vulnerable/search - Уязвимый      ║
║  • http://localhost:${PORT}/secure/search - Защищенный        ║
║  • http://localhost:${PORT}/logs - Логи запросов              ║
╚══════════════════════════════════════════════════════════╝
  `);
});

