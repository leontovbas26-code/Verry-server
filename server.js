const express = require('express');
const crypto = require('crypto'); // встроенный модуль Node.js — ничего ставить не нужно
const app = express();
const PORT = process.env.PORT || 3000;

// Render работает через прокси — без этого все посетители будут с одного IP
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' })); // лимит размера тела запроса

// CORS для связи с сайтом
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(204); // preflight-запросы браузера
    next();
});

// ============================================================
// ПАРОЛИ И СЕССИИ
// ИСПРАВЛЕНО: пароли больше не хранятся открытым текстом —
// только необратимый хеш (scrypt) с индивидуальной солью.
// ============================================================
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    return { salt, hash };
}
function verifyPassword(password, salt, hash) {
    const candidate = crypto.scryptSync(password, salt, 64);
    const stored = Buffer.from(hash, 'hex');
    return candidate.length === stored.length && crypto.timingSafeEqual(stored, candidate);
}

// Токены сессий: выдаются при входе/регистрации.
// ИСПРАВЛЕНО: сервер больше не верит присланному username —
// пользователь определяется ТОЛЬКО по токену, чужой баланс не потратить.
const sessions = new Map(); // token -> { username, created }
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000; // 7 дней

function createSession(username) {
    const token = crypto.randomUUID();
    sessions.set(token, { username, created: Date.now() });
    return token;
}
function authUser(req) {
    const body = req.body || {};
    const header = req.get('authorization') || '';
    const token = body.token || header.replace(/^Bearer\s+/i, '');
    if (!token) return null;
    const session = sessions.get(token);
    if (!session) return null;
    if (Date.now() - session.created > SESSION_TTL) { sessions.delete(token); return null; }
    return users.find(u => u.username === session.username) || null;
}

// ============================================================
// ХРАНИЛИЩЕ (пока в оперативной памяти)
// ВНИМАНИЕ: на бесплатном Render данные обнуляются при каждом
// перезапуске/деплое. Для постоянной базы — Supabase/Neon (бесплатно).
// ============================================================
let nextUserId = 1;
let nextCartId = 1;
let nextOrderId = 1;
const users = [];
const orders = [];
let cart = [];

// ИСПРАВЛЕНО: пароль админа берётся из переменной окружения Render,
// а не из публичного кода на GitHub. ОБЯЗАТЕЛЬНО задай ADMIN_PASSWORD
// в панели Render (Environment) — старый пароль "admin123" засветился
// в репозитории и его истории, использовать его больше нельзя!
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD) {
    console.warn('⚠️  ВНИМАНИЕ: не задана переменная окружения ADMIN_PASSWORD!');
    console.warn('⚠️  Админ временно использует небезопасный пароль по умолчанию. Задай свой в панели Render.');
}
{
    const { salt, hash } = hashPassword(ADMIN_PASSWORD || 'admin123');
    users.push({ id: nextUserId++, username: 'admin', salt, hash, role: 'admin', balance: 5000, usedPromos: [] });
}

// Промокоды. Публичные — обычные. Секретный — ТОЛЬКО через переменную
// окружения SECRET_PROMO_CODE (старый код на 9999999 засветился на GitHub — отключён).
const promocodes = [
    { code: 'VERRY2026', reward: 500 },
    { code: 'LEON', reward: 1000 }
];
if (process.env.SECRET_PROMO_CODE) {
    promocodes.push({
        code: String(process.env.SECRET_PROMO_CODE).toUpperCase(),
        reward: Number(process.env.SECRET_PROMO_REWARD) || 10000
    });
}

// Автоматический генератор 100 товаров
const categories = ['Электроника', 'Одежда', 'Обувь', 'Аксессуары'];
const names = [
    ['Смартфон Verry Pro', 'Наушники Nitro', 'Зарядка Flash 65W', 'Смарт-часы Line'],
    ['Худи Оверсайз Black', 'Футболка хлопковая', 'Спортивные штаны Neon', 'Куртка зимняя Tech'],
    ['Кроссовки Street', 'Кеды Classic White', 'Ботинки кожаные', 'Сланцы летние'],
    ['Рюкзак городской', 'Ремень кожаный', 'Кепка Verry Wear', 'Очки солнцезащитные']
];
const products = [];
for (let i = 1; i <= 100; i++) {
    const catIndex = i % categories.length;
    const nameArray = names[catIndex];
    const baseName = nameArray[i % nameArray.length];
    products.push({
        id: i,
        name: `${baseName} #${i}`,
        price: Math.floor(Math.random() * 85) * 100 + 490,
        stock: Math.floor(Math.random() * 25) + 3,
        description: 'Премиальное качество от бренда VERRY. Модель 2026 года. Универсальный размер, высокая прочность и стильный черно-золотой дизайн.',
        category: categories[catIndex]
    });
}
console.log('📦 100 уникальных товаров успешно сгенерированы!');

// ============================================================
// ВАЛИДАЦИЯ И ЗАЩИТА ОТ ПОДБОРА ПАРОЛЯ
// ИСПРАВЛЕНО: раньше пустой {} создавал пользователя и пускал в него.
// ============================================================
function validateCredentials(username, password) {
    if (typeof username !== 'string' || typeof password !== 'string') return 'Нужны логин и пароль';
    const u = username.trim();
    if (u.length < 3 || u.length > 32) return 'Логин: от 3 до 32 символов';
    if (!/^[a-zA-Z0-9_-]+$/.test(u)) return 'Логин: только латиница, цифры, _ и -';
    if (password.length < 6 || password.length > 128) return 'Пароль: от 6 до 128 символов';
    return null;
}
function findUser(username) {
    // Регистронезависимый поиск: "Admin" и "admin" — один и тот же аккаунт
    const u = String(username).trim().toLowerCase();
    return users.find(x => x.username.toLowerCase() === u);
}
function publicUser(user) {
    return { id: user.id, username: user.username, role: user.role, balance: user.balance };
}

// Простой лимит попыток входа/регистрации: 30 за 10 минут с одного IP
const attempts = new Map();
function rateLimit(req, res, next) {
    const now = Date.now();
    const rec = attempts.get(req.ip) || { count: 0, reset: now + 10 * 60 * 1000 };
    if (now > rec.reset) { rec.count = 0; rec.reset = now + 10 * 60 * 1000; }
    rec.count++;
    attempts.set(req.ip, rec);
    if (rec.count > 30) return res.status(429).json({ success: false, error: 'Слишком много попыток. Подождите 10 минут.' });
    next();
}

// ============================================================
// API МАРШРУТЫ
// ============================================================

// Проверка живости сервера (можно пинговать через cron-job.org, чтобы Render не засыпал)
app.get('/', (req, res) => res.json({ ok: true, service: 'verry-server' }));

// Выдача товаров в каталог
app.get('/api/products', (req, res) => res.json(products));

// Регистрация
app.post('/api/register', rateLimit, (req, res) => {
    const { username, password } = req.body || {};
    const err = validateCredentials(username, password);
    if (err) return res.status(400).json({ success: false, error: err });
    if (findUser(username)) return res.status(409).json({ success: false, error: 'Пользователь уже существует' });

    const { salt, hash } = hashPassword(password);
    const newUser = { id: nextUserId++, username: username.trim(), salt, hash, role: 'user', balance: 0, usedPromos: [] };
    users.push(newUser);
    const token = createSession(newUser.username);
    res.json({ success: true, token, user: publicUser(newUser) });
});

// Вход
app.post('/api/login', rateLimit, (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ success: false, error: 'Нужны логин и пароль' });
    }
    const user = findUser(username);
    if (!user || !verifyPassword(password, user.salt, user.hash)) {
        return res.status(401).json({ success: false, error: 'Неверный логин или пароль' });
    }
    const token = createSession(user.username);
    res.json({ success: true, token, user: publicUser(user) });
});

// Корзина пользователя на сервере (только своя или админ)
app.get('/api/cart/:username', (req, res) => {
    const user = authUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Сначала войдите' });
    if (user.role !== 'admin' && user.username.toLowerCase() !== String(req.params.username).toLowerCase()) {
        return res.status(403).json({ success: false, error: 'Это чужая корзина' });
    }
    const userCart = cart
        .filter(item => item.username === req.params.username)
        .map(item => {
            const prod = products.find(p => p.id === item.product_id);
            return {
                cart_item_id: item.id,
                name: prod ? prod.name : 'Удаленный товар',
                price: prod ? prod.price : 0,
                category: prod ? prod.category : 'Общее'
            };
        });
    res.json(userCart);
});

// Активация промокода
app.post('/api/activate-promo', (req, res) => {
    const { code } = req.body || {};
    const user = authUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Сначала войдите' });
    // ИСПРАВЛЕНО: раньше code.toUpperCase() падал с ошибкой 500, если code не прислали
    if (typeof code !== 'string' || !code.trim()) return res.status(400).json({ success: false, error: 'Введите промокод' });

    const promo = promocodes.find(p => p.code === code.trim().toUpperCase());
    if (!promo) return res.status(404).json({ success: false, error: 'Промокод не найден' });
    // ИСПРАВЛЕНО: промокод можно активировать только ОДИН раз на аккаунт
    if (user.usedPromos.includes(promo.code)) {
        return res.status(400).json({ success: false, error: 'Этот промокод уже активирован на вашем аккаунте' });
    }
    user.usedPromos.push(promo.code);
    user.balance += promo.reward;
    res.json({ success: true, reward: promo.reward, newBalance: user.balance });
});

// Покупка товара
app.post('/api/buy', (req, res) => {
    const { productId } = req.body || {};
    // ИСПРАВЛЕНО: пользователь берётся из токена, а не из присланного имени.
    // И добавлена проверка !user — раньше при несуществующем юзере сервер падал с 500.
    const user = authUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Сначала войдите в аккаунт' });

    const product = products.find(p => p.id === Number(productId));
    if (!product) return res.status(404).json({ success: false, error: 'Товар не найден' });
    if (product.stock <= 0) return res.status(400).json({ success: false, error: 'Товара нет в наличии' });
    if (user.balance < product.price) return res.status(400).json({ success: false, error: 'Недостаточно средств на балансе' });

    user.balance -= product.price;
    product.stock -= 1;
    cart.push({
        id: nextCartId++,
        username: user.username,
        product_id: product.id,
        purchase_date: new Date().toISOString()
    });
    res.json({ success: true, newBalance: user.balance, product: { id: product.id, name: product.name, price: product.price, category: product.category } });
});

// Оформление заказа. Деньги НЕ списываются повторно — они уже списаны в /api/buy.
// Здесь заказ фиксируется; выдачу ссылок на файлы добавишь в помеченном месте.
app.post('/api/checkout', (req, res) => {
    const { items } = req.body || {};
    const user = authUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Сначала войдите' });
    if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ success: false, error: 'Корзина пуста' });

    const total = items.reduce((sum, it) => sum + (Number(it.price) || 0) * (Number(it.quantity) || 0), 0);
    const order = {
        id: nextOrderId++,
        username: user.username,
        items: items.map(it => ({ id: Number(it.id), title: String(it.title || ''), quantity: Number(it.quantity) || 1, price: Number(it.price) || 0 })),
        total,
        date: new Date().toISOString()
    };
    orders.push(order);
    cart = cart.filter(item => item.username !== user.username); // покупки переехали в заказ
    // TODO: здесь выдай пользователю ссылки на купленные файлы
    res.json({ success: true, order: { id: order.id, total: order.total, date: order.date } });
});

// Завоз товаров на склад — ТОЛЬКО для админа по токену
// ИСПРАВЛЕНО: раньше любой мог прислать {"username":"admin"} и пополнить склад
app.post('/api/admin/restock', (req, res) => {
    const user = authUser(req);
    if (!user || user.role !== 'admin') return res.status(403).json({ success: false, error: 'Доступ запрещен!' });
    products.forEach(product => { product.stock = Math.floor(Math.random() * 16) + 15; });
    console.log('🚚 Массовый завоз товаров оформлен!');
    res.json({ success: true, message: 'Склад успешно пополнен всеми товарами!' });
});

// Пинг онлайна (адрес правильный: /api/ping — фронтенд раньше слал не сюда)
// ИСПРАВЛЕНО: окно активности 90 секунд вместо 2 — пинговать можно раз в 30 сек,
// а не каждую секунду. Пустое тело больше не роняет сервер.
const activeUsers = new Map();
app.post('/api/ping', (req, res) => {
    const { username } = req.body || {};
    const key = (typeof username === 'string' && username.trim()) ? username.trim() : req.ip;
    activeUsers.set(key, Date.now());
    const now = Date.now();
    for (const [k, t] of activeUsers) if (now - t > 90000) activeUsers.delete(k);
    res.json({ success: true, online: activeUsers.size });
});

// ============================================================
// ОНЛАЙН-СЧЁТЧИК (SSE) — мгновенный подсчёт открытых вкладок
// Одно открытое SSE-соединение = одна открытая вкладка сайта.
// Как только вкладка закрывается, соединение рвётся и число
// уменьшается сразу, без опросов по таймеру.
// ВАЖНО: блок стоит ДО 404-заглушки, иначе роут до неё не дойдёт.
// ============================================================
const onlineClients = new Set();

function sendOnline(res) {
    try {
        res.write(`data: ${JSON.stringify({ online: onlineClients.size })}\n\n`);
    } catch {
        onlineClients.delete(res);
    }
}

function broadcastOnline() {
    for (const res of onlineClients) sendOnline(res);
}

app.get('/api/online/stream', (req, res) => {
    res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no' // чтобы прокси на Render не буферизировал события
    });
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    onlineClients.add(res);
    // Просим браузер переподключаться быстро, если соединение оборвалось
    try { res.write('retry: 3000\n\n'); } catch {}
    broadcastOnline(); // всем, включая нового: стало на 1 больше

    // Пустой комментарий каждые 25 сек — держит соединение живым через прокси
    const heartbeat = setInterval(() => {
        try { res.write(': ping\n\n'); } catch {}
    }, 25000);

    // Снимаем клиента один раз, даже если close прилетит и от req, и от res
    let closed = false;
    function cleanup() {
        if (closed) return;
        closed = true;
        clearInterval(heartbeat);
        onlineClients.delete(res);
        broadcastOnline(); // мгновенно: стало на 1 меньше
    }
    res.on('close', cleanup);
    req.on('close', cleanup);
});

// Обычная проверка числа одной строчкой (не обязательна, удобна для тестов)
app.get('/api/online', (req, res) => {
    res.json({ online: onlineClients.size });
});

// Аккуратные JSON-ответы вместо HTML-страниц с текстом ошибки
app.use((req, res) => res.status(404).json({ success: false, error: 'Такого эндпоинта нет' }));
app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ success: false, error: 'Некорректный JSON в запросе' });
    console.error('Внутренняя ошибка:', err);
    res.status(500).json({ success: false, error: 'Внутренняя ошибка сервера' });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`⚡ Облачный сервер VERRY успешно запущен на порту: ${PORT}`);
});
