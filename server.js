'use strict';

/**
 * Verry marketplace backend.
 *
 * Безопасность построена на следующих правилах:
 *  - личность пользователя определяется ТОЛЬКО серверной сессией (токен),
 *    поля username/role/balance из тела запроса никогда не являются доказательством;
 *  - цены, названия товаров, итоги и остатки берутся только из серверного состояния;
 *  - деньги списываются на сервере в /api/buy, в /api/checkout они не списываются
 *    повторно, но состав заказа пересобирается из оплаченных серверных записей;
 *  - пароли хранятся как scrypt-хеш с индивидуальной солью, сравнение — timing-safe;
 *  - сессии хранятся в памяти в виде SHA-256 от токена (сам токен на сервере не лежит);
 *  - вход/регистрация/промокоды ограничены по частоте (IP + аккаунт), чтобы
 *    подбор пароля и перебор промокода были невыгодны;
 *  - администратор создаётся только при заданном и достаточно длинном ADMIN_PASSWORD.
 *
 * Аутентификация выполняется через заголовок `Authorization: Bearer <token>`
 * (для совместимости со старым фронтендом токен также принимается в поле `token`
 * тела JSON). Cookie не используются, поэтому классический CSRF к API неприменим —
 * браузер не прикладывает токен к запросам с чужого сайта автоматически.
 */

const express = require('express');
const crypto = require('crypto');
const { promisify } = require('util');

const scryptAsync = promisify(crypto.scrypt);

// ------------------------------------------------------------
// Константы
// ------------------------------------------------------------
const SCRYPT_KEYLEN = 64;
const DEFAULT_SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 дней
const MAX_SESSIONS = 50000;
const MAX_ORDERS = 20000;
const MAX_CART_ROWS_PER_USER = 1000;
const MAX_CART_ITEMS_PER_CHECKOUT = 100;
const MAX_ORDER_UNITS = 100;

const MAX_SSE_CLIENTS = 500;
const MAX_SSE_PER_IP = 3;
const SSE_HEARTBEAT_MS = 25000;

const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;
const MAX_IDEMPOTENCY_KEYS = 5000;

const MAX_ONLINE_KEYS = 10000;
const ONLINE_WINDOW_MS = 90000;

const MAX_PROMO_USED = 100;
const MAX_BALANCE = 1e9;

const DEFAULT_BODY_LIMIT = '32kb';
const MAX_USERNAME_LEN = 32;
const MAX_PASSWORD_LEN = 128;

// Лимиты частоты запросов (можно переопределить через options.rateLimits в тестах).
const DEFAULT_RATE_LIMITS = {
    general: { windowMs: 60 * 1000, max: 600 },          // все /api запросы с одного IP
    loginIp: { windowMs: 10 * 60 * 1000, max: 30 },      // попытки входа с IP
    loginUser: { windowMs: 10 * 60 * 1000, max: 15 },    // попытки входа по логину
    loginGlobal: { windowMs: 60 * 60 * 1000, max: 1000 },// защита CPU от глобального перебора
    registerIp: { windowMs: 60 * 60 * 1000, max: 20 },   // регистрации с IP
    registerGlobal: { windowMs: 60 * 60 * 1000, max: 300 },
    write: { windowMs: 60 * 1000, max: 120 },            // изменения состояния (по IP)
    buyUser: { windowMs: 60 * 1000, max: 60 },           // покупки с одного аккаунта
    promoUser: { windowMs: 60 * 60 * 1000, max: 10 }     // перебор промокодов с аккаунта
};

// ------------------------------------------------------------
// Вспомогательные функции
// ------------------------------------------------------------
function sha256Hex(value) {
    return crypto.createHash('sha256').update(value).digest('hex');
}

function normalizeTrustProxy(value) {
    if (value === undefined || value === null) return 1; // Render работает за прокси
    if (typeof value !== 'string') return value;
    const s = value.trim();
    if (s === '') return 1;
    if (s === 'true') return true;
    if (s === 'false') return false;
    if (/^\d+$/.test(s)) return Number(s);
    return s;
}

function parseBoolean(value, fallback) {
    if (value === undefined || value === null || value === '') return fallback;
    return /^(1|true|yes|on)$/i.test(String(value));
}

function splitList(value) {
    if (Array.isArray(value)) return value.map(v => String(v).trim()).filter(Boolean);
    if (typeof value !== 'string') return [];
    return value.split(',').map(s => s.trim()).filter(Boolean);
}

function envRateLimitOverrides(env) {
    const overrides = {};
    for (const name of Object.keys(DEFAULT_RATE_LIMITS)) {
        const envName = name.replace(/[A-Z]/g, c => '_' + c).toUpperCase();
        const maxRaw = env[`RL_${envName}_MAX`];
        const windowRaw = env[`RL_${envName}_WINDOW_MS`];
        const cfg = {};
        if (maxRaw !== undefined && /^\d+$/.test(String(maxRaw))) {
            const max = Number(maxRaw);
            if (max > 0) cfg.max = max;
        }
        if (windowRaw !== undefined && /^\d+$/.test(String(windowRaw))) {
            const windowMs = Number(windowRaw);
            if (windowMs >= 1000) cfg.windowMs = windowMs;
        }
        if (Object.keys(cfg).length > 0) overrides[name] = cfg;
    }
    return overrides;
}

function scryptMaxmem(params) {
    // 128 * N * r — память одного вызова scrypt, с запасом.
    return Math.max(32 * 1024 * 1024, 128 * params.N * params.r * 2);
}

// ------------------------------------------------------------
// Фабрика приложения
// ------------------------------------------------------------
function createApp(options = {}) {
    const app = express();
    const logger = options.logger || console;
    const scryptParams = { ...DEFAULT_SCRYPT_PARAMS, ...(options.scryptParams || {}) };
    const scryptMaxmemBytes = scryptMaxmem(scryptParams);
    const bodyLimit = options.bodyLimit || DEFAULT_BODY_LIMIT;
    // Источник случайности вынесен в опцию, чтобы тесты могли фиксировать каталог.
    const random = typeof options.random === 'function' ? options.random : Math.random;
    const rateLimitEnabled = options.disableRateLimit !== undefined
        ? !options.disableRateLimit
        : !parseBoolean(process.env.RATE_LIMIT_DISABLED, false);

    const limits = { ...DEFAULT_RATE_LIMITS };
    // Порядок: значения по умолчанию -> переменные окружения -> опции (тесты).
    for (const [name, cfg] of Object.entries(envRateLimitOverrides(process.env))) {
        limits[name] = { ...(limits[name] || {}), ...cfg };
    }
    for (const [name, cfg] of Object.entries(options.rateLimits || {})) {
        limits[name] = { ...(limits[name] || {}), ...cfg };
    }

    app.disable('x-powered-by');
    app.set('trust proxy', normalizeTrustProxy(
        options.trustProxy !== undefined ? options.trustProxy : process.env.TRUST_PROXY
    ));

    // --------------------------------------------------------
    // Базовые заголовки безопасности
    // --------------------------------------------------------
    app.use((req, res, next) => {
        res.set('X-Content-Type-Options', 'nosniff');
        res.set('X-Frame-Options', 'DENY');
        res.set('Referrer-Policy', 'no-referrer');
        res.set('Cache-Control', 'no-store');
        next();
    });

    // --------------------------------------------------------
    // CORS: по умолчанию * (запросы с токеном в заголовке, без cookie),
    // но при заданном ALLOWED_ORIGINS разрешены только перечисленные источники.
    // --------------------------------------------------------
    const allowedOrigins = options.allowedOrigins !== undefined
        ? splitList(options.allowedOrigins)
        : splitList(process.env.ALLOWED_ORIGINS);
    const allowAnyOrigin = allowedOrigins.length === 0 || allowedOrigins.includes('*');

    app.use((req, res, next) => {
        res.vary('Origin');
        const origin = req.get('origin');
        const originAllowed = !origin || allowAnyOrigin || allowedOrigins.includes(origin);

        if (origin && originAllowed) {
            res.set('Access-Control-Allow-Origin', allowAnyOrigin ? '*' : origin);
            res.set('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
            res.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
            res.set('Access-Control-Max-Age', '600');
        }

        if (req.method === 'OPTIONS') {
            if (!originAllowed) {
                return res.status(403).json({ success: false, error: 'Источник запроса не разрешён' });
            }
            return res.sendStatus(204);
        }
        next();
    });

    // --------------------------------------------------------
    // Разбор JSON с жёстким лимитом размера тела
    // --------------------------------------------------------
    app.use(express.json({ limit: bodyLimit, strict: true }));

    // --------------------------------------------------------
    // Пароли: асинхронный scrypt, чтобы не блокировать event loop
    // --------------------------------------------------------
    async function hashPassword(password) {
        const salt = crypto.randomBytes(16).toString('hex');
        const hash = await scryptAsync(password, salt, SCRYPT_KEYLEN, {
            ...scryptParams,
            maxmem: scryptMaxmemBytes
        });
        return { salt, hash: hash.toString('hex') };
    }

    async function verifyPassword(password, salt, hash) {
        if (typeof hash !== 'string' || typeof salt !== 'string') return false;
        const stored = Buffer.from(hash, 'hex');
        if (stored.length !== SCRYPT_KEYLEN) return false;
        const candidate = await scryptAsync(password, salt, stored.length, {
            ...scryptParams,
            maxmem: scryptMaxmemBytes
        });
        return crypto.timingSafeEqual(stored, candidate);
    }

    // Фиктивные данные для выравнивания времени ответа: при несуществующем
    // логине сервер тратит столько же CPU, сколько при неверном пароле.
    const dummyCredentials = (() => {
        const salt = crypto.randomBytes(16).toString('hex');
        const hash = crypto.scryptSync(
            crypto.randomBytes(16).toString('hex'),
            salt,
            SCRYPT_KEYLEN,
            { ...scryptParams, maxmem: scryptMaxmemBytes }
        ).toString('hex');
        return { salt, hash };
    })();

    // --------------------------------------------------------
    // Хранилище (в памяти процесса)
    // --------------------------------------------------------
    let nextUserId = 1;
    let nextCartId = 1;
    let nextOrderId = 1;
    const users = [];
    const usersById = new Map();
    const usersByName = new Map(); // lower-case username -> user
    const orders = [];
    const cart = [];

    function registerUserRecord(user) {
        users.push(user);
        usersById.set(user.id, user);
        usersByName.set(user.username.toLowerCase(), user);
        return user;
    }

    function findUser(username) {
        if (typeof username !== 'string') return undefined;
        return usersByName.get(username.trim().toLowerCase());
    }

    function publicUser(user) {
        return { id: user.id, username: user.username, role: user.role, balance: user.balance };
    }

    // --------------------------------------------------------
    // Администратор: только при заданном и достаточно длинном пароле
    // --------------------------------------------------------
    const adminPassword = options.adminPassword !== undefined
        ? options.adminPassword
        : process.env.ADMIN_PASSWORD;
    const MIN_ADMIN_PASSWORD_LEN = 12;

    if (!adminPassword) {
        logger.warn('[security] ADMIN_PASSWORD не задан — административный аккаунт отключён. ' +
            'Задайте переменную окружения ADMIN_PASSWORD (не короче ' + MIN_ADMIN_PASSWORD_LEN + ' символов).');
    } else if (String(adminPassword).length < MIN_ADMIN_PASSWORD_LEN) {
        logger.error('[security] ADMIN_PASSWORD короче ' + MIN_ADMIN_PASSWORD_LEN + ' символов — ' +
            'административный аккаунт не создан. Смените пароль в настройках окружения.');
    } else {
        const { salt, hash } = (() => {
            const salt = crypto.randomBytes(16).toString('hex');
            const h = crypto.scryptSync(String(adminPassword), salt, SCRYPT_KEYLEN, {
                ...scryptParams,
                maxmem: scryptMaxmemBytes
            });
            return { salt, hash: h.toString('hex') };
        })();
        registerUserRecord({
            id: nextUserId++,
            username: 'admin',
            salt,
            hash,
            role: 'admin',
            balance: 5000,
            usedPromos: []
        });
    }

    // --------------------------------------------------------
    // Промокоды
    // --------------------------------------------------------
    const promocodes = [
        { code: 'VERRY2026', reward: 500 },
        { code: 'LEON', reward: 1000 }
    ];
    if (process.env.SECRET_PROMO_CODE) {
        const code = String(process.env.SECRET_PROMO_CODE).trim().toUpperCase();
        const reward = Number(process.env.SECRET_PROMO_REWARD);
        if (code.length < 4 || code.length > 64) {
            logger.warn('[security] SECRET_PROMO_CODE имеет некорректную длину и не будет активирован.');
        } else if (!Number.isInteger(reward) || reward <= 0 || reward > MAX_BALANCE) {
            logger.warn('[security] SECRET_PROMO_REWARD должен быть целым числом от 1 до ' + MAX_BALANCE + '.');
        } else {
            promocodes.push({ code, reward });
        }
    }

    // --------------------------------------------------------
    // Каталог (синтетические товары)
    // --------------------------------------------------------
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
            price: Math.floor(random() * 85) * 100 + 490,
            stock: Math.floor(random() * 25) + 3,
            description: 'Премиальное качество от бренда VERRY. Модель 2026 года. Универсальный размер, высокая прочность и стильный черно-золотой дизайн.',
            category: categories[catIndex]
        });
    }
    const productsById = new Map(products.map(p => [p.id, p]));

    // --------------------------------------------------------
    // Сессии
    // --------------------------------------------------------
    const sessions = new Map(); // sha256(token) -> { userId, created, lastSeen }

    function issueSession(user) {
        const token = crypto.randomBytes(32).toString('base64url');
        sessions.set(sha256Hex(token), { userId: user.id, created: Date.now(), lastSeen: Date.now() });
        if (sessions.size > MAX_SESSIONS) pruneSessions();
        return token;
    }

    function pruneSessions() {
        const now = Date.now();
        for (const [key, session] of sessions) {
            if (now - session.created > SESSION_TTL_MS) sessions.delete(key);
        }
        // Map хранит порядок вставки — удаляем самые старые, если всё ещё много.
        while (sessions.size > MAX_SESSIONS) {
            const oldest = sessions.keys().next().value;
            sessions.delete(oldest);
        }
    }

    function readToken(req) {
        const header = req.get('authorization') || '';
        const match = /^Bearer\s+([A-Za-z0-9\-_.~+/=]{20,200})$/i.exec(header.trim());
        if (match) return match[1];
        const body = req.body;
        if (body && typeof body === 'object' && typeof body.token === 'string' &&
            body.token.length >= 20 && body.token.length <= 200) {
            return body.token;
        }
        return null;
    }

    function authUser(req) {
        const token = readToken(req);
        if (!token) return null;
        const key = sha256Hex(token);
        const session = sessions.get(key);
        if (!session) return null;
        const now = Date.now();
        if (now - session.created > SESSION_TTL_MS) {
            sessions.delete(key);
            return null;
        }
        session.lastSeen = now;
        const user = usersById.get(session.userId);
        if (!user) {
            sessions.delete(key);
            return null;
        }
        return user;
    }

    function requireAuth(req, res, next) {
        const user = authUser(req);
        if (!user) return res.status(401).json({ success: false, error: 'Сначала войдите в аккаунт' });
        req.user = user;
        next();
    }

    // --------------------------------------------------------
    // Ограничение частоты запросов
    // --------------------------------------------------------
    function createLimiter({ windowMs, max }) {
        const hits = new Map(); // key -> { count, reset }
        let lastSweep = Date.now();

        function sweep(now) {
            for (const [key, rec] of hits) {
                if (rec.reset <= now) hits.delete(key);
            }
            while (hits.size > MAX_ONLINE_KEYS) {
                hits.delete(hits.keys().next().value);
            }
        }

        return function check(key) {
            const now = Date.now();
            if (now - lastSweep > 60 * 1000) {
                sweep(now);
                lastSweep = now;
            }
            let rec = hits.get(key);
            if (!rec || rec.reset <= now) {
                rec = { count: 0, reset: now + windowMs };
                hits.set(key, rec);
            }
            rec.count += 1;
            if (rec.count > max) {
                return { limited: true, retryAfter: Math.max(1, Math.ceil((rec.reset - now) / 1000)) };
            }
            return { limited: false };
        };
    }

    const limiters = {
        general: createLimiter(limits.general),
        loginIp: createLimiter(limits.loginIp),
        loginUser: createLimiter(limits.loginUser),
        loginGlobal: createLimiter(limits.loginGlobal),
        registerIp: createLimiter(limits.registerIp),
        registerGlobal: createLimiter(limits.registerGlobal),
        write: createLimiter(limits.write),
        buyUser: createLimiter(limits.buyUser),
        promoUser: createLimiter(limits.promoUser)
    };

    const ipKey = (req) => req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
    const usernameKey = (req) => {
        const value = req.body && req.body.username;
        if (typeof value !== 'string') return null;
        const normalized = value.trim().toLowerCase();
        if (!normalized || normalized.length > MAX_USERNAME_LEN + 32) return null;
        return normalized;
    };
    const accountKey = (req) => (req.user ? `user:${req.user.id}` : ipKey(req));

    function limit(limiter, keyFn) {
        return (req, res, next) => {
            if (!rateLimitEnabled) return next();
            let key;
            try {
                key = keyFn(req);
            } catch {
                key = null;
            }
            if (key === null || key === undefined) return next();
            const result = limiter(key);
            if (result.limited) {
                res.set('Retry-After', String(result.retryAfter));
                return res.status(429).json({
                    success: false,
                    error: 'Слишком много запросов. Попробуйте позже.'
                });
            }
            next();
        };
    }

    // --------------------------------------------------------
    // Валидация
    // --------------------------------------------------------
    function validateCredentials(username, password) {
        if (typeof username !== 'string' || typeof password !== 'string') return 'Нужны логин и пароль';
        const u = username.trim();
        if (u.length < 3 || u.length > MAX_USERNAME_LEN) return 'Логин: от 3 до 32 символов';
        if (!/^[a-zA-Z0-9_-]+$/.test(u)) return 'Логин: только латиница, цифры, _ и -';
        if (password.length < 6 || password.length > MAX_PASSWORD_LEN) return 'Пароль: от 6 до 128 символов';
        return null;
    }

    function parseProductId(value) {
        if (typeof value === 'string' && value.trim() !== '' && /^\d+$/.test(value.trim())) {
            value = Number(value);
        }
        return Number.isInteger(value) && value > 0 && value <= 1e9 ? value : null;
    }

    function parseQuantity(value, fallback, max) {
        if (value === undefined || value === null) return fallback;
        const n = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
        if (!Number.isInteger(n) || n < 1 || n > max) return null;
        return n;
    }

    // --------------------------------------------------------
    // Идемпотентность повторных запросов покупки
    // --------------------------------------------------------
    const idempotency = new Map(); // `${userId}:${key}` -> { status, body, expires }

    function getCachedResponse(userId, key) {
        if (!key) return null;
        const record = idempotency.get(`${userId}:${key}`);
        if (!record) return null;
        if (record.expires < Date.now()) {
            idempotency.delete(`${userId}:${key}`);
            return null;
        }
        return record;
    }

    function cacheResponse(userId, key, status, body) {
        if (!key) return;
        if (idempotency.size > MAX_IDEMPOTENCY_KEYS) {
            const now = Date.now();
            for (const [k, rec] of idempotency) {
                if (rec.expires < now) idempotency.delete(k);
            }
            while (idempotency.size > MAX_IDEMPOTENCY_KEYS) {
                idempotency.delete(idempotency.keys().next().value);
            }
        }
        idempotency.set(`${userId}:${key}`, {
            status,
            body,
            expires: Date.now() + IDEMPOTENCY_TTL_MS
        });
    }

    // ========================================================
    // МАРШРУТЫ
    // ========================================================

    app.use('/api', limit(limiters.general, ipKey));

    const writeLimit = limit(limiters.write, accountKey);

    // Проверка живости
    app.get('/', (req, res) => res.json({ ok: true, service: 'verry-server' }));

    // Каталог
    app.get('/api/products', (req, res) => {
        res.json(products.map(p => ({
            id: p.id,
            name: p.name,
            price: p.price,
            stock: p.stock,
            description: p.description,
            category: p.category
        })));
    });

    // Регистрация
    app.post('/api/register',
        limit(limiters.registerIp, ipKey),
        limit(limiters.registerGlobal, () => 'global'),
        async (req, res) => {
            const { username, password } = req.body || {};
            const err = validateCredentials(username, password);
            if (err) return res.status(400).json({ success: false, error: err });
            if (findUser(username)) return res.status(409).json({ success: false, error: 'Пользователь уже существует' });

            const { salt, hash } = await hashPassword(password);
            const newUser = registerUserRecord({
                id: nextUserId++,
                username: username.trim(),
                salt,
                hash,
                role: 'user',
                balance: 0,
                usedPromos: []
            });
            const token = issueSession(newUser);
            // Код 200 сохранён для совместимости с текущим фронтендом.
            res.json({ success: true, token, user: publicUser(newUser) });
        });

    // Вход
    app.post('/api/login',
        limit(limiters.loginIp, ipKey),
        limit(limiters.loginUser, usernameKey),
        limit(limiters.loginGlobal, () => 'global'),
        async (req, res) => {
            const { username, password } = req.body || {};
            if (typeof username !== 'string' || typeof password !== 'string') {
                return res.status(400).json({ success: false, error: 'Нужны логин и пароль' });
            }
            if (username.length > MAX_USERNAME_LEN + 32 || password.length > MAX_PASSWORD_LEN) {
                return res.status(401).json({ success: false, error: 'Неверный логин или пароль' });
            }

            const user = findUser(username);
            // Для несуществующего логина выполняем ту же работу, что и для существующего,
            // чтобы по времени ответа нельзя было перечислять аккаунты.
            const verified = user
                ? await verifyPassword(password, user.salt, user.hash)
                : (await verifyPassword(password, dummyCredentials.salt, dummyCredentials.hash), false);

            if (!user || !verified) {
                return res.status(401).json({ success: false, error: 'Неверный логин или пароль' });
            }

            const token = issueSession(user);
            res.json({ success: true, token, user: publicUser(user) });
        });

    // Выход: серверная сессия удаляется
    app.post('/api/logout', (req, res) => {
        const token = readToken(req);
        if (token) sessions.delete(sha256Hex(token));
        res.json({ success: true });
    });

    // Текущий пользователь
    app.get('/api/me', requireAuth, (req, res) => {
        res.json({ success: true, user: publicUser(req.user) });
    });

    // Корзина пользователя (только своя или админ)
    app.get('/api/cart/:username', requireAuth, (req, res) => {
        const requested = String(req.params.username || '').trim();
        if (!requested || requested.length > MAX_USERNAME_LEN + 32) {
            return res.status(400).json({ success: false, error: 'Некорректный пользователь' });
        }
        const target = findUser(requested);
        if (!target) return res.status(404).json({ success: false, error: 'Пользователь не найден' });
        if (req.user.role !== 'admin' && req.user.id !== target.id) {
            return res.status(403).json({ success: false, error: 'Это чужая корзина' });
        }

        const userCart = cart
            .filter(item => item.userId === target.id && !item.consumed)
            .map(item => {
                const prod = productsById.get(item.product_id);
                return {
                    cart_item_id: item.id,
                    product_id: item.product_id,
                    name: item.name || (prod ? prod.name : 'Удаленный товар'),
                    price: item.price,
                    category: prod ? prod.category : 'Общее'
                };
            });
        res.json(userCart);
    });

    // Активация промокода
    app.post('/api/activate-promo',
        writeLimit,
        requireAuth,
        limit(limiters.promoUser, accountKey),
        (req, res) => {
            const { code } = req.body || {};
            if (typeof code !== 'string' || !code.trim()) {
                return res.status(400).json({ success: false, error: 'Введите промокод' });
            }
            if (code.length > 64) {
                return res.status(400).json({ success: false, error: 'Промокод слишком длинный' });
            }
            if (req.user.usedPromos.length >= MAX_PROMO_USED) {
                return res.status(400).json({ success: false, error: 'Достигнут лимит активированных промокодов' });
            }

            const promo = promocodes.find(p => p.code === code.trim().toUpperCase());
            if (!promo) return res.status(404).json({ success: false, error: 'Промокод не найден' });
            if (req.user.usedPromos.includes(promo.code)) {
                return res.status(400).json({ success: false, error: 'Этот промокод уже активирован на вашем аккаунте' });
            }
            if (!Number.isInteger(promo.reward) || promo.reward <= 0) {
                return res.status(500).json({ success: false, error: 'Некорректная конфигурация промокода' });
            }

            const newBalance = Math.min(MAX_BALANCE, req.user.balance + promo.reward);
            req.user.usedPromos.push(promo.code);
            req.user.balance = newBalance;
            res.json({ success: true, reward: promo.reward, newBalance: req.user.balance });
        });

    // Покупка товара.
    // price/stock/balance проверяются только по серверным данным, а списание
    // и уменьшение остатка выполняются в одном синхронном блоке (без await),
    // поэтому параллельные запросы не могут «дважды» пройти проверку баланса.
    app.post('/api/buy', writeLimit, requireAuth, limit(limiters.buyUser, accountKey), (req, res) => {
        const body = req.body || {};
        const productId = parseProductId(body.productId);
        if (productId === null) {
            return res.status(400).json({ success: false, error: 'Некорректный идентификатор товара' });
        }
        const quantity = parseQuantity(body.quantity, 1, 10);
        if (quantity === null) {
            return res.status(400).json({ success: false, error: 'Количество: от 1 до 10' });
        }

        const idempotencyKey = typeof body.idempotencyKey === 'string' &&
            body.idempotencyKey.length >= 8 && body.idempotencyKey.length <= 100
            ? body.idempotencyKey
            : null;

        const cached = getCachedResponse(req.user.id, idempotencyKey);
        if (cached) return res.status(cached.status).json(cached.body);

        const product = productsById.get(productId);
        if (!product) return res.status(404).json({ success: false, error: 'Товар не найден' });
        if (product.stock < quantity) {
            return res.status(400).json({ success: false, error: 'Товара нет в наличии' });
        }

        const cost = product.price * quantity;
        if (!Number.isSafeInteger(cost) || cost <= 0) {
            return res.status(500).json({ success: false, error: 'Некорректная цена товара' });
        }
        if (req.user.balance < cost) {
            return res.status(400).json({ success: false, error: 'Недостаточно средств на балансе' });
        }

        const unpaidRows = cart.reduce(
            (sum, row) => sum + (row.userId === req.user.id && !row.consumed ? 1 : 0), 0
        );
        if (unpaidRows + quantity > MAX_CART_ROWS_PER_USER) {
            return res.status(400).json({
                success: false,
                error: 'Слишком много неоформленных покупок. Оформите заказ и повторите попытку.'
            });
        }

        // --- атомарное изменение состояния (всё синхронно) ---
        req.user.balance -= cost;
        product.stock -= quantity;
        const purchaseDate = new Date().toISOString();
        const rows = [];
        for (let i = 0; i < quantity; i++) {
            const row = {
                id: nextCartId++,
                userId: req.user.id,
                username: req.user.username,
                product_id: product.id,
                price: product.price,
                name: product.name,
                purchase_date: purchaseDate,
                consumed: false
            };
            cart.push(row);
            rows.push(row);
        }

        const response = {
            success: true,
            newBalance: req.user.balance,
            product: {
                id: product.id,
                name: product.name,
                price: product.price,
                category: product.category
            },
            quantity,
            cartItemIds: rows.map(r => r.id)
        };
        cacheResponse(req.user.id, idempotencyKey, 200, response);
        res.json(response);
    });

    // Оформление заказа.
    // Деньги списаны в /api/buy; здесь сервер пересобирает состав заказа
    // из собственных оплаченных записей. Цены и названия из запроса игнорируются,
    // итог считается только по серверным данным.
    app.post('/api/checkout', writeLimit, requireAuth, (req, res) => {
        const { items } = req.body || {};
        if (!Array.isArray(items) || items.length === 0) {
            return res.status(400).json({ success: false, error: 'Корзина пуста' });
        }
        if (items.length > MAX_CART_ITEMS_PER_CHECKOUT) {
            return res.status(400).json({ success: false, error: 'Слишком много позиций в заказе' });
        }

        const availableRows = cart.filter(row => row.userId === req.user.id && !row.consumed);
        const rowsById = new Map(availableRows.map(row => [row.id, row]));
        const rowsByProduct = new Map();
        for (const row of availableRows) {
            if (!rowsByProduct.has(row.product_id)) rowsByProduct.set(row.product_id, []);
            rowsByProduct.get(row.product_id).push(row);
        }

        const usedRowIds = new Set();
        const selectedRows = [];
        let totalUnits = 0;

        for (const item of items) {
            if (!item || typeof item !== 'object' || Array.isArray(item)) {
                return res.status(400).json({ success: false, error: 'Некорректная позиция заказа' });
            }

            // Вариант 1: ссылка на конкретную оплаченную запись корзины.
            if (item.cart_item_id !== undefined) {
                const rowId = parseProductId(item.cart_item_id);
                const row = rowId === null ? null : rowsById.get(rowId);
                if (!row || usedRowIds.has(row.id)) {
                    return res.status(400).json({ success: false, error: 'Оплаченная позиция не найдена' });
                }
                usedRowIds.add(row.id);
                selectedRows.push({ row, quantity: 1 });
                totalUnits += 1;
                if (totalUnits > MAX_ORDER_UNITS) {
                    return res.status(400).json({ success: false, error: 'Слишком много единиц товара' });
                }
                continue;
            }

            // Вариант 2: товар и количество — сервер сам находит оплаченные записи.
            const productId = parseProductId(item.id !== undefined ? item.id : item.productId);
            if (productId === null) {
                return res.status(400).json({ success: false, error: 'Некорректный товар в корзине' });
            }
            const quantity = parseQuantity(item.quantity, 1, MAX_ORDER_UNITS);
            if (quantity === null) {
                return res.status(400).json({ success: false, error: 'Некорректное количество товара' });
            }
            totalUnits += quantity;
            if (totalUnits > MAX_ORDER_UNITS) {
                return res.status(400).json({ success: false, error: 'Слишком много единиц товара' });
            }

            const candidates = rowsByProduct.get(productId) || [];
            const free = candidates.filter(row => !usedRowIds.has(row.id));
            if (free.length < quantity) {
                return res.status(400).json({
                    success: false,
                    error: 'В корзине нет оплаченного товара в нужном количестве'
                });
            }
            for (let i = 0; i < quantity; i++) {
                usedRowIds.add(free[i].id);
                selectedRows.push({ row: free[i], quantity: 1 });
            }
        }

        // Сумма считается только по серверным ценам, зафиксированным при покупке.
        let total = 0;
        const orderItems = selectedRows.map(({ row, quantity }) => {
            const lineTotal = row.price * quantity;
            if (!Number.isSafeInteger(lineTotal) || lineTotal <= 0) {
                throw new Error('Некорректная серверная цена в корзине');
            }
            total += lineTotal;
            return {
                id: row.product_id,
                product_id: row.product_id,
                title: row.name,
                quantity,
                price: row.price
            };
        });

        const order = {
            id: nextOrderId++,
            userId: req.user.id,
            username: req.user.username,
            items: orderItems,
            total,
            date: new Date().toISOString()
        };
        orders.push(order);
        if (orders.length > MAX_ORDERS) orders.shift();

        // Из корзины уходят только оформленные позиции; чужие и неоплаченные не трогаем.
        for (const row of selectedRows) row.consumed = true;
        for (const rowId of usedRowIds) {
            const index = cart.findIndex(r => r.id === rowId);
            if (index !== -1) cart.splice(index, 1);
        }

        res.json({
            success: true,
            order: {
                id: order.id,
                total: order.total,
                date: order.date,
                items: order.items
            }
        });
    });

    // Завоз товаров на склад — только администратор (роль проверяется на сервере)
    app.post('/api/admin/restock', writeLimit, requireAuth, (req, res) => {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ success: false, error: 'Доступ запрещен!' });
        }
        for (const product of products) {
            const added = Math.floor(random() * 16) + 15;
            product.stock = Math.min(9999, product.stock + added);
        }
        logger.info('[admin] Склад пополнен (пользователь id=' + req.user.id + ')');
        res.json({ success: true, message: 'Склад успешно пополнен всеми товарами!' });
    });

    // Пинг онлайна. Неаутентифицированный пинг учитывается по IP,
    // присланное имя не используется как ключ и не раздувает память.
    const activeUsers = new Map();
    app.post('/api/ping', writeLimit, (req, res) => {
        const user = authUser(req);
        const key = user ? `user:${user.id}` : `ip:${ipKey(req)}`;

        const claimed = req.body && req.body.username;
        if (claimed !== undefined && claimed !== null &&
            (typeof claimed !== 'string' || claimed.length > MAX_USERNAME_LEN + 32)) {
            return res.status(400).json({ success: false, error: 'Некорректное имя пользователя' });
        }

        activeUsers.set(key, Date.now());
        const now = Date.now();
        for (const [k, t] of activeUsers) {
            if (now - t > ONLINE_WINDOW_MS) activeUsers.delete(k);
        }
        while (activeUsers.size > MAX_ONLINE_KEYS) {
            activeUsers.delete(activeUsers.keys().next().value);
        }
        res.json({ success: true, online: activeUsers.size });
    });

    // ========================================================
    // ОНЛАЙН-СЧЁТЧИК (SSE)
    // ========================================================
    const onlineClients = new Set();
    const onlineByIp = new Map();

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
        const ip = ipKey(req);
        if (onlineClients.size >= MAX_SSE_CLIENTS) {
            return res.status(503).json({ success: false, error: 'Слишком много подключений' });
        }
        if ((onlineByIp.get(ip) || 0) >= MAX_SSE_PER_IP) {
            return res.status(429).json({ success: false, error: 'Слишком много подключений с этого адреса' });
        }

        res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache, no-transform',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        });
        if (typeof res.flushHeaders === 'function') res.flushHeaders();

        onlineClients.add(res);
        onlineByIp.set(ip, (onlineByIp.get(ip) || 0) + 1);
        try { res.write('retry: 3000\n\n'); } catch {}
        broadcastOnline();

        const heartbeat = setInterval(() => {
            try { res.write(': ping\n\n'); } catch {}
        }, SSE_HEARTBEAT_MS);

        let closed = false;
        function cleanup() {
            if (closed) return;
            closed = true;
            clearInterval(heartbeat);
            onlineClients.delete(res);
            const count = (onlineByIp.get(ip) || 1) - 1;
            if (count <= 0) onlineByIp.delete(ip);
            else onlineByIp.set(ip, count);
            broadcastOnline();
        }
        res.on('close', cleanup);
        req.on('close', cleanup);
    });

    app.get('/api/online', (req, res) => {
        res.json({ online: onlineClients.size });
    });

    // --------------------------------------------------------
    // 404 и обработка ошибок
    // --------------------------------------------------------
    app.use((req, res) => res.status(404).json({ success: false, error: 'Такого эндпоинта нет' }));

    // eslint-disable-next-line no-unused-vars
    app.use((err, req, res, next) => {
        if (err && err.type === 'entity.too.large') {
            return res.status(413).json({ success: false, error: 'Слишком большой запрос' });
        }
        if (err && err.type === 'entity.parse.failed') {
            return res.status(400).json({ success: false, error: 'Некорректный JSON в запросе' });
        }
        if (err && (err.type === 'charset.unsupported' || err.type === 'encoding.unsupported')) {
            return res.status(415).json({ success: false, error: 'Неподдерживаемая кодировка запроса' });
        }
        if (err && err.type === 'request.aborted') {
            return res.status(400).json({ success: false, error: 'Запрос прерван' });
        }

        // Важно: тело запроса и его поля (пароли, токены) в лог не попадают.
        logger.error('[server] необработанная ошибка:', err && err.name, err && err.stack);
        res.status(500).json({ success: false, error: 'Внутренняя ошибка сервера' });
    });

    return app;
}

module.exports = { createApp };

if (require.main === module) {
    const PORT = Number(process.env.PORT) || 3000;
    const app = createApp();
    app.listen(PORT, '0.0.0.0', () => {
        console.log(`⚡ Облачный сервер VERRY успешно запущен на порту: ${PORT}`);
    });
}
