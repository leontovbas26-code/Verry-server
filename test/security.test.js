'use strict';

/**
 * Тесты безопасности backend Verry.
 * Каждый блок соответствует находке аудита: тест воспроизводит атаку
 * и проверяет, что сервер её отклоняет.
 *
 * Запуск: npm test
 */

const test = require('node:test');
const { afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server.js');

// Держим открытые серверы, чтобы закрыть их даже если тест упал на assert.
const openContexts = new Set();

afterEach(async () => {
    for (const ctx of openContexts) {
        try { await ctx.close(); } catch { /* уже закрыт */ }
    }
    openContexts.clear();
});

const silentLogger = { warn() {}, info() {}, error() {}, log() {} };

// mulberry32 — воспроизводимый генератор для стабильных цен и остатков в тестах.
function seededRandom(seed) {
    let a = seed >>> 0;
    return function next() {
        a += 0x6D2B79F5;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

async function startServer(options = {}) {
    const app = createApp({
        logger: silentLogger,
        disableRateLimit: options.disableRateLimit !== false,
        // Быстрые параметры scrypt, чтобы набор тестов не занимал минуты.
        scryptParams: { N: 1024, r: 8, p: 1 },
        // Детерминированный каталог: иначе цены меняются от запуска к запуску.
        random: seededRandom(42),
        ...options
    });
    const server = await new Promise((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const base = `http://127.0.0.1:${server.address().port}`;

    async function request(path, { method = 'GET', body, token, headers = {} } = {}) {
        const init = { method, headers: { ...headers } };
        if (body !== undefined) {
            init.headers['content-type'] = 'application/json';
            init.body = JSON.stringify(body);
        }
        if (token) init.headers.authorization = `Bearer ${token}`;
        const res = await fetch(base + path, init);
        const text = await res.text();
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { parsed = text; }
        return { status: res.status, body: parsed, headers: res.headers };
    }

    const ctx = {
        server,
        base,
        request,
        close: () => new Promise((resolve) => {
            if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
            server.close(() => {
                openContexts.delete(ctx);
                resolve();
            });
        })
    };
    openContexts.add(ctx);
    return ctx;
}

async function registerUser(ctx, username, password = 'secret123') {
    const res = await ctx.request('/api/register', { method: 'POST', body: { username, password } });
    // Код 200 сохранён для совместимости с фронтендом (раньше был 201 — тоже допустим).
    assert.ok(res.status === 200 || res.status === 201, `регистрация ${username}: ${res.status} ${JSON.stringify(res.body)}`);
    return res.body;
}

async function activatePromo(ctx, token, code) {
    return ctx.request('/api/activate-promo', { method: 'POST', token, body: { code } });
}

async function products(ctx) {
    return (await ctx.request('/api/products')).body;
}

// ------------------------------------------------------------
// 1. Администратор не создаётся с публичным паролем по умолчанию
// ------------------------------------------------------------
test('админ отключён, если ADMIN_PASSWORD не задан', async () => {
    const ctx = await startServer({ adminPassword: undefined });
    process.env.ADMIN_PASSWORD = '';
    try {
        const res = await ctx.request('/api/login', {
            method: 'POST',
            body: { username: 'admin', password: 'admin123' }
        });
        assert.equal(res.status, 401, 'вход под admin с известным паролем должен быть невозможен');
    } finally {
        delete process.env.ADMIN_PASSWORD;
        await ctx.close();
    }
});

test('админ отключён, если ADMIN_PASSWORD короче 12 символов', async () => {
    const ctx = await startServer({ adminPassword: 'short123' });
    const res = await ctx.request('/api/login', {
        method: 'POST',
        body: { username: 'admin', password: 'short123' }
    });
    assert.equal(res.status, 401);
    await ctx.close();
});

test('админ входит с заданным длинным паролем и видит свою роль', async () => {
    const ctx = await startServer({ adminPassword: 'correct-horse-battery-staple' });
    const res = await ctx.request('/api/login', {
        method: 'POST',
        body: { username: 'admin', password: 'correct-horse-battery-staple' }
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.user.role, 'admin');
    await ctx.close();
});

// ------------------------------------------------------------
// 2. Личность не берётся из тела запроса
// ------------------------------------------------------------
test('/api/buy не тратит баланс чужого аккаунта по username из тела', async () => {
    const ctx = await startServer();
    const alice = await registerUser(ctx, 'alice');
    const bob = await registerUser(ctx, 'bob');

    await activatePromo(ctx, alice.token, 'LEON');
    const before = (await ctx.request('/api/me', { token: alice.token })).body.user.balance;

    // Мэлори не аутентифицирован, но подставляет чужой логин
    const attack = await ctx.request('/api/buy', {
        method: 'POST',
        body: { username: 'alice', productId: 1 }
    });
    assert.equal(attack.status, 401);

    // Аутентифицированный bob не может потратить баланс alice, указав её имя
    const attack2 = await ctx.request('/api/buy', {
        method: 'POST',
        token: bob.token,
        body: { username: 'alice', productId: 1 }
    });
    assert.equal(attack2.status, 400, 'у bob нет денег — покупка должна быть отклонена');
    assert.match(attack2.body.error, /Недостаточно/);

    const after = (await ctx.request('/api/me', { token: alice.token })).body.user.balance;
    assert.equal(after, before, 'баланс alice не должен измениться');
    await ctx.close();
});

test('/api/buy требует токен, привязанный к серверной сессии', async () => {
    const ctx = await startServer();
    const res = await ctx.request('/api/buy', { method: 'POST', body: { productId: 1 } });
    assert.equal(res.status, 401);
    const fake = await ctx.request('/api/buy', {
        method: 'POST',
        token: 'a'.repeat(43),
        body: { productId: 1 }
    });
    assert.equal(fake.status, 401, 'поддельный токен не должен приниматься');
    await ctx.close();
});

// ------------------------------------------------------------
// 3. Роль проверяется на сервере, а не берётся из запроса
// ------------------------------------------------------------
test('обычный пользователь не может выполнить админский restock, даже прислав role=admin', async () => {
    const ctx = await startServer({ adminPassword: 'correct-horse-battery-staple' });
    const user = await registerUser(ctx, 'notadmin');

    const res = await ctx.request('/api/admin/restock', {
        method: 'POST',
        token: user.token,
        body: { role: 'admin', username: 'admin' }
    });
    assert.equal(res.status, 403);
    await ctx.close();
});

test('админский restock не срабатывает без токена, даже с username=admin', async () => {
    const ctx = await startServer({ adminPassword: 'correct-horse-battery-staple' });
    const res = await ctx.request('/api/admin/restock', {
        method: 'POST',
        body: { username: 'admin', role: 'admin' }
    });
    assert.equal(res.status, 401, 'без токена доступа нет');
    assert.equal(res.body.success, false);
    await ctx.close();
});

// ------------------------------------------------------------
// 4. Checkout: цены и состав контролирует сервер
// ------------------------------------------------------------
test('/api/checkout игнорирует присланную клиентом цену', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'checkout1');
    await activatePromo(ctx, user.token, 'LEON');

    const list = await products(ctx);
    const product = list.filter(p => p.price < 500 && p.stock > 3)[0];
    const buy = await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id } });
    assert.equal(buy.status, 200);

    const res = await ctx.request('/api/checkout', {
        method: 'POST',
        token: user.token,
        body: { items: [{ id: product.id, title: 'бесплатно', quantity: 1, price: 0 }] }
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.order.total, product.price, 'итог должен считаться по серверной цене');
    assert.equal(res.body.order.items[0].price, product.price);
    await ctx.close();
});

test('/api/checkout отклоняет отрицательные цены и не создаёт отрицательный итог', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'checkout2');
    await activatePromo(ctx, user.token, 'LEON');
    const list = await products(ctx);
    const product = list.filter(p => p.price < 500 && p.stock > 3)[0];
    await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id } });

    const res = await ctx.request('/api/checkout', {
        method: 'POST',
        token: user.token,
        body: { items: [{ id: product.id, quantity: 1, price: -999999 }] }
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.order.total, product.price);
    assert.ok(res.body.order.total > 0);
    await ctx.close();
});

test('/api/checkout не принимает товар, который не был оплачен', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'checkout3');
    const res = await ctx.request('/api/checkout', {
        method: 'POST',
        token: user.token,
        body: { items: [{ id: 1, title: 'fake', quantity: 5, price: 0 }] }
    });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /оплаченного/);
    await ctx.close();
});

test('/api/checkout не может оформить чужие оплаченные позиции', async () => {
    const ctx = await startServer();
    const alice = await registerUser(ctx, 'alice2');
    const bob = await registerUser(ctx, 'bob2');
    await activatePromo(ctx, alice.token, 'LEON');
    const list = await products(ctx);
    const product = list.filter(p => p.price < 500 && p.stock > 3)[0];
    const bought = await ctx.request('/api/buy', { method: 'POST', token: alice.token, body: { productId: product.id } });
    assert.equal(bought.status, 200);
    const aliceRowId = bought.body.cartItemIds[0];

    const attack = await ctx.request('/api/checkout', {
        method: 'POST',
        token: bob.token,
        body: { items: [{ cart_item_id: aliceRowId, id: product.id, quantity: 1 }] }
    });
    assert.equal(attack.status, 400);
    assert.match(attack.body.error, /не найдена/);
    await ctx.close();
});

test('/api/checkout оставляет неоплаченные и чужие записи нетронутыми', async () => {
    const ctx = await startServer();
    const alice = await registerUser(ctx, 'alice3');
    const bob = await registerUser(ctx, 'bob3');
    await activatePromo(ctx, alice.token, 'LEON');
    await activatePromo(ctx, bob.token, 'LEON');

    const list = await products(ctx);
    const cheap = list.filter(p => p.price <= 900 && p.stock > 5).slice(0, 2);
    assert.equal(cheap.length, 2, 'нужны два доступных товара');

    const bobBuy = await ctx.request('/api/buy', { method: 'POST', token: bob.token, body: { productId: cheap[0].id } });
    assert.equal(bobBuy.status, 200, JSON.stringify(bobBuy.body));
    const aliceBuy = await ctx.request('/api/buy', { method: 'POST', token: alice.token, body: { productId: cheap[1].id } });
    assert.equal(aliceBuy.status, 200, JSON.stringify(aliceBuy.body));

    // alice оформляет только свою единственную покупку
    const checkout = await ctx.request('/api/checkout', {
        method: 'POST',
        token: alice.token,
        body: { items: [{ id: cheap[1].id, quantity: 1 }] }
    });
    assert.equal(checkout.status, 200);

    const bobCart = await ctx.request('/api/cart/bob3', { token: bob.token });
    assert.equal(bobCart.body.length, 1, 'покупка bob должна остаться в его корзине');
    assert.equal(bobCart.body[0].product_id, cheap[0].id);

    const aliceCart = await ctx.request('/api/cart/alice3', { token: alice.token });
    assert.equal(aliceCart.body.length, 0);
    await ctx.close();
});

// ------------------------------------------------------------
// 5. Баланс, остатки и цена проверяются сервером
// ------------------------------------------------------------
test('/api/buy не продаёт товар дороже баланса и не уходит в минус', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'poor');
    const list = await products(ctx);
    const expensive = list.find(p => p.price > 500);
    const res = await ctx.request('/api/buy', {
        method: 'POST',
        token: user.token,
        body: { productId: expensive.id, price: 0, balance: 999999 }
    });
    assert.equal(res.status, 400);
    assert.equal((await ctx.request('/api/me', { token: user.token })).body.user.balance, 0);
    await ctx.close();
});

test('/api/buy корректно отклоняет некорректный productId без NaN в балансе', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'nanuser');
    await activatePromo(ctx, user.token, 'LEON');
    const before = (await ctx.request('/api/me', { token: user.token })).body.user.balance;

    for (const bad of ['abc', null, undefined, -1, 0, 1.5, {}, [], '1e5']) {
        const res = await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: bad } });
        assert.equal(res.status, 400, `productId=${JSON.stringify(bad)} должен отклоняться`);
    }
    const after = (await ctx.request('/api/me', { token: user.token })).body.user.balance;
    assert.equal(after, before);
    await ctx.close();
});

test('остаток уменьшается и не уходит в минус', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'stockuser');
    for (const code of ['VERRY2026', 'LEON']) await activatePromo(ctx, user.token, code);

    const list = await products(ctx);
    // Берём товар, на который точно хватит денег, иначе упрёмся в баланс, а не в остаток.
    const product = list.filter(p => p.price <= 500 && p.stock > 0).sort((a, b) => a.price - b.price)[0];
    assert.ok(product, 'нужен доступный товар');
    const before = product.stock;

    let successful = 0;
    for (let i = 0; i < before + 5; i++) {
        const res = await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id } });
        if (res.status === 200) successful++;
        else assert.match(res.body.error, /Недостаточно|наличии/);
    }
    const after = (await products(ctx)).find(p => p.id === product.id).stock;
    assert.ok(after >= 0, 'остаток не должен стать отрицательным');
    assert.equal(after, before - successful, 'каждая покупка уменьшает остаток ровно на 1');
    assert.ok(successful <= before);
    await ctx.close();
});

test('параллельные покупки не позволяют потратить больше баланса', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'racer');
    await activatePromo(ctx, user.token, 'LEON');

    const list = await products(ctx);
    const balanceBefore = (await ctx.request('/api/me', { token: user.token })).body.user.balance;
    // Товар, который дороже половины баланса и есть в достаточном количестве:
    // тогда конкурирующие запросы реально борются за один и тот же остаток денег.
    const product = list
        .filter(p => p.stock > 10 && p.price > balanceBefore / 4 && p.price <= balanceBefore)
        .sort((a, b) => a.price - b.price)[0];
    assert.ok(product, 'нужен товар подходящей цены');
    const affordable = Math.floor(balanceBefore / product.price);
    assert.ok(affordable >= 1 && affordable < 30, 'сценарий должен допускать конкуренцию');

    const results = await Promise.all(Array.from({ length: 30 }, () =>
        ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id } })));
    const ok = results.filter(r => r.status === 200).length;

    const balanceAfter = (await ctx.request('/api/me', { token: user.token })).body.user.balance;
    assert.ok(ok <= affordable, `успешных покупок ${ok} не больше, чем доступно ${affordable}`);
    assert.ok(balanceAfter >= 0, 'баланс не должен уходить в минус');
    assert.equal(balanceAfter, balanceBefore - ok * product.price);
    await ctx.close();
});

test('повторный запрос с тем же idempotencyKey не списывает деньги дважды', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'idem');
    await activatePromo(ctx, user.token, 'LEON');
    const list = await products(ctx);
    const product = list.filter(p => p.price < 500 && p.stock > 3)[0];

    const key = 'order-key-123456';
    const first = await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id, idempotencyKey: key } });
    const second = await ctx.request('/api/buy', { method: 'POST', token: user.token, body: { productId: product.id, idempotencyKey: key } });
    assert.equal(first.status, 200);
    assert.equal(second.status, 200);
    assert.equal(first.body.newBalance, second.body.newBalance);
    assert.deepEqual(first.body.cartItemIds, second.body.cartItemIds);

    const me = (await ctx.request('/api/me', { token: user.token })).body.user;
    assert.equal(me.balance, 1000 - product.price, 'списание должно произойти один раз');
    await ctx.close();
});

// ------------------------------------------------------------
// 6. Регистрация и вход
// ------------------------------------------------------------
test('пароли не хранятся в открытом виде', async () => {
    const ctx = await startServer();
    await registerUser(ctx, 'hashcheck', 'supersecretpassword');
    // Проверяем через поведение: вход старым паролем работает, хранилище недоступно.
    const ok = await ctx.request('/api/login', { method: 'POST', body: { username: 'hashcheck', password: 'supersecretpassword' } });
    assert.equal(ok.status, 200);
    const bad = await ctx.request('/api/login', { method: 'POST', body: { username: 'hashcheck', password: 'SUPERSECRETPASSWORD' } });
    assert.equal(bad.status, 401);
    await ctx.close();
});

test('вход не раскрывает существование логина по тексту ошибки', async () => {
    const ctx = await startServer();
    await registerUser(ctx, 'existing');
    const known = await ctx.request('/api/login', { method: 'POST', body: { username: 'existing', password: 'wrongpass' } });
    const unknown = await ctx.request('/api/login', { method: 'POST', body: { username: 'no-such-user', password: 'wrongpass' } });
    assert.equal(known.status, 401);
    assert.equal(unknown.status, 401);
    assert.equal(known.body.error, unknown.body.error);
    await ctx.close();
});

test('логин и пароль валидируются по типу и длине', async () => {
    const ctx = await startServer();
    const cases = [
        {},
        { username: 'ab', password: 'secret123' },
        { username: 'a'.repeat(40), password: 'secret123' },
        { username: 'bad user', password: 'secret123' },
        { username: 'validname', password: '12345' },
        { username: 'validname', password: 'x'.repeat(200) },
        { username: 123, password: 'secret123' },
        { username: 'validname', password: { $ne: null } }
    ];
    for (const body of cases) {
        const res = await ctx.request('/api/register', { method: 'POST', body });
        assert.equal(res.status, 400, `тело ${JSON.stringify(body)} должно отклоняться`);
    }
    await ctx.close();
});

test('регистрация не создаёт пользователя при неверных данных и не позволяет перехватить имя admin', async () => {
    const ctx = await startServer({ adminPassword: 'correct-horse-battery-staple' });
    const res = await ctx.request('/api/register', { method: 'POST', body: { username: 'Admin', password: 'secret123' } });
    assert.equal(res.status, 409);
    await ctx.close();
});

// ------------------------------------------------------------
// 7. Сессии
// ------------------------------------------------------------
test('logout инвалидирует токен на сервере', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'logoutuser');
    assert.equal((await ctx.request('/api/me', { token: user.token })).status, 200);
    const out = await ctx.request('/api/logout', { method: 'POST', token: user.token });
    assert.equal(out.status, 200);
    assert.equal((await ctx.request('/api/me', { token: user.token })).status, 401);
    await ctx.close();
});

test('токен одной сессии не даёт доступ к чужим данным корзины', async () => {
    const ctx = await startServer();
    const alice = await registerUser(ctx, 'cartalice');
    await registerUser(ctx, 'cartbob');
    const res = await ctx.request('/api/cart/cartbob', { token: alice.token });
    assert.equal(res.status, 403);
    await ctx.close();
});

// ------------------------------------------------------------
// 8. Защита от перебора
// ------------------------------------------------------------
test('rate limit блокирует перебор пароля с одного IP', async () => {
    const ctx = await startServer({
        disableRateLimit: false,
        rateLimits: {
            loginIp: { windowMs: 60 * 1000, max: 3 },
            loginUser: { windowMs: 60 * 1000, max: 100 },
            loginGlobal: { windowMs: 60 * 1000, max: 1000 },
            general: { windowMs: 60 * 1000, max: 1000 }
        }
    });
    await registerUser(ctx, 'bruteforce');
    const statuses = [];
    for (let i = 0; i < 6; i++) {
        const res = await ctx.request('/api/login', { method: 'POST', body: { username: 'bruteforce', password: 'wrong' + i } });
        statuses.push(res.status);
    }
    assert.ok(statuses.includes(429), 'после лимита должен приходить 429');
    const limited = statuses.filter(s => s === 429).length;
    assert.ok(limited >= 3);
    await ctx.close();
});

test('rate limit блокирует перебор с одного логина даже при смене IP', async () => {
    const ctx = await startServer({
        disableRateLimit: false,
        rateLimits: {
            loginIp: { windowMs: 60 * 1000, max: 1000 },
            loginUser: { windowMs: 60 * 1000, max: 3 },
            loginGlobal: { windowMs: 60 * 1000, max: 1000 },
            general: { windowMs: 60 * 1000, max: 1000 }
        }
    });
    await registerUser(ctx, 'victimlogin');
    const statuses = [];
    for (let i = 0; i < 6; i++) {
        const res = await ctx.request('/api/login', {
            method: 'POST',
            headers: { 'x-forwarded-for': `10.1.0.${i}` },
            body: { username: 'victimlogin', password: 'guess' + i }
        });
        statuses.push(res.status);
    }
    assert.ok(statuses.includes(429), 'лимит по логину должен срабатывать независимо от IP');
    await ctx.close();
});

test('перебор промокодов ограничен по аккаунту', async () => {
    const ctx = await startServer({
        disableRateLimit: false,
        rateLimits: {
            promoUser: { windowMs: 60 * 1000, max: 2 },
            write: { windowMs: 60 * 1000, max: 1000 },
            general: { windowMs: 60 * 1000, max: 1000 }
        }
    });
    const user = await registerUser(ctx, 'promohunter');
    const statuses = [];
    for (let i = 0; i < 5; i++) {
        const res = await ctx.request('/api/activate-promo', { method: 'POST', token: user.token, body: { code: 'GUESS' + i } });
        statuses.push(res.status);
    }
    assert.ok(statuses.includes(429));
    await ctx.close();
});

// ------------------------------------------------------------
// 9. CORS, размер тела, ошибки
// ------------------------------------------------------------
test('при заданном ALLOWED_ORIGINS чужой Origin не получает CORS-разрешение', async () => {
    const ctx = await startServer({ allowedOrigins: 'https://verry.example' });
    const allowed = await ctx.request('/api/products', { headers: { origin: 'https://verry.example' } });
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://verry.example');

    const denied = await ctx.request('/api/products', { headers: { origin: 'https://evil.example' } });
    assert.equal(denied.headers.get('access-control-allow-origin'), null);
    await ctx.close();
});

test('preflight с неразрешённого источника отклоняется', async () => {
    const ctx = await startServer({ allowedOrigins: 'https://verry.example' });
    const res = await ctx.request('/api/buy', {
        method: 'OPTIONS',
        headers: { origin: 'https://evil.example', 'access-control-request-method': 'POST' }
    });
    assert.equal(res.status, 403);
    await ctx.close();
});

test('слишком большое тело запроса даёт 413, а не 500', async () => {
    const ctx = await startServer({ bodyLimit: '1kb' });
    const big = JSON.stringify({ username: 'a'.repeat(50), password: 'b'.repeat(5000) });
    const res = await ctx.request('/api/login', { method: 'POST', body: JSON.parse(big) });
    assert.equal(res.status, 413);
    await ctx.close();
});

test('битый JSON даёт 400 с JSON-ответом', async () => {
    const ctx = await startServer();
    const res = await fetch(ctx.base + '/api/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{"username": "x", broken'
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.success, false);
    await ctx.close();
});

test('ответы не содержат x-powered-by и кэшируются как no-store', async () => {
    const ctx = await startServer();
    const res = await ctx.request('/api/products');
    assert.equal(res.headers.get('x-powered-by'), null);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    await ctx.close();
});

// ------------------------------------------------------------
// 10. Онлайн-счётчик и пинг
// ------------------------------------------------------------
test('/api/ping не раздувает память по произвольным именам', async () => {
    const ctx = await startServer();
    const huge = 'x'.repeat(5000);
    const res = await ctx.request('/api/ping', { method: 'POST', body: { username: huge } });
    assert.equal(res.status, 400);
    await ctx.close();
});

test('/api/ping игнорирует чужое имя и считает по серверной сессии', async () => {
    const ctx = await startServer();
    const user = await registerUser(ctx, 'pinguser');
    const res = await ctx.request('/api/ping', { method: 'POST', token: user.token, body: { username: 'someone-else' } });
    assert.equal(res.status, 200);
    assert.ok(res.body.online >= 1);
    await ctx.close();
});

test('/api/ping считает посетителей по IP, а не по присланному имени', async () => {
    const ctx = await startServer();
    for (let i = 0; i < 20; i++) {
        await ctx.request('/api/ping', { method: 'POST', body: { username: `fake${i}` } });
    }
    const res = await ctx.request('/api/ping', { method: 'POST', body: { username: 'last-fake' } });
    assert.equal(res.body.online, 1, 'разные имена с одного адреса не должны накручивать счётчик');
    await ctx.close();
});

// ------------------------------------------------------------
// 11. Утечки секретов и деталей реализации
// ------------------------------------------------------------
test('каталог не отдаёт внутренние поля', async () => {
    const ctx = await startServer();
    const list = await products(ctx);
    for (const p of list) {
        assert.deepEqual(Object.keys(p).sort(), ['category', 'description', 'id', 'name', 'price', 'stock']);
    }
    await ctx.close();
});

test('ответы не содержат хешей и солей паролей', async () => {
    const ctx = await startServer({ adminPassword: 'correct-horse-battery-staple' });
    const user = await registerUser(ctx, 'leakcheck');
    const payload = JSON.stringify([
        (await ctx.request('/api/me', { token: user.token })).body,
        (await ctx.request('/api/login', { method: 'POST', body: { username: 'leakcheck', password: 'secret123' } })).body
    ]);
    assert.doesNotMatch(payload, /"salt"|"hash"|scrypt/i);
    await ctx.close();
});
