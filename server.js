const express = require('express');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const path = require('path');

const app = express();
const PORT = 3000;

app.use(express.json());

// CORS защита для связи с сайтом
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
    next();
});

let activeUsers = {};

async function startServer() {
    const db = await open({
        filename: path.join(__dirname, 'database.db'),
        driver: sqlite3.Database
    });

    console.log('📦 База данных SQLite успешно подключена!');

    // 1. Таблица товаров
    await db.exec(`
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            price INTEGER NOT NULL,
            stock INTEGER NOT NULL,
            description TEXT,
            category TEXT
        )
    `);

    // 2. Таблица пользователей
    await db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            balance INTEGER DEFAULT 0
        )
    `);

    // 3. Таблица промокодов
    await db.exec(`
        CREATE TABLE IF NOT EXISTS promocodes (
            code TEXT PRIMARY KEY,
            reward INTEGER NOT NULL
        )
    `);

    // 4. ТАБЛИЦА КОРЗИНЫ (Новая!)
    await db.exec(`
        CREATE TABLE IF NOT EXISTS cart (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            product_id INTEGER NOT NULL,
            purchase_date TEXT NOT NULL,
            FOREIGN KEY(product_id) REFERENCES products(id)
        )
    `);

    // Загружаем промокоды в базу
    await db.run("INSERT OR IGNORE INTO promocodes (code, reward) VALUES ('VERRY2026', 500)");
    await db.run("INSERT OR IGNORE INTO promocodes (code, reward) VALUES ('LEON', 1000)");
    await db.run("INSERT OR IGNORE INTO promocodes (code, reward) VALUES ('VR-X9Q2-KM8Z-999K', 9999999)");
    // Создаем аккаунт админа
    const adminCheck = await db.get("SELECT * FROM users WHERE username = 'admin'");
    if (!adminCheck) {
        await db.run('INSERT INTO users (username, password, role, balance) VALUES (?, ?, ?, ?)', 'admin', 'admin123', 'admin', 5000);
        console.log('👑 Создан аккаунт администратора (admin / admin123)');
    }

    // Автоматический генератор 100 товаров
    const productsCount = await db.get('SELECT COUNT(*) as count FROM products');
    if (productsCount.count === 0) {
        const categories = ['Электроника', 'Одежда', 'Обувь', 'Аксессуары'];
        const names = [
            ['Смартфон Verry Pro', 'Наушники Nitro', 'Зарядка Flash 65W', 'Смарт-часы Line'],
            ['Худи Оверсайз Black', 'Футболка хлопковая', 'Спортивные штаны Neon', 'Куртка зимняя Tech'],
            ['Кроссовки Street', 'Кеды Classic White', 'Ботинки кожаные', 'Сланцы летние'],
            ['Рюкзак городской', 'Ремень кожаный', 'Кепка Verry Wear', 'Очки солнцезащитные']
        ];
        
        console.log('⏳ Генерируем 100 уникальных товаров...');
        for (let i = 1; i <= 100; i++) {
            const catIndex = i % categories.length;
            const nameArray = names[catIndex];
            const baseName = nameArray[i % nameArray.length];
            const productName = `${baseName} #${i}`;
            const productPrice = Math.floor(Math.random() * 85) * 100 + 490;
            const productStock = Math.floor(Math.random() * 25) + 3;
            const productDesc = `Премиальное качество от бренда VERRY. Модель 2026 года. Универсальный размер, высокая прочность и стильный черно-золотой дизайн.`;
            
            await db.run(
                'INSERT INTO products (name, price, stock, description, category) VALUES (?, ?, ?, ?, ?)',
                productName, productPrice, productStock, productDesc, categories[catIndex]
            );
        }
        console.log('✅ 100 уникальных товаров созданы!');
    }

    // --- API МАРШРУТЫ (РОУТЫ) ---

    // Выдача товаров в каталог
    app.get('/api/products', async (req, res) => {
        const products = await db.all('SELECT * FROM products');
        res.json(products);
    });

    // Получение товаров в корзине конкретного юзера
    app.get('/api/cart/:username', async (req, res) => {
        const { username } = req.params;
        try {
            const cartItems = await db.all(`
                SELECT cart.id as cart_item_id, products.name, products.price, products.category 
                FROM cart 
                JOIN products ON cart.product_id = products.id 
                WHERE cart.username = ?
            `, username);
            res.json(cartItems);
        } catch (err) {
            res.status(500).json({ error: 'Ошибка сервера при получении корзины' });
        }
    });

    // Регистрация
    app.post('/api/register', async (req, res) => {
        const { username, password } = req.body;
        try {
            await db.run('INSERT INTO users (username, password) VALUES (?, ?)', username, password);
            const user = await db.get('SELECT id, username, role, balance FROM users WHERE username = ?', username);
            res.json({ success: true, user });
        } catch (err) { res.status(400).json({ success: false, error: 'Пользователь уже существует' }); }
    });

    // Вход
    app.post('/api/login', async (req, res) => {
        const { username, password } = req.body;
        const user = await db.get('SELECT id, username, password, role, balance FROM users WHERE username = ?', username);
        if (user && user.password === password) {
            delete user.password;
            res.json({ success: true, user });
        } else { res.status(401).json({ success: false, error: 'Неверный логин или пароль' }); }
    });

    // Активация промокода
    app.post('/api/activate-promo', async (req, res) => {
        const { username, code } = req.body;
        if (!username) return res.status(400).json({ success: false, error: 'Вы не авторизованы' });
        const promo = await db.get('SELECT * FROM promocodes WHERE code = ?', code.toUpperCase());
        if (!promo) return res.status(404).json({ success: false, error: 'Промокод не найден' });

        await db.run('UPDATE users SET balance = balance + ? WHERE username = ?', promo.reward, username);
        const updatedUser = await db.get('SELECT balance FROM users WHERE username = ?', username);
        res.json({ success: true, reward: promo.reward, newBalance: updatedUser.balance });
    });

    // Обработка покупки товара с занесением в корзину
    app.post('/api/buy', async (req, res) => {
        const { username, productId } = req.body;
        if (!username) return res.status(400).json({ success: false, error: 'Вы не авторизованы' });
    
    // СЕКРЕТНЫЙ РОУТ ДЛЯ ЗАВОЗА ТОВАРОВ НА СКЛАД (Новый!)
    app.post('/api/admin/restock', async (req, res) => {
        const { username } = req.body;
        
        // Проверяем, что запросы шлет именно admin
        if (username !== 'admin') {
            return res.status(403).json({ success: false, error: 'Доступ запрещен!' });
        }

        try {
            // Устанавливаем всем товарам случайный новый завоз от 15 до 30 штук
            const products = await db.all('SELECT id FROM products');
            
            for (let product of products) {
                const newStock = Math.floor(Math.random() * 16) + 15; // от 15 до 30 шт
                await db.run('UPDATE products SET stock = ? WHERE id = ?', newStock, product.id);
            }

            console.log('🚚 Админ-панель: Произведен массовый завоз товаров на склад!');
            res.json({ success: true, message: 'Склад успешно пополнен всеми товарами!' });
        } catch (err) {
            res.status(500).json({ success: false, error: 'Ошибка сервера при завозе' });
        }
    });

        const user = await db.get('SELECT * FROM users WHERE username = ?', username);
        const product = await db.get('SELECT * FROM products WHERE id = ?', productId);

        if (!product) return res.status(444).json({ success: false, error: 'Товар не найден' });
        if (product.stock <= 0) return res.status(400).json({ success: false, error: 'Товара нет в наличии' });
        if (user.balance < product.price) return res.status(400).json({ success: false, error: 'Недостаточно средств на балансе' });

        await db.run('UPDATE users SET balance = balance - ? WHERE username = ?', product.price, username);
        await db.run('UPDATE products SET stock = stock - 1 WHERE id = ?', productId);
        
        const currentDate = new Date().toISOString();
        await db.run('INSERT INTO cart (username, product_id, purchase_date) VALUES (?, ?, ?)', username, productId, currentDate);

        const updatedUser = await db.get('SELECT balance FROM users WHERE username = ?', username);
        res.json({ success: true, newBalance: updatedUser.balance });
    });

    // Реактивный пинг онлайна
    app.post('/api/ping', (req, res) => {
        const userId = req.body.username || req.ip;
        activeUsers[userId] = Date.now();
        const now = Date.now();
        for (let user in activeUsers) { if (now - activeUsers[user] > 2000) delete activeUsers[user]; }
        res.json({ success: true, online: Object.keys(activeUsers).length });
    });

    app.listen(PORT, () => { console.log(`⚡ Сервер запущен на адресе: http://localhost:${PORT}`); });
}

startServer().catch(err => { console.error('🔴 Ошибка запуска сервера:', err); });
