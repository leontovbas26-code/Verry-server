const express = require('express');
const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// CORS защита для связи с сайтом
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
    next();
});

// Хранилище данных в оперативной памяти сервера (замена SQLite)
let users = [
    { id: 1, username: 'admin', password: 'admin123', role: 'admin', balance: 5000 }
];
let products = [];
let promocodes = [
    { code: 'VERRY2026', reward: 500 },
    { code: 'LEON', reward: 1000 },
    { code: 'VR-X9Q2-KM8Z-999K', reward: 9999999 }
];
let cart = [];
let activeUsers = {};

// Автоматический генератор 100 товаров в оперативку
const categories = ['Электроника', 'Одежда', 'Обувь', 'Аксессуары'];
const names = [
    ['Смартфон Verry Pro', 'Наушники Nitro', 'Зарядка Flash 65W', 'Смарт-часы Line'],
    ['Худи Оверсайз Black', 'Футболка хлопковая', 'Спортивные штаны Neon', 'Куртка зимняя Tech'],
    ['Кроссовки Street', 'Кеды Classic White', 'Ботинки кожаные', 'Сланцы летние'],
    ['Рюкзак городской', 'Ремень кожаный', 'Кепка Verry Wear', 'Очки солнцезащитные']
];

for (let i = 1; i <= 100; i++) {
    const catIndex = i % categories.length;
    const nameArray = names[catIndex];
    const baseName = nameArray[i % nameArray.length];
    products.push({
        id: i,
        name: `${baseName} #${i}`,
        price: Math.floor(Math.random() * 85) * 100 + 490,
        stock: Math.floor(Math.random() * 25) + 3,
        description: `Премиальное качество от бренда VERRY. Модель 2026 года. Универсальный размер, высокая прочность и стильный черно-золотой дизайн.`,
        category: categories[catIndex]
    });
}
console.log('📦 100 уникальных товаров успешно сгенерированы в память облака!');

// --- API МАРШРУТЫ (РОУТЫ) ---

// Выдача товаров в каталог
app.get('/api/products', (req, res) => {
    res.json(products);
});

// Получение товаров в корзине конкретного юзера
app.get('/api/cart/:username', (req, res) => {
    const { username } = req.params;
    const userCart = cart
        .filter(item => item.username === username)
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

// Регистрация
app.post('/api/register', (req, res) => {
    const { username, password } = req.body;
    const exists = users.find(u => u.username === username);
    if (exists) return res.status(400).json({ success: false, error: 'Пользователь уже существует' });

    const newUser = { id: users.length + 1, username, password, role: 'user', balance: 0 };
    users.push(newUser);
    
    const userResponse = { ...newUser };
    delete userResponse.password;
    res.json({ success: true, user: userResponse });
});

// Вход
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const user = users.find(u => u.username === username && u.password === password);
    if (user) {
        const userResponse = { ...user };
        delete userResponse.password;
        res.json({ success: true, user: userResponse });
    } else {
        res.status(401).json({ success: false, error: 'Неверный логин или пароль' });
    }
});

// Активация промокода
app.post('/api/activate-promo', (req, res) => {
    const { username, code } = req.body;
    if (!username) return res.status(400).json({ success: false, error: 'Вы не авторизованы' });

    const promo = promocodes.find(p => p.code === code.toUpperCase());
    if (!promo) return res.status(404).json({ success: false, error: 'Промокод не найден' });

    const user = users.find(u => u.username === username);
    if (!user) return res.status(444).json({ success: false, error: 'Юзер не найден' });

    user.balance += promo.reward;
    res.json({ success: true, reward: promo.reward, newBalance: user.balance });
});

// Обработка покупки товара
app.post('/api/buy', (req, res) => {
    const { username, productId } = req.body;
    if (!username) return res.status(400).json({ success: false, error: 'Вы не авторизованы' });

    const user = users.find(u => u.username === username);
    const product = products.find(p => p.id === productId);

    if (!product) return res.status(444).json({ success: false, error: 'Товар не найден' });
    if (product.stock <= 0) return res.status(400).json({ success: false, error: 'Товара нет в наличии' });
    if (user.balance < product.price) return res.status(400).json({ success: false, error: 'Недостаточно средств на балансе' });

    user.balance -= product.price;
    product.stock -= 1;
    
    cart.push({
        id: cart.length + 1,
        username,
        product_id: productId,
        purchase_date: new Date().toISOString()
    });

    res.json({ success: true, newBalance: user.balance });
});

// СЕКРЕТНЫЙ РОУТ ДЛЯ ЗАВОЗА ТОВАРОВ НА СКЛАД
app.post('/api/admin/restock', (req, res) => {
    const { username } = req.body;
    if (username !== 'admin') return res.status(403).json({ success: false, error: 'Доступ запрещен!' });

    products.forEach(product => {
        product.stock = Math.floor(Math.random() * 16) + 15; // Новый остаток от 15 до 30 шт
    });

    console.log('🚚 Массовый завоз товаров оформлен в облаке!');
    res.json({ success: true, message: 'Склад успешно пополнен всеми товарами!' });
});

// Реактивный пинг онлайна
app.post('/api/ping', (req, res) => {
    const userId = req.body.username || req.ip;
    activeUsers[userId] = Date.now();
    const now = Date.now();
    for (let user in activeUsers) {
        if (now - activeUsers[user] > 2000) delete activeUsers[user];
    }
    res.json({ success: true, online: Object.keys(activeUsers).length });
});

app.listen(PORT, () => {
    console.log(`⚡ Облачный сервер VERRY успешно запущен на порту: ${PORT}`);
});
