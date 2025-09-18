// Importar las librerías
const express = require('express');
const cors = require('cors');
require('dotenv').config();
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

app.use(cors());
app.use(express.json());

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_DATABASE,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
}).promise();

async function checkDatabaseConnection() {
  try {
    const connection = await pool.getConnection();
    console.log('¡Conexión a la base de datos MySQL exitosa!');
    connection.release();
  } catch (err) {
    console.error('--- ❌ ERROR DE CONEXIÓN A LA BASE DE DATOS ❌ ---');
    console.error(err.message);
    process.exit(1);
  }
}

// ============================================================
// --- MIDDLEWARE DE AUTENTICACIÓN ---
// ============================================================
const authMiddleware = (req, res, next) => {
    // 1. Obtener el token del header de autorización
    const authHeader = req.header('Authorization');

    // 2. Si no hay encabezado, denegar acceso
    if (!authHeader) {
        return res.status(401).json({ msg: 'No hay token, permiso no válido' });
    }

    try {
        // 3. Extraer el token del formato "Bearer <token>"
        const token = authHeader.split(' ')[1];
        if (!token) {
            return res.status(401).json({ msg: 'Formato de token no válido' });
        }
        
        // 4. Verificar el token
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded.user; // Añadimos el payload del usuario al objeto request
        next(); // Continuamos a la ruta
    } catch (error) {
        res.status(401).json({ msg: 'Token no es válido' });
    }
};


// ============================================================
// --- RUTAS DE AUTENTICACIÓN (públicas) ---
// ============================================================
app.post('/api/auth/register', async (req, res) => {
    try {
        const { nombre, email, password } = req.body;
        if (!nombre || !email || !password) return res.status(400).json({ msg: 'Por favor, envía todos los campos.' });
        const [existingUser] = await pool.query('SELECT * FROM usuarios WHERE email = ?', [email]);
        if (existingUser.length > 0) return res.status(400).json({ msg: 'El correo electrónico ya está registrado.' });
        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash(password, salt);
        await pool.query('INSERT INTO usuarios (nombre, email, password) VALUES (?, ?, ?)', [nombre, email, passwordHash]);
        res.status(201).json({ msg: '¡Usuario registrado exitosamente!' });
    } catch (error) {
        console.error('Error en el registro:', error.message);
        res.status(500).send('Error en el servidor');
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) return res.status(400).json({ msg: 'Por favor, envía email y contraseña.' });
        const [users] = await pool.query('SELECT * FROM usuarios WHERE email = ?', [email]);
        const user = users[0];
        if (!user) return res.status(400).json({ msg: 'Credenciales inválidas.' });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ msg: 'Credenciales inválidas.' });
        const payload = { user: { id: user.id } };
        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '5h' }, (err, token) => {
            if (err) throw err;
            res.json({ token });
        });
    } catch (error) {
        console.error('Error en el login:', error.message);
        res.status(500).send('Error en el servidor');
    }
});


// ============================================================
// --- RUTAS DE NOTAS (protegidas) ---
// ============================================================

// --- OBTENER TODAS LAS NOTAS DEL USUARIO ---
app.get('/api/notas', authMiddleware, async (req, res) => {
    try {
        const [notas] = await pool.query('SELECT * FROM notas WHERE usuario_id = ? ORDER BY fecha_creacion DESC', [req.user.id]);
        res.json(notas);
    } catch (error) {
        console.error(error.message);
        res.status(500).send('Error en el servidor');
    }
});

// --- CREAR UNA NUEVA NOTA ---
app.post('/api/notas', authMiddleware, async (req, res) => {
    try {
        const { titulo, contenido } = req.body;
        if (!titulo) {
            return res.status(400).json({ msg: 'El título es obligatorio.' });
        }
        const [result] = await pool.query(
            'INSERT INTO notas (titulo, contenido, usuario_id) VALUES (?, ?, ?)',
            [titulo, contenido || '', req.user.id]
        );
        const [newNota] = await pool.query('SELECT * FROM notas WHERE id = ?', [result.insertId]);
        res.status(201).json(newNota[0]);
    } catch (error) {
        console.error(error.message);
        res.status(500).send('Error en el servidor');
    }
});

// --- ACTUALIZAR UNA NOTA ---
app.put('/api/notas/:id', authMiddleware, async (req, res) => {
    try {
        const { titulo, contenido } = req.body;
        const notaId = req.params.id;

        const [notas] = await pool.query('SELECT * FROM notas WHERE id = ?', [notaId]);
        let nota = notas[0];

        if (!nota) {
            return res.status(404).json({ msg: 'Nota no encontrada.' });
        }
        if (nota.usuario_id !== req.user.id) {
            return res.status(401).json({ msg: 'No autorizado.' });
        }

        const updatedTitulo = titulo !== undefined ? titulo : nota.titulo;
        const updatedContenido = contenido !== undefined ? contenido : nota.contenido;

        await pool.query('UPDATE notas SET titulo = ?, contenido = ? WHERE id = ?', [updatedTitulo, updatedContenido, notaId]);
        
        const [updatedNota] = await pool.query('SELECT * FROM notas WHERE id = ?', [notaId]);
        res.json(updatedNota[0]);

    } catch (error) {
        console.error(error.message);
        res.status(500).send('Error en el servidor');
    }
});

// --- ELIMINAR UNA NOTA ---
app.delete('/api/notas/:id', authMiddleware, async (req, res) => {
    try {
        const notaId = req.params.id;
        const [notas] = await pool.query('SELECT * FROM notas WHERE id = ?', [notaId]);
        let nota = notas[0];

        if (!nota) {
            return res.status(404).json({ msg: 'Nota no encontrada.' });
        }
        if (nota.usuario_id !== req.user.id) {
            return res.status(401).json({ msg: 'No autorizado.' });
        }

        await pool.query('DELETE FROM notas WHERE id = ?', [notaId]);
        res.json({ msg: 'Nota eliminada' });
    } catch (error) {
        console.error(error.message);
        res.status(500).send('Error en el servidor');
    }
});


// Ruta de prueba
app.get('/', (req, res) => {
  res.send('¡Hola! El servidor de la API de Notas está funcionando correctamente.');
});

// ============================================================
// --- INICIO DEL SERVIDOR ---
// ============================================================
const PORT = process.env.PORT || 4000;

async function startServer() {
  await checkDatabaseConnection();
  app.listen(PORT, () => {
    console.log(`🚀 Servidor escuchando en el puerto ${PORT}`);
  });
}

startServer();
