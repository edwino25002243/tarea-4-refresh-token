require('dotenv').config();
const express = require('express');
const authRoutes = require('./routes/auth.routes');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware para interpretar el body de las peticiones en formato JSON
app.use(express.json());

// Rutas de autenticación bajo el prefijo /auth
app.use('/auth', authRoutes);

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});