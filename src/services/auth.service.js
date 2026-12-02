const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const prisma = require('../config/prisma');

const REFRESH_TOKEN_EXPIRY_DAYS = 7;

// Helper: Genera Access Token (JWT de 15 minutos)
const generateAccessToken = (user) => {
  return jwt.sign(
    { userId: user.id, email: user.email },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: '15m' }
  );
};

// Helper: Genera Refresh Token opaco criptográficamente seguro
const generateRefreshTokenString = () => {
  return crypto.randomBytes(64).toString('hex');
};

// Helper: Calcula la fecha de expiración (+7 días)
const getRefreshTokenExpiryDate = () => {
  const date = new Date();
  date.setDate(date.getDate() + REFRESH_TOKEN_EXPIRY_DAYS);
  return date;
};

// 1. Registro de usuario
const register = async ({ name, email, password }) => {
  const existingUser = await prisma.user.findUnique({ where: { email } });
  if (existingUser) {
    throw new Error('El correo ya está registrado');
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const user = await prisma.user.create({
    data: { name, email, password: hashedPassword },
    select: { id: true, name: true, email: true, createdAt: true }
  });

  return user;
};

// 2. Login: Emite Access Token (15m) + Refresh Token (7d persistido en BD)
const login = async ({ email, password }) => {
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) {
    throw new Error('Credenciales inválidas');
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    throw new Error('Credenciales inválidas');
  }

  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshTokenString();

  await prisma.refreshToken.create({
    data: {
      token: refreshToken,
      userId: user.id,
      expiresAt: getRefreshTokenExpiryDate()
    }
  });

  return {
    accessToken,
    refreshToken,
    user: { id: user.id, name: user.name, email: user.email }
  };
};

// 3. Refresh: Valida en BD, invalida el token actual (rotación) y emite par nuevo
const refresh = async (token) => {
  const storedToken = await prisma.refreshToken.findUnique({
    where: { token },
    include: { user: true }
  });

  if (!storedToken) {
    throw new Error('Refresh token no válido');
  }

  // Si alguien intenta reusar un token ya revocado, bloqueamos el acceso
  if (storedToken.revoked) {
    throw new Error('Refresh token ya fue revocado');
  }

  if (storedToken.expiresAt < new Date()) {
    throw new Error('Refresh token expirado');
  }

  const newAccessToken = generateAccessToken(storedToken.user);
  const newRefreshToken = generateRefreshTokenString();

  // Transacción atómica: revoca el viejo y guarda el nuevo al mismo tiempo
  await prisma.$transaction([
    prisma.refreshToken.update({
      where: { id: storedToken.id },
      data: {
        revoked: true,
        replacedByToken: newRefreshToken
      }
    }),
    prisma.refreshToken.create({
      data: {
        token: newRefreshToken,
        userId: storedToken.userId,
        expiresAt: getRefreshTokenExpiryDate()
      }
    })
  ]);

  return {
    accessToken: newAccessToken,
    refreshToken: newRefreshToken
  };
};

// 4. Logout: Revocación total de todos los Refresh Tokens activos del usuario
const logout = async (refreshToken) => {
  const storedToken = await prisma.refreshToken.findUnique({
    where: { token: refreshToken }
  });

  if (!storedToken) {
    throw new Error('Token no encontrado');
  }

  // Revoca TODAS las sesiones activas de este usuario en la BD
  await prisma.refreshToken.updateMany({
    where: {
      userId: storedToken.userId,
      revoked: false
    },
    data: {
      revoked: true
    }
  });

  return { message: 'Sesión cerrada y todos los tokens fueron revocados' };
};

module.exports = {
  register,
  login,
  refresh,
  logout
};