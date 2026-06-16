import express from "express";
import path from "path";
import { createServer as createViteServer } from "vite";
import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const prisma = new PrismaClient();
const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "ryumochnaya-secret-key-2024";
const ACCESS_TOKEN_EXPIRES_IN = "1d";
const REFRESH_TOKEN_EXPIRES_IN = "7d";

function createTokens(user: any) {
  const accessToken = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
    expiresIn: ACCESS_TOKEN_EXPIRES_IN,
  });
  const refreshToken = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
    expiresIn: REFRESH_TOKEN_EXPIRES_IN,
  });
  return { accessToken, refreshToken };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: "50mb" }));
  app.use(express.urlencoded({ extended: true, limit: "50mb" }));

  // --- API Routes ---

  // Auth
  app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body;
    try {
      const user = await prisma.user.findUnique({ where: { email } });
      if (!user) return res.status(401).json({ message: "Invalid credentials" });

      const valid = await bcrypt.compare(password, user.password);
      if (!valid) return res.status(401).json({ message: "Invalid credentials" });

      const { accessToken, refreshToken } = createTokens(user);
      res.json({
        accessToken,
        refreshToken,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
        },
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Server error" });
    }
  });

  app.post("/api/auth/refresh", async (req, res) => {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ message: "Refresh token required" });
    }

    try {
      const decoded = jwt.verify(refreshToken, JWT_SECRET) as any;
      const user = await prisma.user.findUnique({ where: { id: decoded.id } });
      if (!user) {
        return res.status(401).json({ message: "Invalid refresh token" });
      }

      const tokens = createTokens(user);
      return res.json({
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
        },
      });
    } catch (error) {
      return res.status(401).json({ message: "Invalid refresh token" });
    }
  });

  app.post("/api/auth/logout", async (req, res) => {
    return res.json({ message: "Logged out" });
  });

  // Public: Booking
  app.post("/api/bookings", async (req, res) => {
    try {
      const booking = await prisma.booking.create({ data: req.body });
      res.json(booking);
    } catch (error) {
      res.status(500).json({ error: "Failed to create booking" });
    }
  });

  // Public: News
  app.get("/api/news", async (req, res) => {
    const news = await prisma.news.findMany({ orderBy: { createdAt: "desc" } });
    res.json(news);
  });

  // Middleware for Protected Routes
  const authenticate = (req: any, res: any, next: any) => {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "No token provided" });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      req.user = decoded;
      next();
    } catch (err) {
      res.status(401).json({ error: "Invalid token" });
    }
  };

  // Admin: News Management
  app.get("/api/admin/news", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }
    const news = await prisma.news.findMany({ orderBy: { createdAt: "desc" } });
    res.json(news);
  });

  app.post("/api/admin/news", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const { title, content, imageUrl, type } = req.body;
    if (!title || !content) {
      return res.status(400).json({ message: "Title and content are required" });
    }

    const normalizedType = String(type || "GENERAL").toUpperCase();
    const allowedTypes = ["GENERAL", "EVENT", "ACTION"];
    if (!allowedTypes.includes(normalizedType)) {
      return res.status(400).json({ message: "Invalid news type" });
    }

    try {
      const news = await prisma.news.create({
        data: {
          title,
          content,
          imageUrl: imageUrl || null,
          type: normalizedType,
        },
      });
      res.status(201).json(news);
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to create news" });
    }
  });

  app.put("/api/admin/news/:id", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    const { title, content, imageUrl, type } = req.body;
    const updateData: any = {};

    if (title) updateData.title = title;
    if (content) updateData.content = content;
    if (imageUrl !== undefined) updateData.imageUrl = imageUrl || null;
    if (type) {
      const normalizedType = String(type).toUpperCase();
      const allowedTypes = ["GENERAL", "EVENT", "ACTION"];
      if (!allowedTypes.includes(normalizedType)) {
        return res.status(400).json({ message: "Invalid news type" });
      }
      updateData.type = normalizedType;
    }

    if (Object.keys(updateData).length === 0) {
      return res.status(400).json({ message: "No fields to update" });
    }

    try {
      const news = await prisma.news.update({
        where: { id },
        data: updateData,
      });
      res.json(news);
    } catch (error: any) {
      console.error(error);
      if (error.code === "P2025") {
        return res.status(404).json({ message: "News item not found" });
      }
      res.status(500).json({ message: "Failed to update news" });
    }
  });

  app.delete("/api/admin/news/:id", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    try {
      await prisma.news.delete({ where: { id } });
      res.json({ message: "News deleted" });
    } catch (error: any) {
      console.error(error);
      if (error.code === "P2025") {
        return res.status(404).json({ message: "News item not found" });
      }
      res.status(500).json({ message: "Failed to delete news" });
    }
  });

  // Staff Routes
  app.get("/api/staff/me", authenticate, async (req: any, res) => {
    const user = await prisma.user.findUnique({ where: { id: req.user.id } });
    res.json(user);
  });

  app.get("/api/staff/shifts", authenticate, async (req: any, res) => {
    const shifts = await prisma.shift.findMany({
      where: { userId: req.user.id },
      orderBy: { start: "desc" }
    });
    res.json(shifts);
  });

  // Admin: Management
  app.post("/api/staff/shifts/start", authenticate, async (req: any, res) => {
    try {
      const existingShift = await prisma.shift.findFirst({
        where: { userId: req.user.id, status: "ACTIVE" },
      });
      if (existingShift) {
        return res.status(400).json({ message: "У вас уже есть активная смена" });
      }

      const shift = await prisma.shift.create({
        data: {
          userId: req.user.id,
          start: new Date(),
          status: "ACTIVE",
        },
      });

      res.json(shift);
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Не удалось начать смену" });
    }
  });

  app.get("/api/admin/bookings", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }
    const bookings = await prisma.booking.findMany({ orderBy: { date: "desc" } });
    res.json(bookings);
  });

  const updateBookingStatus = async (req: any, res: any) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    const { status } = req.body;

    if (isNaN(id) || id <= 0) {
      return res.status(400).json({ message: "Неверный идентификатор брони" });
    }

    if (!status) {
      return res.status(400).json({ message: "Статус брони обязателен" });
    }

    const normalizedStatus = String(status).toUpperCase();
    if (!["CONFIRMED", "CANCELLED", "PENDING"].includes(normalizedStatus)) {
      return res.status(400).json({ message: "Недопустимый статус брони" });
    }

    console.log("Booking update", { id, status: normalizedStatus, userId: req.user?.id });

    try {
      const booking = await prisma.booking.update({
        where: { id },
        data: { status: normalizedStatus },
      });
      res.json(booking);
    } catch (error: any) {
      console.error(error);
      if (error.code === "P2025") {
        return res.status(404).json({ message: "Бронь не найдена" });
      }
      res.status(500).json({ message: "Не удалось обновить бронь" });
    }
  };

  app.put("/api/admin/bookings/:id", authenticate, updateBookingStatus);
  app.patch("/api/admin/bookings/:id", authenticate, updateBookingStatus);
  app.post("/api/admin/bookings/:id", authenticate, updateBookingStatus);

  app.get("/api/admin/users", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const users = await prisma.user.findMany({
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        salary: true,
        status: true,
        createdAt: true,
      },
    });

    res.json({ users });
  });

  app.post("/api/admin/users", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const { name, email, password, role, salary } = req.body;
    if (!name || !email || !password || !role) {
      return res.status(400).json({ message: "Name, email, password and role are required" });
    }

    const normalizedRole = String(role).toUpperCase();
    const allowedRoles = ["ADMIN", "MANAGER", "BARTENDER", "CHEF", "WAITER", "RUNNER"];
    if (!allowedRoles.includes(normalizedRole)) {
      return res.status(400).json({ message: "Invalid role" });
    }

    try {
      const hashedPassword = await bcrypt.hash(password, 10);
      const user = await prisma.user.create({
        data: {
          name,
          email,
          password: hashedPassword,
          role: normalizedRole,
          salary: salary !== undefined ? Number(salary) : undefined,
          status: "ACTIVE",
        },
      });

      res.status(201).json({
        message: "Сотрудник создан",
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
          salary: user.salary,
          status: user.status,
          createdAt: user.createdAt,
        },
      });
    } catch (error: any) {
      console.error(error);
      if (error.code === "P2002") {
        return res.status(409).json({ message: "Пользователь с таким email уже существует" });
      }
      res.status(500).json({ message: "Failed to create user" });
    }
  });

  app.put("/api/admin/users/:id", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    const { role, status, salary, name } = req.body;
    const updateData: any = {};

    if (role) updateData.role = role;
    if (status) updateData.status = status;
    if (salary !== undefined) updateData.salary = salary;
    if (name) updateData.name = name;

    if (Object.keys(updateData).length === 0) {
      return res.status(400).json({ message: "No fields to update" });
    }

    try {
      const user = await prisma.user.update({
        where: { id },
        data: updateData,
      });
      res.json({ message: "User updated", user });
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to update user" });
    }
  });

  app.put("/api/admin/users/:id/reset-password", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    try {
      const hashedPassword = await bcrypt.hash("123456", 10);
      await prisma.user.update({
        where: { id },
        data: { password: hashedPassword },
      });
      res.json({ message: "Password reset to 123456" });
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to reset password" });
    }
  });

  app.delete("/api/admin/users/:id", authenticate, async (req: any, res) => {
    if (req.user.role !== "ADMIN" && req.user.role !== "MANAGER") {
      return res.status(403).json({ message: "Forbidden" });
    }

    const id = Number(req.params.id);
    try {
      await prisma.user.delete({ where: { id } });
      res.json({ message: "User deleted" });
    } catch (error) {
      console.error(error);
      res.status(500).json({ message: "Failed to delete user" });
    }
  });

  // --- Vite / Static Assets ---
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}

startServer().catch(console.error);
