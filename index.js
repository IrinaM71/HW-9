import express from "express";
import bcrypt from "bcrypt";
import User from "./models/User.js";
import { checkRole } from "./middleware/checkRole.js";
const router = express.Router();

// Регистрация пользователя
router.post("/register", async (req, res) => {
  const { username, email, password } = req.body;

  try {
    // Проверка пользователя
    const existingUser = await User.findOne({ where: { email } });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    // Хеширование пароля
    const hashedPassword = await bcrypt.hash(password, 10);

    // Создание пользователя
    const newUser = await User.create({
      username,
      email,
      password: hashedPassword,
    });
    res
      .status(201)
      .json({ message: "User registered successfully", userId: newUser.id });
  } catch (error) {
    res.status(500).json({ message: "Server error", error: error.message });
  }
});

// Сменить пароль
router.post("/change-password", async (req, res) => {
  const { email, oldPassword, newPassword } = req.body;
  try {
    // Поиск пользователя
    const user = await User.findOne({ where: { email } });
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    // Проверка старого пароля
    const isPasswordValid = await bcrypt.compare(oldPassword, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: "Invalid old password" });
    }

    // Хеширование нового пароля
    const hashedNewPassword = await bcrypt.hash(newPassword, 10);

    // Обновление пароля пользователя
    await user.update({ password: hashedNewPassword });

    res.status(200).json({ message: "Password changed successfully" });
  } catch (error) {
    res.status(500).json({ message: "Server error", error: error.message });
  }
});
//Удаление пользователя
router.delete("/delete-user", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await User.findOne({ where: { email } });
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: "Invalid password" });
    }

    await user.destroy();
    res.status(200).json({ message: "User deleted successfully" });
  } catch (error) {
    res.status(500).json({ message: "Server error", error: error.message });
  }
});

// Маршрут для администратора
router.get("/admin", checkRole("admin"), (req, res) => {
  res.status(200).json({ message: "Admin access granted" });
});

// Изменение email
router.post("/change-email", async (req, res) => {
  const { oldEmail, newEmail, password } = req.body;

  try {
    const user = await User.findOne({ where: { email: oldEmail } });
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: "Invalid password" });
    }

    await user.update({ email: newEmail });
    res.status(200).json({ message: "Email changed successfully" });
  } catch (error) {
    res.status(500).json({ message: "Server error", error: error.message });
  }
});

export default router;
