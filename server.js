require('dotenv').config(); // Load environment variables

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const User = require('./models/User');

const app = express();

// Middleware
app.use(express.json());

// ✅ Allow requests only from your live frontend
app.use(
  cors({
    origin: "https://form-validation-indol-nine-22.vercel.app", // your deployed frontend URL
    methods: ["GET", "POST"],
    credentials: true,
  })
);

// ✅ Connect to MongoDB Atlas
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB Atlas'))
  .catch((err) => console.error('❌ Connection Error:', err));


// 🧠 Register route
app.post('/register', async (req, res) => {
  const { email, password } = req.body;

  try {
    const existingUser = await User.findOne({ email });
    if (existingUser)
      return res.status(400).json({ message: 'User already exists!' });

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ email, password: hashedPassword });
    await newUser.save();

    res.json({ message: 'User registered successfully!' });
  } catch (error) {
    console.error('❌ Register Error:', error);
    res.status(500).json({ message: 'Error registering user' });
  }
});


// 🔐 Login route
app.post('/login', async (req, res) => {
  const { email, password } = req.body;

  try {
    // 1️⃣ Find user by email
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: 'User not found' });

    // 2️⃣ Compare password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: 'Invalid password' });

    // 3️⃣ Create JWT token
    const token = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET || 'defaultSecret',
      { expiresIn: '1h' }
    );

    // 4️⃣ Send response
    res.json({
      message: 'Login successful!',
      token,
    });
  } catch (error) {
    console.error('❌ Login Error:', error);
    res.status(500).json({ message: 'Error logging in' });
  }
});


// ✅ Default route (optional)
app.get('/', (req, res) => {
  res.send('🚀 Backend is running successfully!');
});


// 🟢 Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
