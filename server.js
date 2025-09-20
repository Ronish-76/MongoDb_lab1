// Import required dependencies
const express = require("express");     // Web framework for Node.js
const mongoose = require("mongoose");   // MongoDB object modeling library
const bcrypt = require("bcryptjs");     // Password hashing library

// Import User model
const User = require("./models/User");

// Initialize Express application
const app = express();

// Middleware configuration
app.use(express.json()); // Parse incoming JSON request bodies

// === Database Configuration ===
// Local MongoDB connection string
const MONGO_LOCAL = "mongodb://127.0.0.1:27017/auth_lab";

// Use environment variable for production or fallback to local
const MONGO_URI = process.env.MONGO_URI || MONGO_LOCAL;

// Connect to MongoDB with error handling
mongoose.connect(MONGO_URI, {
  useNewUrlParser: true,    // Use new URL parser
  useUnifiedTopology: true  // Use new connection management engine
})
.then(() => console.log("✅ MongoDB connected"))
.catch(err => {
  console.error("❌ MongoDB connection error:", err.message);
  process.exit(1); // Exit process if database connection fails
});

// === API Routes ===

// Health check endpoint
app.get("/", (req, res) => {
  res.json({ message: "Auth API running" });
});

// User registration endpoint
app.post("/register", async (req, res) => {
  try {
    // Extract user data from request body
    const { name, email, password } = req.body;

    // Validate required fields
    if (!name || !email || !password) {
      return res.status(400).json({ message: "Name, email and password are required." });
    }

    // Check if email is already registered (case-insensitive)
    const existing = await User.findOne({ email: email.toLowerCase().trim() });
    if (existing) {
      return res.status(400).json({ message: "Email already registered." });
    }

    // Hash password with salt rounds for security
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Create new user instance with sanitized data
    const user = new User({
      name: name.trim(),
      email: email.toLowerCase().trim(),
      password: hashedPassword
    });

    // Save user to database
    await user.save();

    // Return success response (exclude password for security)
    return res.status(201).json({ message: "User registered successfully." });
  } catch (err) {
    // Log error and return generic error message
    console.error(err);
    return res.status(500).json({ message: "Server error", error: err.message });
  }
});

// User login endpoint
app.post("/login", async (req, res) => {
  try {
    // Extract credentials from request body
    const { email, password } = req.body;

    // Validate required fields
    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required." });
    }

    // Find user by email (case-insensitive)
    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) {
      // Use generic message to prevent email enumeration attacks
      return res.status(400).json({ message: "Invalid email or password." });
    }

    // Compare provided password with stored hash
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: "Invalid email or password." });
    }

    // Login successful - return user data (exclude password)
    // Note: In production, you should return a JWT token instead
    return res.json({
      message: "Login successful.",
      user: { name: user.name, email: user.email }
    });
  } catch (err) {
    // Log error and return generic error message
    console.error(err);
    return res.status(500).json({ message: "Server error", error: err.message });
  }
});

// === Server Startup ===
// Use environment PORT or default to 5000
const PORT = process.env.PORT || 5000;

// Start the server and listen on specified port
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
