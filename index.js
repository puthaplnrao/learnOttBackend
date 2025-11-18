require("dotenv").config();
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json());

const ACCESS_SECRET = process.env.ACCESS_SECRET_KEY;
const REFRESH_SECRET = process.env.REFRESH_SECRET_KEY;
const PORT = process.env.PORT || 3000;
const HOST = process.env.IP_ADDRESS;

// ==========================
// In-Memory Cache (Replace with Redis)
// ==========================
let refreshTokensCache = []; // store valid refresh tokens

// Global JSON Error Handler
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({
      status: false,
      message: "Invalid JSON format",
      error: err.message,
    });
  }

  console.error(err);
  res.status(500).json({
    status: false,
    message: "Internal Server Error",
  });
});

// ==========================
// Hardcoded User
// ==========================
const USER = {
  id: 1,
  username: "nara@gmail.com",
  password: bcrypt.hashSync("123", 10), // encrypted password
};

// ==========================
// Generate Tokens
// ==========================
const generateAccessToken = (user) => {
  return jwt.sign({ id: user.id, username: user.username }, ACCESS_SECRET, {
    expiresIn: "15m",
  });
};

const generateRefreshToken = (user) => {
  const refreshToken = jwt.sign(
    { id: user.id, username: user.username },
    REFRESH_SECRET,
    { expiresIn: "7d" }
  );
  refreshTokensCache.push(refreshToken);
  return refreshToken;
};

// ==========================
// Middleware - Verify Access Token
// ==========================
const authenticate = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  if (!authHeader) return res.status(401).json({ message: "No token found" });

  const token = authHeader.split(" ")[1];

  jwt.verify(token, ACCESS_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
};

// ==========================
// LOGIN API
// ==========================
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  // verify username
  if (username !== USER.username) {
    return res.status(400).json({ message: "Invalid username" });
  }

  // verify password
  const isPasswordCorrect = bcrypt.compareSync(password, USER.password);
  if (!isPasswordCorrect) {
    return res.status(400).json({ message: "Invalid password" });
  }

  // create tokens
  const accessToken = generateAccessToken(USER);
  const refreshToken = generateRefreshToken(USER);

  return res.json({
    message: "Logged in successfully",
    accessToken,
    refreshToken,
  });
});

// ==========================
// REFRESH TOKEN API
// ==========================
app.post("/refresh", (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken)
    return res.status(401).json({ message: "Refresh token required" });

  if (!refreshTokensCache.includes(refreshToken))
    return res.status(403).json({ message: "Invalid refresh token" });

  jwt.verify(refreshToken, REFRESH_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid refresh token" });

    const accessToken = generateAccessToken(user);
    return res.json({ accessToken });
  });
});

// ==========================
// LOGOUT API
// ==========================
app.post("/logout", (req, res) => {
  const { refreshToken } = req.body;

  // remove from cache
  refreshTokensCache = refreshTokensCache.filter((t) => t !== refreshToken);

  return res.json({ message: "Logged out successfully" });
});

// ==========================
// PROTECTED ROUTE
// ==========================
app.get("/profile", authenticate, (req, res) => {
  res.json({
    message: "Protected data",
    user: req.user,
  });
});

// ==========================
// Start Server
// ==========================
app.listen(PORT, () => {
  console.log(`Server running at http://${HOST}:${PORT}`);
});
