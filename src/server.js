require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcrypt");
const path = require("path");
const crypto = require("crypto");
const { google } = require("googleapis");
const { rateLimit } = require("express-rate-limit");
const helmet = require("helmet");
const { z } = require("zod");
const db = require("./db");
const passport = require("./auth");
const { encryptJson, decryptJson } = require("./security");

const required = [
  "SESSION_SECRET", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
  "GOOGLE_LOGIN_CALLBACK_URL", "GMAIL_CALLBACK_URL", "TOKEN_ENCRYPTION_KEY"
];
for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing required environment variable: ${key}`);
}
if (process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be at least 32 characters.");
}

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";
const cookieSecure = process.env.COOKIE_SECURE === "true";

if (isProduction) app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: path.join(__dirname, "..", "data") }),
  name: "mailmind.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: cookieSecure,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 8
  }
}));
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static(path.join(__dirname, "..", "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Please try again later." }
});

function requireAuth(req, res, next) {
  if (!req.isAuthenticated?.() || !req.user) {
    return res.status(401).json({ error: "Please log in to continue." });
  }
  next();
}
function appGoogleOAuth() {
  return new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GMAIL_CALLBACK_URL
  );
}

const signupSchema = z.object({
  fullName: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(254),
  password: z.string().min(10).max(72),
  confirmPassword: z.string().min(10).max(72)
}).refine((data) => data.password === data.confirmPassword, {
  message: "Passwords do not match.", path: ["confirmPassword"]
});

app.post("/api/auth/signup", authLimiter, async (req, res, next) => {
  try {
    const parsed = signupSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0].message });
    }
    const { fullName, email, password } = parsed.data;
    const normalizedEmail = email.toLowerCase();
    const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(normalizedEmail);
    if (existing) return res.status(409).json({ error: "An account with this email already exists." });

    const passwordHash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)"
    ).run(fullName, normalizedEmail, passwordHash);

    const user = db.prepare("SELECT id, full_name, email FROM users WHERE id = ?")
      .get(result.lastInsertRowid);
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.login(user, (loginErr) => {
        if (loginErr) return next(loginErr);
        res.status(201).json({ user, redirect: "/welcome.html" });
      });
    });
  } catch (error) {
    if (String(error.code).startsWith("SQLITE_CONSTRAINT")) {
      return res.status(409).json({ error: "An account with this email already exists." });
    }
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const parsed = z.object({
      email: z.string().trim().email(),
      password: z.string().min(1).max(72)
    }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Enter a valid email and password." });

    const user = db.prepare("SELECT * FROM users WHERE email = ?")
      .get(parsed.data.email.toLowerCase());
    if (!user?.password_hash) return res.status(401).json({ error: "Invalid email or password." });

    const matches = await bcrypt.compare(parsed.data.password, user.password_hash);
    if (!matches) return res.status(401).json({ error: "Invalid email or password." });

    const safeUser = { id: user.id, full_name: user.full_name, email: user.email };
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.login(safeUser, (loginErr) => {
        if (loginErr) return next(loginErr);
        res.json({ user: safeUser, redirect: "/welcome.html" });
      });
    });
  } catch (error) { next(error); }
});

app.get("/auth/google", authLimiter, passport.authenticate("google-login", {
  scope: ["profile", "email"], session: true
}));
app.get("/auth/google/callback",
  passport.authenticate("google-login", { failureRedirect: "/login.html?error=google" }),
  (req, res) => res.redirect("/welcome.html")
);

app.post("/api/auth/forgot-password", authLimiter, (req, res) => {
  // Safe generic response. Add a real email delivery provider and single-use,
  // expiring reset tokens before enabling password reset in production.
  const parsed = z.object({ email: z.string().trim().email() }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Enter a valid email." });
  res.json({ message: "If an account exists for that email, password reset instructions will be sent." });
});

app.post("/api/auth/logout", requireAuth, (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    req.session.destroy((destroyErr) => {
      if (destroyErr) return next(destroyErr);
      res.clearCookie("mailmind.sid", { httpOnly: true, sameSite: "lax", secure: cookieSecure });
      res.json({ success: true });
    });
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  const accounts = db.prepare(
    "SELECT id, gmail_email, created_at FROM gmail_accounts WHERE user_id = ? ORDER BY id DESC"
  ).all(req.user.id);
  res.json({ user: req.user, gmailAccounts: accounts });
});

// Gmail authorization is deliberately separate from app login.
// The state value is session-bound and Gmail scopes are read-only.
app.get("/gmail/connect", requireAuth, (req, res) => {
  const oauth = appGoogleOAuth();
  const state = crypto.randomBytes(32).toString("hex");
  req.session.gmailOAuthState = state;
  req.session.save((err) => {
    if (err) return res.status(500).send("Could not start Gmail connection.");
    const url = oauth.generateAuthUrl({
      access_type: "offline",
      prompt: "consent",
      include_granted_scopes: true,
      scope: ["https://www.googleapis.com/auth/gmail.readonly", "openid", "email"],
      state
    });
    res.redirect(url);
  });
});

app.get("/gmail/callback", requireAuth, async (req, res, next) => {
  try {
    const expected = req.session.gmailOAuthState;
    delete req.session.gmailOAuthState;
    if (!expected || !req.query.state || req.query.state !== expected) {
      return res.status(400).send("Invalid Gmail authorization state. Please try again.");
    }
    if (req.query.error) return res.redirect("/welcome.html?gmail=cancelled");

    const oauth = appGoogleOAuth();
    const { tokens } = await oauth.getToken(String(req.query.code || ""));
    oauth.setCredentials(tokens);
    const oauth2 = google.oauth2({ version: "v2", auth: oauth });
    const profile = await oauth2.userinfo.get();
    const gmailEmail = profile.data.email?.toLowerCase();
    if (!gmailEmail) return res.status(400).send("Google did not provide a Gmail address.");

    const encrypted = encryptJson(tokens);
    db.prepare(`
      INSERT INTO gmail_accounts (user_id, gmail_email, encrypted_tokens)
      VALUES (?, ?, ?)
      ON CONFLICT(user_id, gmail_email) DO UPDATE SET encrypted_tokens = excluded.encrypted_tokens
    `).run(req.user.id, gmailEmail, encrypted);

    res.redirect("/dashboard.html?gmail=connected");
  } catch (error) { next(error); }
});

app.get("/api/gmail/messages", requireAuth, async (req, res, next) => {
  try {
    const accountId = Number(req.query.accountId);
    if (!Number.isInteger(accountId)) return res.status(400).json({ error: "Choose a Gmail account." });

    // Ownership check is essential: never fetch another user's account by ID alone.
    const account = db.prepare(
      "SELECT * FROM gmail_accounts WHERE id = ? AND user_id = ?"
    ).get(accountId, req.user.id);
    if (!account) return res.status(404).json({ error: "Gmail account not found." });

    const oauth = appGoogleOAuth();
    oauth.setCredentials(decryptJson(account.encrypted_tokens));
    const gmail = google.gmail({ version: "v1", auth: oauth });
    const list = await gmail.users.messages.list({
      userId: "me", maxResults: 25, q: "in:anywhere -in:spam -in:trash"
    });
    const ids = list.data.messages || [];
    const messages = await Promise.all(ids.slice(0, 25).map(async (item) => {
      const result = await gmail.users.messages.get({
        userId: "me", id: item.id, format: "metadata",
        metadataHeaders: ["From", "Subject", "Date"]
      });
      const headers = result.data.payload?.headers || [];
      const read = (name) => headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value || "";
      return {
        id: item.id,
        from: read("From"),
        subject: read("Subject") || "(No subject)",
        date: read("Date"),
        snippet: result.data.snippet || ""
      };
    }));
    res.json({ messages });
  } catch (error) { next(error); }
});

app.get("/api/health", (_req, res) => res.json({ status: "ok", app: "MailMind AI" }));

app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: "Something went wrong. Please try again." });
});

app.listen(PORT, () => console.log(`MailMind AI running at http://localhost:${PORT}`));
