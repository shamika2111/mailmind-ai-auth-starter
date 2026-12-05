const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const db = require("./db");

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  try {
    const user = db.prepare(
      "SELECT id, full_name, email FROM users WHERE id = ?"
    ).get(id);
    done(null, user || false);
  } catch (error) {
    done(error);
  }
});

passport.use("google-login", new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_LOGIN_CALLBACK_URL,
  scope: ["profile", "email"],
  state: true
}, (accessToken, refreshToken, profile, done) => {
  try {
    const email = profile.emails?.[0]?.value?.toLowerCase();
    if (!email) return done(null, false, { message: "Google did not return an email address." });

    let user = db.prepare("SELECT * FROM users WHERE google_id = ?").get(profile.id);
    if (!user) {
      // Link only when the email already belongs to an account; never silently overwrite credentials.
      const existing = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
      if (existing) {
        if (existing.google_id && existing.google_id !== profile.id) {
          return done(null, false, { message: "This email is linked to another Google account." });
        }
        db.prepare("UPDATE users SET google_id = ? WHERE id = ?").run(profile.id, existing.id);
        user = db.prepare("SELECT * FROM users WHERE id = ?").get(existing.id);
      } else {
        const result = db.prepare(
          "INSERT INTO users (full_name, email, google_id) VALUES (?, ?, ?)"
        ).run(profile.displayName || "MailMind User", email, profile.id);
        user = db.prepare("SELECT * FROM users WHERE id = ?").get(result.lastInsertRowid);
      }
    }
    done(null, user);
  } catch (error) {
    done(error);
  }
}));

module.exports = passport;
