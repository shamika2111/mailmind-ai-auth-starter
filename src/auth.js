
const passport = require("passport");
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

module.exports = passport;
