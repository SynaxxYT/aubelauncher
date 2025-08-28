// =========================
// Imports (CommonJS)
// =========================
require("dotenv").config();
const express = require("express");
const session = require("express-session");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const LocalStrategy = require("passport-local").Strategy;
const bcrypt = require("bcrypt");
const path = require("path");

const app = express();
const PORT = 3000;

// =========================
// Middleware
// =========================
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static("public"));
app.use(
  session({
    secret: process.env.SESSION_SECRET || "nebula_secret",
    resave: false,
    saveUninitialized: false,
  })
);
app.use(passport.initialize());
app.use(passport.session());

// =========================
// Fake Database (in-memory)
// =========================
const users = []; // { id, email, passwordHash, displayName, photo, googleId }

// =========================
// Passport Local Strategy
// =========================
passport.use(
  new LocalStrategy({ usernameField: "email" }, async (email, password, done) => {
    const user = users.find((u) => u.email === email);
    if (!user) return done(null, false, { message: "Utilisateur inconnu" });

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match) return done(null, false, { message: "Mot de passe incorrect" });

    return done(null, user);
  })
);

// =========================
// Passport Google Strategy
// =========================
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: process.env.GOOGLE_CALLBACK_URL || "http://localhost:3000/auth/google/callback",
    },
    (accessToken, refreshToken, profile, done) => {
      let user = users.find((u) => u.googleId === profile.id);

      if (!user) {
        user = {
          id: users.length + 1,
          googleId: profile.id,
          displayName: profile.displayName,
          email: profile.emails[0].value,
          photo: profile.photos?.[0]?.value,
        };
        users.push(user);
      }

      return done(null, user);
    }
  )
);

// =========================
// Passport Serialize/Deserialize
// =========================
passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  const user = users.find((u) => u.id === id);
  done(null, user);
});

// =========================
// Routes
// =========================

// Page login
app.get("/", (req, res) => {
  if (req.isAuthenticated()) {
    res.redirect("/dashboard.html");
  } else {
    res.sendFile(path.join(__dirname, "public", "index.html"));
  }
});

// API utilisateur connecté
app.get("/api/user", (req, res) => {
  res.json(req.user || null);
});

// Connexion email + mot de passe
app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/dashboard.html",
    failureRedirect: "/?error=1",
  })
);

// Inscription email + mot de passe
app.post("/register", async (req, res) => {
  const { email, password } = req.body;
  if (users.find((u) => u.email === email)) {
    return res.redirect("/?error=exists");
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const newUser = {
    id: users.length + 1,
    email,
    passwordHash,
    displayName: email.split("@")[0],
    photo: null,
  };
  users.push(newUser);
  res.redirect("/");
});

// Auth Google
app.get("/auth/google", passport.authenticate("google", { scope: ["profile", "email"] }));
app.get(
  "/auth/google/callback",
  passport.authenticate("google", { failureRedirect: "/" }),
  (req, res) => res.redirect("/dashboard.html")
);

// Déconnexion
app.get("/logout", (req, res) => {
  req.logout(() => {
    res.redirect("/");
  });
});

// =========================
// Lancement du serveur
// =========================
app.listen(PORT, () => {
  console.log(`✅ Nebula running at http://localhost:${PORT}`);
});
