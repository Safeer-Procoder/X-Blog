import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy as LocalStrategy } from "passport-local";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";
import session from "express-session";
import env from "dotenv";
import flash from "connect-flash";

env.config();
const app = express();
const port = 4000;
const saltRounds = 10;

// EJS setup
app.set("view engine", "ejs");
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

// PostgreSQL connection
const db = new pg.Client({
  user: "postgres",
  host: "localhost",
  database: "Oth",
  password: "Safeer@123",
  port: 5432,
});
db.connect();

// Session setup (✅ single setup)
app.use(
  session({
    secret: process.env.SESSION_SECRET || "secretkey",
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 }, // 30 days
  })
);

// Passport + Flash setup
app.use(passport.initialize());
app.use(passport.session());
app.use(flash());

// ✅ Make flash messages available to all templates
app.use((req, res, next) => {
  res.locals.messages = req.flash();
  next();
});

//////////////////////////
// 🔹 ROUTES
//////////////////////////

// Homepage — show all posts
app.get("/", async (req, res) => {
  try {
    const result = await db.query(`
      SELECT posts.*, users.email AS author_email
      FROM posts
      JOIN users ON posts.author_id = users.id
      ORDER BY posts.id DESC
    `);
    res.render("index", { posts: result.rows, user: req.user });
  } catch (error) {
    console.error("Error fetching posts:", error);
    res.status(500).send("Error loading posts");
  }
});

app.get("/login", (req, res) => res.render("login", { messages: req.flash() }));
app.get("/register", (req, res) => res.render("register"));
app.get("/logout", (req, res, next) => {
  req.logout(err => {
    if (err) return next(err);
    res.redirect("/");
  });
});

// ✅ Register route
app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;
  const check = await db.query("SELECT * FROM users WHERE email = $1", [username]);
  if (check.rows.length > 0) {
    req.flash("error", "User already exists. Please log in.");
    return res.redirect("/login");
  }

// ... validate email uniqueness etc.
const hash = await bcrypt.hash(password, saltRounds);
const result = await db.query(
  "INSERT INTO users (username, email, password) VALUES ($1, $2, $3) RETURNING *",
  [username, email, hash]
);

  const user = result.rows[0];
  req.login(user, err => {
    if (err) console.log(err);
    res.redirect("/");
  });
});

//////////////////////////
// 🔹 LOGIN HANDLING
//////////////////////////
app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/",
    failureRedirect: "/login",
    failureFlash: true,
  })
);

//////////////////////////
// 🔹 GOOGLE AUTH
//////////////////////////
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: "http://localhost:4000/auth/google/callback",
    },
    async (accessToken, refreshToken, profile, cb) => {
      try {
        const result = await db.query("SELECT * FROM users WHERE email=$1", [
          profile.emails[0].value,
        ]);
        if (result.rows.length === 0) {
          const newUser = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *",
            [profile.emails[0].value, "google"]
          );
          cb(null, newUser.rows[0]);
        } else {
          cb(null, result.rows[0]);
        }
      } catch (err) {
        cb(err);
      }
    }
  )
);

app.get(
  "/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

app.get(
  "/auth/google/callback",
  passport.authenticate("google", {
    successRedirect: "/",
    failureRedirect: "/login",
  })
);

//////////////////////////
// 🔹 LOCAL STRATEGY
//////////////////////////
passport.use(
  new LocalStrategy(async (username, password, done) => {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1", [username]);
      if (result.rows.length === 0) {
        return done(null, false, { message: "User not found. Please register first." });
      }

      const user = result.rows[0];
      const match = await bcrypt.compare(password, user.password);
      if (!match) {
        return done(null, false, { message: "Incorrect password." });
      }

      return done(null, user);
    } catch (err) {
      return done(err);
    }
  })
);

passport.serializeUser((user, cb) => cb(null, user));
passport.deserializeUser((user, cb) => cb(null, user));

//////////////////////////
// 🔹 BLOG ROUTES
//////////////////////////

// New Post
app.get("/new", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  res.render("new", { user: req.user });
});

app.post("/new", async (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const { title, content } = req.body;
  const userId = req.user.id;
  
  await db.query(
    "INSERT INTO posts (title, content, author_id, created_at) VALUES ($1, $2, $3, NOW())",
    [title, content, userId]
  );
  res.redirect("/");
});

// Edit
app.get("/edit/:id", async (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const { id } = req.params;
  const result = await db.query("SELECT * FROM posts WHERE id=$1", [id]);
  const post = result.rows[0];
  if (!post || post.author_id !== req.user.id)
    return res.status(403).send("Access denied");
  res.render("modify", { post, user: req.user });
});

app.post("/edit/:id", async (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const { id } = req.params;
  const { title, content } = req.body;
  const check = await db.query("SELECT * FROM posts WHERE id=$1", [id]);
  if (check.rows[0].author_id !== req.user.id)
    return res.status(403).send("Access denied");
  await db.query("UPDATE posts SET title=$1, content=$2 WHERE id=$3", [
    title,
    content,
    id,
  ]);
  res.redirect("/");
});

// Delete
app.get("/delete/:id", async (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const { id } = req.params;
  const check = await db.query("SELECT * FROM posts WHERE id=$1", [id]);
  if (check.rows[0].author_id !== req.user.id)
    return res.status(403).send("Access denied");
  await db.query("DELETE FROM posts WHERE id=$1", [id]);
  res.redirect("/");
});

//////////////////////////
// 🔹 SERVER START
//////////////////////////
app.listen(port, () => console.log(`✅ Server running on http://localhost:${port}`));
