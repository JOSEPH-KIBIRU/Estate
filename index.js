// app.js
import dotenv from "dotenv";
dotenv.config();

import express from "express";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import GoogleStrategy from "passport-google-oauth2";
import session from "express-session";


const app = express();
const port = process.env.PORT;
const saltRounds = 12;

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: {
      maxAge: 1000 * 60 * 60 * 24, // 1 day
    },
  }),
);

app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use(express.json());
app.use(passport.initialize());
app.use(passport.session());

// Create a pg db using environment variables (prefer DATABASE_URL)
const db = new pg.Pool({
  // user: process.env.DB_USER,
  // host: process.env.DB_HOST,
  // database: process.env.DB_NAME,
  // password: process.env.DB_PASSWORD,
  // port: process.env.DB_PORT,
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});
db.connect();

// ROUTES
app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/secrets", (req, res) => {
  if (req.isAuthenticated()) {
    res.render("secrets.ejs");
  } else {
    res.redirect("/login");
  }
});

app.get("/logout", (req, res) => {
  req.logout((err) => {
    if (err) {
      return next(err);
    }
    res.redirect("/");
  });
});

// AUTHENTICATION ROUTES

app.get(
  "/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
  }),
);

app.get(
  "/auth/google/Realtor",
  passport.authenticate("google", {
    successRedirect: "/",
    failureRedirect: "/login",
  }),
);

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/",
    failureRedirect: "/login",
  }),
);


// Display Products
app.get("/", async (req, res) => {
  try {
    // qualify columns and join properly
    const result = await db.query(
      `SELECT products
       FROM products
       ORDER BY products.id ASC`,
    );
    const products = result.rows;
    res.render("home.ejs", { products });
  } catch (err) {
    console.error(err);
    res.status(500).send("Server error");
  }
});

// Add product — require authentication and use req.user.id
app.post(
  "/add",
  
  async (req, res) => {
    if (!req.isAuthenticated()) return res.redirect("/login");

  
    const name = req.body.name;
    const category = req.body.category;
    const price = req.body.price;
    const description = req.body.description;
    const users_id = req.user?.id;
    if (!users_id) {
      return res.redirect("/login");
    }
    try {
      await db.query(
        "INSERT INTO products ( name,users_id, price, description) VALUES ($1, $2, $3, $4)",
        [
          name,
          users_id,
          price,
          description,
        ],
      );
      res.redirect("/");
    } catch (err) {
      console.error(err);
      res.status(500).send("Server error");
    }
  },
);

// Edit product — handle optional new image upload and optional gallery uploads
app.post(
  "/edit",
 
  async (req, res) => {
    const name = req.body.name;
    const price = req.body.price;
    const description = req.body.description;
    const category = req.body.category;
    const id = req.body.editProductId;

    try {
      // fetch existing product so we can preserve or update images
      const existingResult = await db.query(
        "SELECT * FROM products WHERE id = $1",
        [id],
      );
      if (existingResult.rows.length === 0) {
        return res.status(404).send("Product not found");
      }
      const existingProduct = existingResult.rows[0];
  


      await db.query(
        "UPDATE products SET name = $1, price = $2, description = $3, = $4, image = $5, WHERE id = $7",
        [
          name,
          price,
          description,
          id,
        ],
      );

      res.redirect("/");
    } catch (err) {
      console.error(err);
      res.status(500).send("Server error");
    }
  },
);


// Delete product — consider verifying ownership in production
app.post("/delete", async (req, res) => {
  const id = req.body.deleteProductId;
  try {
    await db.query("DELETE FROM products WHERE id = $1", [id]);
    res.redirect("/");
  } catch (err) {
    console.error(err);
    res.status(500).send("Server error");
  }
});


// REGISTER AND LOGIN (SESSION AND STRATEGY)
app.post("/register", async (req, res) => {
  const phone = req.body.phone;
  const email = req.body.username;
  const password = req.body.password;
  try {
    const checkResult = await db.query("SELECT * FROM users WHERE email = $1", [
      email,
    ]);

    if (checkResult.rows.length > 0) {
      res.send("Email aready exits. Try logging in.");
    } else {
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          const result = await db.query(
            "INSERT INTO users (phone, email, password) VALUES ($1, $2, $3) RETURNING *",
            [phone, email, hash],
          );
          const user = result.rows[0];
          req.login(user, (err) => {
            console.log("success");
            res.redirect("/");
          });
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

// Passport Local Strategy
passport.use(
  "local",
  new Strategy(async function verify(username, password, cb) {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1 ", [
        username,
      ]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        const storedHashedPassword = user.password;
        bcrypt.compare(password, storedHashedPassword, (err, result) => {
          if (err) {
            //Error with password check
            console.error("Error comparing passwords:", err);
            return cb(err);
          } else {
            if (result) {
              //Passed password check
              return cb(null, user);
            } else {
              //Did not pass password check
              return cb(null, false);
            }
          }
        });
      } else {
        return cb("User not found");
      }
    } catch (err) {
      console.log(err);
    }
  }),
);

// Passport Google Strategy
passport.use(
  "google",
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: process.env.GOOGLE_CALLBACK_URL || "http://localhost:3000/auth/google/Realtor", // ✅ Fixed order
      userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
    },
    async (accessToken, refreshToken, profile, cb) => {
      try {
        console.log(profile);
        const result = await db.query("SELECT * FROM users WHERE email = $1", [
          profile.email,
        ]);
        if (result.rows.length === 0) {
          const newUser = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2)",
            [profile.email, "google"],
          );
          return cb(null, newUser.rows[0]);
        } else {
          return cb(null, result.rows[0]);
        }
      } catch (err) {
        return cb(err);
      }
    },
  ),
);

// Serialize/deserialize user by id (store minimal data in session)
passport.serializeUser((user, cb) => {
  cb(null, user);
});

passport.deserializeUser((user, cb) => {
  cb(null, user);
});

app.listen(port, () => {
  console.log(`Server running on port: ${port}`);
});