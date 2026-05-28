const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const path = require("path");

const app = express();

app.use(cors());
app.use(express.json());

// Serve static files
app.use(express.static(__dirname));

const SECRET = "mysecret";

let userData = [];
let todosList = [];

// Homepage route
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    const hashedPass = await bcrypt.hash(password, 10);

    userData.push({
      username: username,
      password: hashedPass
    });

    res.json({ message: "registered ok" });
  } catch (err) {
    res.status(500).json({ error: "something went wrong" });
  }
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const foundUser = userData.find(u => u.username === username);

  if (!foundUser) {
    return res.status(400).json({ error: "user not found" });
  }

  const check = await bcrypt.compare(password, foundUser.password);

  if (!check) {
    return res.status(400).json({ error: "wrong password" });
  }

  const token = jwt.sign({ username: username }, SECRET, {
    expiresIn: "1h"
  });

  res.json({ token: token });
});

function checkAuth(req, res, next) {
  const token = req.headers.authorization;

  if (!token) {
    return res.status(401).json({ error: "no token bro" });
  }

  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "invalid token" });
  }
}

app.post("/todos", checkAuth, (req, res) => {
  const newTodo = {
    id: Date.now(),
    text: req.body.text,
    owner: req.user.username
  };

  todosList.push(newTodo);

  res.json(newTodo);
});

app.get("/todos", checkAuth, (req, res) => {
  const myTodos = todosList.filter(t => t.owner === req.user.username);
  res.json(myTodos);
});

app.put("/todos/:id", checkAuth, (req, res) => {
  const id = req.params.id;

  const todo = todosList.find(t => t.id == id);

  if (!todo) {
    return res.status(404).json({ error: "todo not found" });
  }

  todo.text = req.body.text;

  res.json(todo);
});

app.delete("/todos/:id", checkAuth, (req, res) => {
  const id = req.params.id;

  todosList = todosList.filter(t => t.id != id);

  res.json({ message: "deleted" });
});

app.listen(3000, () => {
  console.log("server jalan di 3000");
});