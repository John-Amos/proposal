import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import nodemailer from "nodemailer";
import Database from "better-sqlite3";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const readEnv = (name) => {
  const value = process.env[name];
  return typeof value === "string" && value.trim() ? value.trim() : "";
};

const isProduction = process.env.NODE_ENV === "production";
const missingAdminVars = ["ADMIN_PASSWORD", "SESSION_SECRET"].filter((name) => !readEnv(name));
if (isProduction && missingAdminVars.length) {
  throw new Error(
    `Missing required Railway environment variable${missingAdminVars.length === 1 ? "" : "s"}: ${missingAdminVars.join(", ")}`
  );
}
if (!isProduction && missingAdminVars.length) {
  console.warn(`Admin access disabled. Missing environment variables: ${missingAdminVars.join(", ")}`);
}

const smtpRequiredVars = ["SMTP_HOST", "SMTP_USER", "SMTP_PASS", "NOTIFY_EMAIL"];
const missingSmtpVars = smtpRequiredVars.filter((name) => !readEnv(name));
const smtpConfigured = missingSmtpVars.length === 0;
if (!smtpConfigured && smtpRequiredVars.some((name) => readEnv(name))) {
  console.warn(`Email notifications are disabled. Missing SMTP environment variable(s): ${missingSmtpVars.join(", ")}`);
}

const port = Number(process.env.PORT || 3000);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error(`Invalid PORT value: ${JSON.stringify(process.env.PORT)}. Configure PORT as an integer from 1 to 65535.`);
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const db = new Database(path.join(__dirname, "responses.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`CREATE TABLE IF NOT EXISTS responses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  answer TEXT NOT NULL CHECK(answer IN ('yes','no')),
  message TEXT NOT NULL DEFAULT '',
  survey_answers TEXT NOT NULL DEFAULT '{}',
  date_interest TEXT NOT NULL DEFAULT 'not_asked',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
const columns = db.prepare('PRAGMA table_info(responses)').all().map(x => x.name);
if (!columns.includes('survey_answers')) db.exec("ALTER TABLE responses ADD COLUMN survey_answers TEXT NOT NULL DEFAULT '{}'");
if (!columns.includes('date_interest')) db.exec("ALTER TABLE responses ADD COLUMN date_interest TEXT NOT NULL DEFAULT 'not_asked'");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "8kb" }));
app.use(express.static(path.join(__dirname, "public")));

const sessions = new Map();
const sessionCookie = "rose_admin";
const secureEqual = (a, b) => {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
const adminOnly = (req, res, next) => {
  const token = req.headers.cookie?.split(";").map(x => x.trim())
    .find(x => x.startsWith(sessionCookie + "="))?.split("=")[1];
  const expiry = sessions.get(token);
  if (!token || !expiry || expiry < Date.now()) {
    if (token) sessions.delete(token);
    return res.status(401).json({ error: "Please sign in again." });
  }
  next();
};

app.post("/api/respond", rateLimit({ windowMs: 60_000, limit: 5 }), (req, res) => {
  const surveyAnswers = req.body?.surveyAnswers;
  const dateInterest = String(req.body?.dateInterest || "not_asked");
  const allowedInterest = ["serious", "short_term", "casual", "friends", "unsure", "not_asked"];
  if (!surveyAnswers || typeof surveyAnswers !== "object" || Array.isArray(surveyAnswers) || !allowedInterest.includes(dateInterest)) {
    return res.status(400).json({ error: "Invalid survey response." });
  }
  const allowedKeys = ["connection", "appreciation", "possibility", "wish", "pace"];
  if (allowedKeys.some(key => !Number.isInteger(surveyAnswers[key]) || surveyAnswers[key] < 0 || surveyAnswers[key] > 3)) {
    return res.status(400).json({ error: "Please complete all survey questions." });
  }
  const cleanAnswers = Object.fromEntries(allowedKeys.map(key => [key, surveyAnswers[key]]));
  const answer = ["serious", "short_term", "casual"].includes(dateInterest) ? "yes" : "no";
  const message = String(req.body?.message || "").trim().slice(0, 1000);
  const result = db.prepare("INSERT INTO responses (answer, message, survey_answers, date_interest) VALUES (?, ?, ?, ?)")
    .run(answer, message, JSON.stringify(cleanAnswers), dateInterest);
  const response = db.prepare("SELECT id, answer, message, survey_answers, date_interest, created_at FROM responses WHERE id = ?").get(result.lastInsertRowid);
  if (smtpConfigured) {
    const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587), secure: String(process.env.SMTP_SECURE || "false") === "true", auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    const labels = { connection: ["Good friends", "Special connection", "Still figuring it out", "Could be something more"], appreciation: ["Laughter and fun", "Comfort and understanding", "Care and attention", "Had not thought about it"], possibility: ["Yes", "Maybe/unsure", "No, friends", "Prefer not to say yet"], wish: ["Keep friendship", "Get closer and see", "Open to romance", "Not sure"], pace: ["Slowly", "Try a date", "Remain friends", "Need more time"] };
    const surveyText = Object.entries(cleanAnswers).map(([key, value]) => `${key}: ${labels[key][value]}`).join("\n");
    transporter.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to: process.env.NOTIFY_EMAIL, subject: `Heart-to-heart survey received: ${dateInterest.replace("_", " ").toUpperCase()}`, text: `Survey answers:\n${surveyText}\n\nRelationship preference: ${dateInterest}\nReceived: ${response.created_at}` }).catch(err => console.error("Notification email failed:", err.message));
  }
  res.json({ ok: true });
});

app.post("/api/admin/login", rateLimit({ windowMs: 15 * 60_000, limit: 8 }), (req, res) => {
  if (!readEnv("ADMIN_PASSWORD") || !readEnv("SESSION_SECRET")) {
    return res.status(503).json({ error: "Admin access is not configured yet." });
  }
  if (!secureEqual(req.body?.password, readEnv("ADMIN_PASSWORD"))) {
    return res.status(401).json({ error: "Incorrect password." });
  }
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, Date.now() + 12 * 60 * 60 * 1000);
  res.setHeader("Set-Cookie", `${sessionCookie}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
  res.json({ ok: true });
});

app.get("/api/admin/responses", adminOnly, (req, res) => {
  const rows = db.prepare("SELECT id, answer, message, survey_answers, date_interest, created_at FROM responses ORDER BY id DESC").all();
  res.json({ responses: rows });
});

app.post("/api/admin/logout", adminOnly, (req, res) => {
  const token = req.headers.cookie?.split(";").map(x => x.trim())
    .find(x => x.startsWith(sessionCookie + "="))?.split("=")[1];
  sessions.delete(token);
  res.setHeader("Set-Cookie", `${sessionCookie}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  res.json({ ok: true });
});

app.listen(port, "0.0.0.0", () => console.log(`Rose Question Site listening on ${port}`));
