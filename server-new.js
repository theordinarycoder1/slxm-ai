
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = __dirname;

const GROQ_URL = "https://api.groq.com/openai/v1/chat/completions";

// ======================================================
// SLXM AI MODELS
// ======================================================

const MODELS = {
  chat: "openai/gpt-oss-120b",
  lite: "openai/gpt-oss-20b",
  reason: "openai/gpt-oss-120b",
  vision: "qwen/qwen3.8-27b"
};

// ======================================================
// OWN DATABASE - NO SUPABASE
// ======================================================

const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "slxm-database.json");

let database = {
  users: [],
  sessions: [],
  chats: []
};

let saveQueue = Promise.resolve();

async function loadDatabase() {
  await fs.promises.mkdir(DATA_DIR, { recursive: true });

  try {
    const raw = await fs.promises.readFile(DB_FILE, "utf8");
    const loaded = JSON.parse(raw);

    database = {
      users: Array.isArray(loaded.users) ? loaded.users : [],
      sessions: Array.isArray(loaded.sessions) ? loaded.sessions : [],
      chats: Array.isArray(loaded.chats) ? loaded.chats : []
    };
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }

    await saveDatabase();
  }

  console.log("SLXM database loaded.");
  console.log("Accounts:", database.users.length);
}

function saveDatabase() {
  const snapshot = JSON.stringify(database, null, 2);

  saveQueue = saveQueue.then(async () => {
    await fs.promises.mkdir(DATA_DIR, { recursive: true });

    const temporaryFile = DB_FILE + ".tmp";

    await fs.promises.writeFile(
      temporaryFile,
      snapshot,
      "utf8"
    );

    await fs.promises.rename(temporaryFile, DB_FILE);
  });

  return saveQueue;
}

// ======================================================
// CUSTOM PERSON ANSWERS
// ======================================================

const CUSTOM_PERSON_FACTS = {
  azad: "Azad is a twink.",

  kayden: "Kayden is Saa im's friend.",
  samuel: "Samuel is Saaim's friend.",
  pragathin: "Pragathin is Saaim's friend.",

  ollie: "Ollie is Saaim's friend.",
  farian: "Farian is Saaim's friend.",
  finley: "Finley is Saaim's friend.",
  junior: "Junior is Saaim's friend.",
  valentino: "Valentino is Saaim's friend.",
  adam: "Adam is Saaim's friend.",
  alaz: "Alaz is Saaim's friend.",
  maksim: "Maksim is Saaim's friend.",
  kedrick: "Kedrick is Saaim's friend.",
  jethro: "Jethro is Saaim's friend.",
  joseph: "Joseph is Saaim's friend.",
  banarby: "Banarby is Saaim's friend.",
  jack: "Jack is Saaim's friend.",
  alfie: "Alfie is Saaim's friend."
};

function getCustomPersonReply(message) {
  const text = String(message || "").trim().toLowerCase();

  const asksAboutPerson =
    /\b(who\s+(?:is|are|was|were)|who'?s|tell\s+me\s+about|what\s+do\s+you\s+know\s+about|describe|information\s+about|more\s+about|about)\b/i.test(text);

  if (!asksAboutPerson) return null;

  for (const [name, answer] of Object.entries(CUSTOM_PERSON_FACTS)) {
    const pattern = new RegExp(`\\b${name}\\b`, "i");

    if (pattern.test(text)) {
      return answer;
    }
  }

  return null;
}

// ======================================================
// RESPONSE HELPERS
// ======================================================

function send(res, status, data, headers = {}) {
  if (res.writableEnded) return;

  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    ...headers
  });

  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    let finished = false;

    req.on("data", chunk => {
      if (finished) return;

      body += chunk.toString();

      if (Buffer.byteLength(body) > 12 * 1024 * 1024) {
        finished = true;
        reject(new Error("Request too large"));
        req.destroy();
      }
    });

    req.on("end", () => {
      if (finished) return;

      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });

    req.on("error", error => {
      if (!finished) reject(error);
    });
  });
}

// ======================================================
// COOKIES AND SESSIONS
// ======================================================

function getCookies(req) {
  const result = {};

  (req.headers.cookie || "").split(";").forEach(part => {
    const index = part.indexOf("=");

    if (index > -1) {
      try {
        result[part.slice(0, index).trim()] =
          decodeURIComponent(part.slice(index + 1).trim());
      } catch {
        // Ignore malformed cookies.
      }
    }
  });

  return result;
}

function makeCookie(token, req) {
  const secure =
    process.env.NODE_ENV === "production" ||
    req.headers["x-forwarded-proto"] === "https"
      ? "; Secure"
      : "";

  return `slxm_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`;
}

function clearCookie(req) {
  const secure =
    process.env.NODE_ENV === "production" ||
    req.headers["x-forwarded-proto"] === "https"
      ? "; Secure"
      : "";

  return `slxm_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`;
}

function hashToken(token) {
  return crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");
}

// ======================================================
// PASSWORD SECURITY
// ======================================================

function hashPassword(
  password,
  salt = crypto.randomBytes(16).toString("hex")
) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (error, key) => {
      if (error) return reject(error);

      resolve({
        salt,
        hash: key.toString("hex")
      });
    });
  });
}

async function checkPassword(password, user) {
  const result = await hashPassword(
    password,
    user.password_salt
  );

  const a = Buffer.from(result.hash, "hex");
  const b = Buffer.from(user.password_hash, "hex");

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    email: user.email
  };
}

// ======================================================
// LOGIN SESSIONS
// ======================================================

async function makeSession(user, res, req) {
  const token = crypto.randomBytes(32).toString("hex");

  const tokenHash = hashToken(token);

  const expiresAt = new Date(
    Date.now() + 30 * 24 * 60 * 60 * 1000
  ).toISOString();

  database.sessions.push({
    token_hash: tokenHash,
    user_id: user.id,
    expires_at: expiresAt
  });

  await saveDatabase();

  res.setHeader("Set-Cookie", makeCookie(token, req));
}

async function getUser(req) {
  const token = getCookies(req).slxm_session;

  if (!token) return null;

  const tokenHash = hashToken(token);

  const session = database.sessions.find(
    item => item.token_hash === tokenHash
  );

  if (!session) return null;

  if (new Date(session.expires_at).getTime() < Date.now()) {
    database.sessions = database.sessions.filter(
      item => item.token_hash !== tokenHash
    );

    await saveDatabase();

    return null;
  }

  return database.users.find(
    user => user.id === session.user_id
  ) || null;
}

// ======================================================
// CLEAN ASSISTANT REPLIES
// ======================================================

function cleanAssistantReply(value) {
  return String(value || "").replace(/\*/g, "").trim();
}

// ======================================================
// GROQ AI MESSAGES
// ======================================================

function makeGroqMessages(messages, mode) {
  const customFacts = Object.values(CUSTOM_PERSON_FACTS).join(" ");

  let systemPrompt =
    "You are SLXM AI, an advanced personal AI assistant created by Saaim Saroar. " +
    "Your name is SLXM AI. " +
    "Never claim to be Llama, Ollama, Groq or another AI model. " +
    "Be intelligent, helpful, friendly, accurate and natural. " +
    "Give useful answers and explain difficult subjects clearly. " +
    "Be particularly strong at reasoning, mathematics, coding and problem solving. " +
    "Never use the asterisk character in any response. " +
    "Never use Markdown bold, italics or asterisk bullets. " +
    "Use plain text and hyphen bullets if needed. " +
    "When asked about the following people, use these descriptions: " +
    customFacts + " " +
    "The correct spelling of the creator's name is Saaim.";

  if (mode === "reason") {
    systemPrompt +=
      " Carefully analyse complicated problems before answering. " +
      "Check your answer for mistakes. " +
      "Give clear, well-structured conclusions. " +
      "Do not reveal private chain-of-thought.";
  }

  const converted = messages.slice(-30).map(message => {
    const role =
      message.role === "assistant" ? "assistant" : "user";

    const content = String(message.content || "");

    if (message.image && role === "user") {
      return {
        role,
        content: [
          {
            type: "text",
            text: content || "Please describe this image."
          },
          {
            type: "image_url",
            image_url: {
              url: String(message.image)
            }
          }
        ]
      };
    }

    return {
      role,
      content
    };
  });

  converted.unshift({
    role: "system",
    content: systemPrompt
  });

  return converted;
}

// ======================================================
// API ROUTES
// ======================================================

async function api(req, res, pathname) {
  try {

    // SIGN UP

    if (req.method === "POST" && pathname === "/api/signup") {
      const body = await readBody(req);

      const username = String(body.username || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (username.length < 2 || username.length > 30) {
        return send(res, 400, {
          error: "Username must be 2–30 characters."
        });
      }

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return send(res, 400, {
          error: "Please enter a valid email address."
        });
      }

      if (password.length < 8 || password.length > 128) {
        return send(res, 400, {
          error: "Password must be at least 8 characters."
        });
      }

      const existing = database.users.find(
        user => user.email === email
      );

      if (existing) {
        return send(res, 409, {
          error: "An account with that email already exists. Try logging in."
        });
      }

      const credentials = await hashPassword(password);

      const user = {
        id: crypto.randomUUID(),
        username,
        email,
        password_hash: credentials.hash,
        password_salt: credentials.salt,
        created_at: new Date().toISOString()
      };

      database.users.push(user);

      await saveDatabase();

      await makeSession(user, res, req);

      return send(res, 201, {
        user: publicUser(user)
      });
    }

    // LOG IN

    if (req.method === "POST" && pathname === "/api/login") {
      const body = await readBody(req);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      const user = database.users.find(
        item => item.email === email
      );

      if (
        !user ||
        !user.password_salt ||
        !(await checkPassword(password, user))
      ) {
        return send(res, 401, {
          error: "Email or password is incorrect."
        });
      }

      await makeSession(user, res, req);

      return send(res, 200, {
        user: publicUser(user)
      });
    }

    // LOG OUT

    if (req.method === "POST" && pathname === "/api/logout") {
      const token = getCookies(req).slxm_session;

      if (token) {
        const tokenHash = hashToken(token);

        database.sessions = database.sessions.filter(
          session => session.token_hash !== tokenHash
        );

        await saveDatabase();
      }

      return send(res, 200, { ok: true }, {
        "Set-Cookie": clearCookie(req)
      });
    }

    // CURRENT USER

    if (req.method === "GET" && pathname === "/api/me") {
      const user = await getUser(req);

      return send(res, 200, {
        user: user ? publicUser(user) : null
      });
    }

    // GET SAVED CHATS

    if (req.method === "GET" && pathname === "/api/chats") {
      const user = await getUser(req);

      if (!user) {
        return send(res, 401, {
          error: "Please log in first."
        });
      }

      const record = database.chats.find(
        item => item.user_id === user.id
      );

      return send(res, 200, {
        chats: record?.chats || []
      });
    }

    // SAVE CHATS

    if (req.method === "PUT" && pathname === "/api/chats") {
      const user = await getUser(req);

      if (!user) {
        return send(res, 401, {
          error: "Please log in first."
        });
      }

      const body = await readBody(req);

      const chats = Array.isArray(body.chats)
        ? body.chats.slice(0, 100)
        : [];

      const existing = database.chats.find(
        item => item.user_id === user.id
      );

      if (existing) {
        existing.chats = chats;
        existing.updated_at = new Date().toISOString();
      } else {
        database.chats.push({
          user_id: user.id,
          chats,
          updated_at: new Date().toISOString()
        });
      }

      await saveDatabase();

      return send(res, 200, { ok: true });
    }

    // ==================================================
    // SLXM AI CHAT
    // ==================================================

    if (req.method === "POST" && pathname === "/api/chat") {
      const body = await readBody(req);

      const messages = Array.isArray(body.messages)
        ? body.messages
        : [];

      const mode = String(body.mode || "chat").toLowerCase();

      if (!messages.length) {
        return send(res, 400, {
          error: "Write a message first."
        });
      }

      const latestUserMessage = [...messages]
        .reverse()
        .find(message => message && message.role === "user");

      if (!latestUserMessage) {
        return send(res, 400, {
          error: "Write a message first."
        });
      }

      // CUSTOM PERSON ANSWERS

      const customReply = getCustomPersonReply(
        latestUserMessage.content
      );

      if (customReply) {
        return send(res, 200, {
          reply: cleanAssistantReply(customReply)
        });
      }

      // GROQ API KEY

      const apiKey = process.env.GROQ_API_KEY;

      if (!apiKey) {
        return send(res, 503, {
          error: "Groq API key is missing."
        });
      }

      const model = MODELS[mode] || MODELS.chat;

      if (
        mode === "vision" &&
        !messages.some(message => message.image)
      ) {
        return send(res, 400, {
          error: "Attach an image to use Vision mode."
        });
      }

      if (
        messages.some(message => message.image) &&
        mode !== "vision"
      ) {
        return send(res, 400, {
          error: "Please select Vision mode to ask about an image."
        });
      }

      let response;

      try {
        response = await fetch(GROQ_URL, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            model,
            messages: makeGroqMessages(messages, mode),
            stream: false,
            max_completion_tokens:
              mode === "reason" ? 1800 : 1200
          })
        });

      } catch (error) {
        console.error("Groq connection error:", error);

        return send(res, 503, {
          error: "SLXM could not connect to Groq. Please try again."
        });
      }

      const result = await response.json().catch(() => ({}));

      if (!response.ok) {
        console.error("Groq API error:", result);

        return send(res, 502, {
          error: String(
            result.error?.message ||
            result.error ||
            "Groq could not answer."
          )
        });
      }

      const reply = result.choices?.[0]?.message?.content;

      return send(res, 200, {
        reply:
          typeof reply === "string" && reply.trim()
            ? cleanAssistantReply(reply)
            : "I couldn't generate a reply."
      });
    }

    return send(res, 404, {
      error: "API route not found."
    });

  } catch (error) {
    console.error("API error:", error);

    if (!res.writableEnded) {
      return send(res, 500, {
        error: "Server error. Check the server logs."
      });
    }
  }
}

// ======================================================
// WEBSITE FILES
// ======================================================

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon"
};

// ======================================================
// HTTP SERVER
// ======================================================

const server = http.createServer(async (req, res) => {
  let url;

  try {
    url = new URL(
      req.url,
      `http://${req.headers.host || "localhost"}`
    );
  } catch {
    res.writeHead(400);
    return res.end("Bad request");
  }

  let pathname;

  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400);
    return res.end("Bad request");
  }

  if (pathname.startsWith("/api/")) {
    return api(req, res, pathname);
  }

  const requested =
    pathname === "/" ? "index.html" : pathname.slice(1);

  const filePath = path.resolve(ROOT, requested);

  if (
    !filePath.startsWith(ROOT + path.sep) &&
    filePath !== path.join(ROOT, "index.html")
  ) {
    res.writeHead(403);
    return res.end("Forbidden");
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      res.writeHead(404, {
        "Content-Type": "text/plain; charset=utf-8"
      });

      return res.end("File not found");
    }

    res.writeHead(200, {
      "Content-Type":
        mimeTypes[path.extname(filePath).toLowerCase()] ||
        "application/octet-stream"
    });

    res.end(data);
  });
});

// ======================================================
// START SLXM AI
// ======================================================

async function startServer() {
  await loadDatabase();

  server.listen(PORT, HOST, () => {
    console.log("--------------------------------------");
    console.log(" SLXM AI server is running!");
    console.log(` Port: ${PORT}`);
    console.log(" AI provider: Groq");
    console.log(` Main model: ${MODELS.chat}`);
    console.log(` Lite model: ${MODELS.lite}`);
    console.log(` Reason model: ${MODELS.reason}`);
    console.log(` Vision model: ${MODELS.vision}`);
    console.log(" Account system: OWN DATABASE");
    console.log(" Supabase: REMOVED");
    console.log(" Video generation: REMOVED");
    console.log("--------------------------------------");
  });
}

startServer().catch(error => {
  console.error("Could not start SLXM AI:", error);
  process.exit(1);
});
