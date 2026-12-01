const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = __dirname;

const GROQ_URL = "https://api.groq.com/openai/v1/chat/completions";
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY || "";

const MODELS = {
  chat: "openai/gpt-oss-120b",
  lite: "openai/gpt-oss-20b",
  reason: "openai/gpt-oss-120b",
  vision: "meta-llama/llama-4-scout-17b-16e-instruct"
};

// ======================================================
// CUSTOM PERSON ANSWERS
// ======================================================

const CUSTOM_PERSON_FACTS = {
  azad: "Azad is a twink.",

  kayden: "Kayden is Saaim's friend.",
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
// SUPABASE
// ======================================================

async function supabase(table, options = {}) {
  if (!SUPABASE_URL || !SUPABASE_KEY) {
    throw new Error("Supabase environment variables are missing.");
  }

  const response = await fetch(
    `${SUPABASE_URL}/rest/v1/${table}`,
    {
      ...options,
      headers: {
        apikey: SUPABASE_KEY,
        "Content-Type": "application/json",
        ...options.headers
      }
    }
  );

  const responseText = await response.text();

  let data = null;

  try {
    data = responseText ? JSON.parse(responseText) : null;
  } catch {
    data = responseText;
  }

  if (!response.ok) {
    console.error("Supabase error:", data);

    throw new Error(
      data?.message ||
      data?.hint ||
      "Supabase database request failed."
    );
  }

  return data;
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

function makeCookie(token) {
  const secure =
    process.env.NODE_ENV === "production" ? "; Secure" : "";

  return `slxm_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`;
}

function clearCookie() {
  const secure =
    process.env.NODE_ENV === "production" ? "; Secure" : "";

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

async function makeSession(user, res) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(token);

  const expiresAt = new Date(
    Date.now() + 30 * 24 * 60 * 60 * 1000
  ).toISOString();

  await supabase("slxm_sessions", {
    method: "POST",
    headers: {
      Prefer: "return=minimal"
    },
    body: JSON.stringify({
      token_hash: tokenHash,
      user_id: user.id,
      expires_at: expiresAt
    })
  });

  res.setHeader("Set-Cookie", makeCookie(token));
}

async function getUser(req) {
  const token = getCookies(req).slxm_session;

  if (!token) return null;

  const tokenHash = hashToken(token);

  const sessions = await supabase(
    `slxm_sessions?select=user_id,expires_at&token_hash=eq.${encodeURIComponent(tokenHash)}&limit=1`
  );

  const session = sessions?.[0];

  if (!session) return null;

  if (new Date(session.expires_at).getTime() < Date.now()) {
    await supabase(
      `slxm_sessions?token_hash=eq.${encodeURIComponent(tokenHash)}`,
      { method: "DELETE" }
    );

    return null;
  }

  const users = await supabase(
    `slxm_users?select=id,username,email&id=eq.${encodeURIComponent(session.user_id)}&limit=1`
  );

  return users?.[0] || null;
}

// ======================================================
// GROQ AI MESSAGES
// ======================================================

function makeGroqMessages(messages, mode) {
  const customFacts = Object.values(CUSTOM_PERSON_FACTS).join(" ");

  let systemPrompt =
    "You are SLXM AI, an assistant created by Saaim Saroar. " +
    "Your name is SLXM AI. " +
    "Never claim to be Llama, Ollama, Groq or another AI model. " +
    "Be helpful, friendly, clear, accurate and natural. " +
    "Never use the asterisk character in any response. " +
    "Do not use Markdown bold, italics, or asterisk bullets. " +
    "Use plain text and hyphen bullets if needed. " +
    "When asked about the following people, use these user-provided descriptions: " +
    customFacts + " " +
    "The correct spelling of the creator's name is Saaim.";

  if (mode === "reason") {
    systemPrompt +=
      " Think carefully before answering. " +
      "Give clear, well-structured answers. " +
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

// Remove asterisks from every assistant reply so the character is never shown.
function cleanAssistantReply(value) {
  return String(value || "").replace(/\*/g, "").trim();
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

      const existing = await supabase(
        `slxm_users?select=id&email=eq.${encodeURIComponent(email)}&limit=1`
      );

      if (existing?.length) {
        return send(res, 409, {
          error: "An account with that email already exists. Try logging in."
        });
      }

      const credentials = await hashPassword(password);

      const created = await supabase("slxm_users", {
        method: "POST",
        headers: {
          Prefer: "return=representation"
        },
        body: JSON.stringify({
          username,
          email,
          password_hash: credentials.hash,
          password_salt: credentials.salt
        })
      });

      const user = created?.[0];

      if (!user) {
        throw new Error("Could not create your account.");
      }

      await makeSession(user, res);

      return send(res, 201, {
        user: publicUser(user)
      });
    }

    // LOG IN

    if (req.method === "POST" && pathname === "/api/login") {
      const body = await readBody(req);

      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      const users = await supabase(
        `slxm_users?select=id,username,email,password_hash,password_salt&email=eq.${encodeURIComponent(email)}&limit=1`
      );

      const user = users?.[0];

      if (
        !user ||
        !user.password_salt ||
        !(await checkPassword(password, user))
      ) {
        return send(res, 401, {
          error: "Email or password is incorrect."
        });
      }

      await makeSession(user, res);

      return send(res, 200, {
        user: publicUser(user)
      });
    }

    // LOG OUT

    if (req.method === "POST" && pathname === "/api/logout") {
      const token = getCookies(req).slxm_session;

      if (token) {
        await supabase(
          `slxm_sessions?token_hash=eq.${encodeURIComponent(hashToken(token))}`,
          { method: "DELETE" }
        );
      }

      return send(res, 200, { ok: true }, {
        "Set-Cookie": clearCookie()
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

      const rows = await supabase(
        `slxm_chats?select=chats&user_id=eq.${encodeURIComponent(user.id)}&limit=1`
      );

      return send(res, 200, {
        chats: rows?.[0]?.chats || []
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

      await supabase("slxm_chats?on_conflict=user_id", {
        method: "POST",
        headers: {
          Prefer: "resolution=merge-duplicates,return=minimal"
        },
        body: JSON.stringify({
          user_id: user.id,
          chats,
          updated_at: new Date().toISOString()
        })
      });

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

      // Fixed person answers are returned immediately.
      // These do not use Groq API credits.

      const latestUserMessage = [...messages]
        .reverse()
        .find(message => message && message.role === "user");

      const customReply = getCustomPersonReply(
        latestUserMessage?.content
      );

      if (customReply) {
        return send(res, 200, {
          reply: cleanAssistantReply(customReply)
        });
      }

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
          error: "SLXM could not connect to Groq. Check your internet connection."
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

server.listen(PORT, HOST, () => {
  console.log("--------------------------------------");
  console.log(" SLXM AI server is running!");
  console.log(` Port: ${PORT}`);
  console.log(" AI provider: Groq");
  console.log(` Main model: ${MODELS.chat}`);

  console.log(
    ` Supabase: ${SUPABASE_URL && SUPABASE_KEY ? "Configured" : "NOT CONFIGURED"}`
  );

  console.log("--------------------------------------");
});
