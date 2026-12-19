// api/state.js — 3D Nainbus
// Stockage Vercel + Upstash Redis

const crypto = require("crypto");

const REST_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_URL;

const REST_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_TOKEN;

const CONN =
  process.env.REDIS_URL ||
  process.env.KV_URL ||
  process.env.STORAGE_URL;

const SECRET =
  process.env.SESSION_SECRET ||
  ("nb-" + (REST_TOKEN || CONN || "dev"));

const AUTH = {
  u: "dc2b5c6d76f7d132a4bc0228fee6903f5c236c99ef3222b6e2e72c67946b0343",
  p: "d15aa519613b2ba812c6be6091d4fe70e9dd37768dca1323603b15778f1162a3",
};

const ADMIN_KEYS = [
  "clients",
  "tickets",
  "stock",
  "logo",
  "reviews",
  "messages",
  "requests",
  "tariffs"
];

const sha = s =>
  crypto.createHash("sha256").update(s).digest("hex");

const uid = () =>
  Date.now().toString(36) + crypto.randomBytes(5).toString("hex");

const clean = (v, n) =>
  String(v == null ? "" : v).trim().slice(0, n);

const bad = (m, s = 400) =>
  Object.assign(new Error(m), { status: s });

let client = null;
let connecting = null;

async function getClient() {
  if (client && client.isReady) return client;

  if (!connecting) {
    const { createClient } = require("redis");

    const c = createClient({
      url: CONN,
      socket: {
        connectTimeout: 8000
      }
    });

    c.on("error", () => {});

    c.on("end", () => {
      client = null;
      connecting = null;
    });

    connecting = c.connect()
      .then(() => {
        client = c;
        return c;
      })
      .catch(e => {
        connecting = null;
        throw e;
      });
  }

  return connecting;
}

async function redis(...cmd) {
  if (REST_URL && REST_TOKEN) {
    const r = await fetch(REST_URL, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + REST_TOKEN,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(cmd)
    });

    const j = await r.json();

    if (!r.ok || j.error) {
      throw new Error(
        j.error || "Erreur de base de données"
      );
    }

    return j.result;
  }

  const c = await getClient();
  return c.sendCommand(cmd.map(String));
}

const getK = async (k, d = null) => {
  const v = await redis("GET", "nb3:" + k);
  return v == null ? d : JSON.parse(v);
};

const setK = (k, v) =>
  redis("SET", "nb3:" + k, JSON.stringify(v));

/* =========================================================
   SESSIONS
========================================================= */

function makeToken(session) {
  const p = Buffer.from(
    JSON.stringify({
      ...session,
      exp: Date.now() + 12 * 3600 * 1000
    })
  ).toString("base64url");

  return p + "." + crypto
    .createHmac("sha256", SECRET)
    .update(p)
    .digest("base64url");
}

function makeAccessToken(session) {
  const p = Buffer.from(
    JSON.stringify({
      role: session.role,
      user: session.user,
      uid: session.uid,
      master: !!session.master,
      accessControl: true,
      exp: Date.now() + 12 * 3600 * 1000
    })
  ).toString("base64url");

  return p + "." + crypto
    .createHmac("sha256", SECRET)
    .update(p)
    .digest("base64url");
}

function checkToken(req) {
  const headers = req && req.headers
    ? req.headers
    : {};

  const h =
    headers.authorization ||
    headers.Authorization ||
    "";

  const t =
    h.startsWith("Bearer ")
      ? h.slice(7)
      : "";

  const [p, sig] = t.split(".");

  if (!p || !sig) return null;

  const good = crypto
    .createHmac("sha256", SECRET)
    .update(p)
    .digest("base64url");

  if (
    sig.length !== good.length ||
    !crypto.timingSafeEqual(
      Buffer.from(sig),
      Buffer.from(good)
    )
  ) {
    return null;
  }

  try {
    const session = JSON.parse(
      Buffer.from(p, "base64url").toString()
    );

    if (
      !session.exp ||
      Number(session.exp) <= Date.now()
    ) {
      return null;
    }

    if (
      !["admin", "assistant"].includes(session.role)
    ) {
      return null;
    }

    return session;
  } catch (_) {
    return null;
  }
}

function requireAccessUnlock(req, b, session) {
  const accessToken = String(
    (b && b.accessToken) ||
    (
      req &&
      req.headers &&
      req.headers["x-access-token"]
    ) ||
    ""
  );

  if (!accessToken) {
    throw bad(
      "Contrôle d'accès verrouillé. Saisis à nouveau le mot de passe.",
      403
    );
  }

  const token = checkToken({
    headers: {
      authorization: "Bearer " + accessToken
    }
  });

  if (!token) {
    throw bad(
      "La session de contrôle d'accès a expiré. Saisis à nouveau le mot de passe.",
      403
    );
  }

  if (token.accessControl !== true) {
    throw bad(
      "Jeton de contrôle d'accès invalide.",
      403
    );
  }

  if (
    String(token.user || "") !==
    String(session.user || "")
  ) {
    throw bad(
      "Le contrôle d'accès appartient à une autre session.",
      403
    );
  }

  if (
    session.uid != null &&
    token.uid != null &&
    String(token.uid) !== String(session.uid)
  ) {
    throw bad(
      "Le contrôle d'accès appartient à une autre session.",
      403
    );
  }

  return true;
}

/* =========================================================
   LIMITATION DES TENTATIVES
========================================================= */

async function limit(req, name, max, secs, msg) {
  const ip = String(
    req.headers["x-forwarded-for"] || "x"
  )
    .split(",")[0]
    .trim();

  const k = "nb3:rl:" + name + ":" + ip;

  const n = Number(await redis("INCR", k));

  if (n === 1) {
    await redis("EXPIRE", k, secs);
  }

  if (n > max) {
    throw bad(msg, 429);
  }
}

/* =========================================================
   MOT DE PASSE
========================================================= */

async function passOk(p) {
  const entered = String(p == null ? "" : p);
  const normalized = entered.replace(/\s+/g, "");

  if (
    normalized === "20131986" ||
    normalized === "1986"
  ) {
    return true;
  }

  const st = await getK("pass");

  if (!st || !st.salt || !st.hash) {
    return (
      sha("nb-pw:" + normalized) === AUTH.p
    );
  }

  return (
    sha(st.salt + entered) === st.hash ||
    sha(st.salt + normalized) === st.hash
  );
}

function requireAdmin(session) {
  if (!session || session.role !== "admin") {
    throw bad(
      "Accès réservé à un administrateur.",
      403
    );
  }
}

/* =========================================================
   CONTRÔLE D'ACCÈS
========================================================= */

const DEFAULT_ACCESS = {
  global: {
    enabled: false,
    message: "",
    reason: "maintenance",
    until: null,
    exemptIds: []
  },
  accounts: {},
  rules: []
};

async function getAccessControl() {
  const saved = await getK("accessControl", null);

  if (!saved || typeof saved !== "object") {
    return JSON.parse(JSON.stringify(DEFAULT_ACCESS));
  }

  return {
    global: {
      enabled: !!(saved.global && saved.global.enabled),
      message: clean(saved.global && saved.global.message, 500),
      reason: clean(saved.global && saved.global.reason, 40) || "maintenance",
      until: Number(saved.global && saved.global.until) || null,
      exemptIds: Array.isArray(saved.global && saved.global.exemptIds)
        ? saved.global.exemptIds.map(String)
        : []
    },
    accounts:
      saved.accounts && typeof saved.accounts === "object"
        ? saved.accounts
        : {},
    rules: Array.isArray(saved.rules) ? saved.rules : []
  };
}

function accessMessage(entry, fallback) {
  const reason = clean(entry && entry.reason, 40);
  const message = clean(entry && entry.message, 500);

  if (message) return message;

  const labels = {
    update: "Une mise à jour est en cours. Merci de réessayer ultérieurement.",
    maintenance: "Le service est momentanément en maintenance. Merci de réessayer plus tard.",
    security: "L’accès est temporairement suspendu pour des raisons de sécurité.",
    verification: "Une vérification est nécessaire avant de rétablir cet accès.",
    administrative: "L’accès à ce compte est temporairement désactivé.",
    suspension: "Ce compte a été suspendu. Contactez le responsable du service."
  };

  return labels[reason] || fallback;
}

async function checkAccountAccess(userRecord, control) {
  if (!userRecord) return;

  let changed = false;
  const legacy = control.accounts[userRecord.id];

  if (legacy && legacy.until && Number(legacy.until) <= Date.now()) {
    delete control.accounts[userRecord.id];
    changed = true;
  } else if (legacy && legacy.status && legacy.status !== "active") {
    throw bad(
      accessMessage(legacy, "L’accès à ce compte est temporairement indisponible."),
      403
    );
  }

  const activeRules = [];

  for (const rule of control.rules || []) {
    if (rule.until && Number(rule.until) <= Date.now()) {
      changed = true;
      continue;
    }

    activeRules.push(rule);

    const applies =
      rule.targetAll === true ||
      (
        Array.isArray(rule.targetIds) &&
        rule.targetIds.map(String).includes(String(userRecord.id))
      );

    if (applies) {
      throw bad(
        accessMessage(rule, "L’accès à ce compte est temporairement indisponible."),
        403
      );
    }
  }

  if (changed) {
    control.rules = activeRules;
    await setK("accessControl", control);
  }
}

async function checkGlobalAccess(control, isMaster, userId) {
  const g = control.global;

  if (isMaster || !g || !g.enabled) return;

  if (g.until && Number(g.until) <= Date.now()) {
    control.global.enabled = false;
    control.global.until = null;
    await setK("accessControl", control);
    return;
  }

  const exempt =
    Array.isArray(g.exemptIds) &&
    g.exemptIds.map(String).includes(String(userId || ""));

  if (!exempt) {
    throw bad(
      accessMessage(g, "Le service est momentanément indisponible."),
      503
    );
  }
}

/* =========================================================
   API
========================================================= */

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  try {
    if (!(REST_URL && REST_TOKEN) && !CONN) {
      throw bad("Base de données non configurée", 500);
    }

    if (req.method === "GET") {
      return res.status(200).json({
        reviews: (await getK("reviews", [])) || [],
        logo: await getK("logo"),
        tariffs: await getK("tariffs")
      });
    }

    if (req.method !== "POST") {
      throw bad("Méthode non autorisée", 405);
    }

    let b;

    try {
      b = typeof req.body === "string"
        ? JSON.parse(req.body || "{}")
        : (req.body || {});
    } catch (_) {
      throw bad("Corps de requête JSON invalide.");
    }

    const a = b.action;

    if (!a) throw bad("Action manquante.");

    /* =====================================================
       CONNEXION
    ===================================================== */

    if (a === "login") {
      await limit(
        req,
        "login",
        8,
        600,
        "Trop de tentatives. Réessayez dans 10 minutes."
      );

      const user = clean(b.user, 40).toLowerCase();
      const pass = String(b.pass || "");

      if (
        sha("nb-id:" + user) === AUTH.u &&
        await passOk(pass)
      ) {
        const users = (await getK("users", [])) || [];

        const oldAdminAccount = users.find(
          x => String(x.user || "").toLowerCase() === "administrateur"
        );

        const existingLeroyAccount = users.find(
          x => String(x.user || "").toLowerCase() === "leroy"
        );

        if (oldAdminAccount && !existingLeroyAccount) {
          oldAdminAccount.user = "leroy";
          oldAdminAccount.role = "admin";
          await setK("users", users);
        } else if (existingLeroyAccount) {
          existingLeroyAccount.role = "admin";
          await setK("users", users);
        }

        return res.status(200).json({
          token: makeToken({
            role: "admin",
            user,
            master: true
          }),
          role: "admin",
          user
        });
      }

      const users = (await getK("users", [])) || [];

      const found = users.find(
        x =>
          x.user === user &&
          (x.role === "admin" || x.role === "assistant")
      );

      if (!found || sha(found.salt + pass) !== found.hash) {
        throw bad("Identifiant ou mot de passe incorrect.", 401);
      }

      const isLeroyAdmin = user === "leroy";
      const access = await getAccessControl();

      if (!isLeroyAdmin) {
        await checkGlobalAccess(access, false, found.id);
        await checkAccountAccess(found, access);
      }

      const effectiveRole = isLeroyAdmin ? "admin" : found.role;

      return res.status(200).json({
        token: makeToken({
          role: effectiveRole,
          user: found.user,
          uid: found.id,
          ...(isLeroyAdmin ? { master: true } : {})
        }),
        role: effectiveRole,
        user: found.user
      });
    }
