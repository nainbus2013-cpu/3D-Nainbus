  };

  return labels[reason] || fallback;
}

async function checkAccountAccess(userRecord, control) {
  if (!userRecord) return;

  let changed = false;
  const legacy = control.accounts[userRecord.id];

  if (
    legacy &&
    legacy.until &&
    Number(legacy.until) <= Date.now()
  ) {
    delete control.accounts[userRecord.id];
    changed = true;
  } else if (
    legacy &&
    legacy.status &&
    legacy.status !== "active"
  ) {
    throw bad(
      accessMessage(
        legacy,
        "L’accès à ce compte est temporairement indisponible."
      ),
      403
    );
  }

  const activeRules = [];

  for (const rule of control.rules || []) {
    if (
      rule.until &&
      Number(rule.until) <= Date.now()
    ) {
      changed = true;
      continue;
    }

    activeRules.push(rule);

    const applies =
      rule.targetAll === true ||
      (
        Array.isArray(rule.targetIds) &&
        rule.targetIds.map(String).includes(
          String(userRecord.id)
        )
      );

    if (applies) {
      throw bad(
        accessMessage(
          rule,
          "L’accès à ce compte est temporairement indisponible."
        ),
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

  if (
    g.until &&
    Number(g.until) <= Date.now()
  ) {
    control.global.enabled = false;
    control.global.until = null;
    await setK("accessControl", control);
    return;
  }

  const exempt =
    Array.isArray(g.exemptIds) &&
    g.exemptIds.map(String).includes(
      String(userId || "")
    );

  if (!exempt) {
    throw bad(
      accessMessage(
        g,
        "Le service est momentanément indisponible."
      ),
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
    if (
      !(REST_URL && REST_TOKEN) &&
      !CONN
    ) {
      throw bad(
        "Base de données non configurée",
        500
      );
    }

    if (req.method === "GET") {
      return res.status(200).json({
        reviews:
          (await getK("reviews", [])) || [],
        logo:
          await getK("logo"),
        tariffs:
          await getK("tariffs")
      });
    }

    if (req.method !== "POST") {
      throw bad(
        "Méthode non autorisée",
        405
      );
    }

    let b;

    try {
      b =
        typeof req.body === "string"
          ? JSON.parse(req.body || "{}")
          : (req.body || {});
    } catch (_) {
      throw bad(
        "Corps de requête JSON invalide."
      );
    }

    const a = b.action;

    if (!a) {
      throw bad("Action manquante.");
    }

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

      const user = clean(
        b.user,
        40
      ).toLowerCase();

      const pass = String(b.pass || "");

      if (
        sha("nb-id:" + user) === AUTH.u &&
        await passOk(pass)
      ) {
        const users =
          (await getK("users", [])) || [];

        const oldAdminAccount = users.find(
          x =>
            String(x.user || "").toLowerCase() ===
            "administrateur"
        );

        const existingLeroyAccount = users.find(
          x =>
            String(x.user || "").toLowerCase() ===
            "leroy"
        );

        if (
          oldAdminAccount &&
          !existingLeroyAccount
        ) {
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

      const users =
        (await getK("users", [])) || [];

      const found = users.find(
        x =>
          x.user === user &&
          (
            x.role === "admin" ||
            x.role === "assistant"
          )
      );

      if (
        !found ||
        sha(found.salt + pass) !== found.hash
      ) {
        throw bad(
          "Identifiant ou mot de passe incorrect.",
          401
        );
      }

      const isLeroyAdmin =
        user === "leroy";

      const access =
        await getAccessControl();

      if (!isLeroyAdmin) {
        await checkGlobalAccess(
          access,
          false,
          found.id
        );

        await checkAccountAccess(
          found,
          access
        );
      }

      const effectiveRole =
        isLeroyAdmin
          ? "admin"
          : found.role;

      return res.status(200).json({
        token: makeToken({
          role: effectiveRole,
          user: found.user,
          uid: found.id,
          ...(isLeroyAdmin
            ? { master: true }
            : {})
        }),
        role: effectiveRole,
        user: found.user
      });
    }
