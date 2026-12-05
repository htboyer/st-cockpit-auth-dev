import {publishableKey} from "./auth-config.mjs";

const authOrigin = "https://dltbmcgnzjmyxcmnublu.supabase.co";
const callback = "https://chatgpt.com/connector/oauth/v6egAfnSarch";
const client = "d134a677-1a86-4233-a159-2b6eefc481b8";
const approvedScopes = new Set(["openid", "email", "profile"]);

export function safeCallback(raw) {
  if (typeof raw !== "string" || raw.split("?", 1)[0] !== callback) {
    throw new Error("INVALID_CALLBACK");
  }
  const url = new URL(raw);
  if (url.origin + url.pathname !== callback || url.username || url.password || url.hash) {
    throw new Error("INVALID_CALLBACK");
  }
  return url.href;
}

export function checkDetails(data, id, subject) {
  if (data?.authorization_id !== id || data?.client?.id !== client
      || data?.redirect_uri !== callback || data?.user?.id !== subject
      || typeof data?.scope !== "string") {
    throw new Error("UNEXPECTED_AUTHORIZATION");
  }
  const scopes = data.scope.trim().split(/\s+/).filter(Boolean);
  if (!scopes.includes("openid") || scopes.some(scope => !approvedScopes.has(scope))) {
    throw new Error("UNEXPECTED_SCOPE");
  }
  return scopes;
}

async function auth(path, method = "GET", session, body) {
  const response = await fetch(authOrigin + "/auth/v1" + path, {
    method, redirect: "error", cache: "no-store", credentials: "omit",
    headers: {
      apikey: publishableKey,
      ...(session ? {Authorization: "Bearer " + session} : {}),
      ...(body ? {"Content-Type": "application/json"} : {}),
    },
    ...(body ? {body: JSON.stringify(body)} : {}),
  });
  if (!response.ok) throw new Error("AUTH_REQUEST_FAILED");
  return response.status === 204 ? null : response.json();
}

function setup(doc, location) {
  const element = id => doc.getElementById(id);
  const url = new URL(location.href);
  const ids = url.searchParams.getAll("authorization_id");
  const id = ids[0];
  const consent = ids.length === 1 && /^[a-zA-Z0-9_-]{1,160}$/.test(id);
  const revoke = ids.length === 0 && url.searchParams.get("mode") === "revoke";
  const status = text => { element("status").textContent = text; };
  if (!/^sb_publishable_[A-Za-z0-9_-]+$/.test(publishableKey)) {
    status("Interface DEV hors service. Configuration publique en attente.");
    return;
  }
  if (!consent && !revoke) {
    status("Ouvrez cette page depuis la connexion du plugin dans ChatGPT.");
    return;
  }
  let token = null;
  const authorizationPath = "/oauth/authorizations/" + encodeURIComponent(id ?? "");
  const clear = async () => {
    const active = token;
    token = null;
    if (active) {
      try { await auth("/logout?scope=local", "POST", active); } catch { /* No raw Auth errors. */ }
    }
  };
  element("login").hidden = false;
  status("Identifiez-vous pour continuer.");
  element("login").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button");
    const password = element("password");
    submit.disabled = true;
    let body;
    try {
      body = {email: element("email").value.trim(), password: password.value};
      password.value = "";
      const signed = await auth("/token?grant_type=password", "POST", null, body);
      body = null;
      token = signed?.access_token;
      if (typeof token !== "string") throw new Error("SESSION_MISSING");
      const user = await auth("/user", "GET", token);
      if (!user?.id || !user?.email_confirmed_at) throw new Error("USER_UNVERIFIED");
      if (revoke) {
        element("revoke").hidden = false;
        status("Vous pouvez retirer le consentement au client Cockpit DEV de ce compte.");
      } else {
        const details = await auth(authorizationPath, "GET", token);
        const scopes = checkDetails(details, id, user.id);
        element("scopes").textContent = scopes.join(", ");
        element("decision").hidden = false;
        status("Vérifiez les permissions avant de prendre une décision.");
      }
      form.hidden = true;
    } catch {
      await clear();
      status("Connexion ou demande OAuth non reconnue. Relancez depuis ChatGPT.");
    } finally {
      body = null;
      submit.disabled = false;
    }
  });
  for (const action of ["approve", "deny"]) {
    element(action).addEventListener("click", async () => {
      if (!token || element("decision").hidden) return;
      element("decision").hidden = true;
      try {
        const result = await auth(authorizationPath + "/consent", "POST", token, {action});
        const destination = safeCallback(result.redirect_url);
        await clear();
        location.replace(destination);
      } catch {
        await clear();
        status("Autorisation non terminée. Relancez la connexion depuis ChatGPT.");
      }
    });
  }
  element("revoke").addEventListener("click", async () => {
    if (!token || element("revoke").hidden) return;
    element("revoke").hidden = true;
    try {
      await auth("/user/oauth/grants?client_id=" + client, "DELETE", token);
      status("Consentement retiré.");
    } catch {
      status("La révocation n’a pas pu être confirmée.");
    } finally {
      await clear();
    }
  });
}

if (typeof document !== "undefined") setup(document, window.location);
