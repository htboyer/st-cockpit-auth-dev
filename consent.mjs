import {publishableKey} from "./auth-config.mjs";

const authOrigin = "https://dltbmcgnzjmyxcmnublu.supabase.co";
const callback = "https://chatgpt.com/connector/oauth/v6egAfnSarch";
const client = "d134a677-1a86-4233-a159-2b6eefc481b8";
const approvedScopes = new Set(["openid", "email", "profile", "offline_access"]);
export const version = "2026-12-06.1";
const knownCodes = new Set([
  "DETAILS_SHAPE", "DETAILS_LOCAL_REQUEST", "DETAILS_LOCAL_SUBJECT", "DETAILS_MIXED",
  "DETAILS_AUTHORIZATION_ID_ABSENT", "DETAILS_AUTHORIZATION_ID_TYPE", "DETAILS_AUTHORIZATION_ID_MISMATCH",
  "DETAILS_CLIENT_ID_ABSENT", "DETAILS_CLIENT_ID_TYPE", "DETAILS_CLIENT_ID_MISMATCH",
  "DETAILS_REDIRECT_URI_ABSENT", "DETAILS_REDIRECT_URI_TYPE", "DETAILS_REDIRECT_URI_MISMATCH",
  "DETAILS_USER_ID_ABSENT", "DETAILS_USER_ID_TYPE", "DETAILS_USER_ID_MISMATCH",
  "DETAILS_SCOPE_ABSENT", "DETAILS_SCOPE_TYPE", "DETAILS_SCOPE_OPENID_MISSING", "DETAILS_SCOPE_DENIED",
  "INVALID_CALLBACK", "RETURN_CODE", "RETURN_STATE", "RETURN_ERROR", "RETURN_CONSENT_SHAPE",
  "GRANTS_SHAPE", "GRANT_CLIENT_MISSING", "GRANT_CLIENT_AMBIGUOUS", "GRANT_SCOPE_TYPE",
  "GRANT_SCOPE_OPENID_MISSING", "GRANT_SCOPE_DENIED", "SESSION_MISSING", "USER_UNVERIFIED",
]);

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
  if (!id) throw new Error("DETAILS_LOCAL_REQUEST");
  if (!subject) throw new Error("DETAILS_LOCAL_SUBJECT");
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("DETAILS_SHAPE");
  if (Object.hasOwn(data,"redirect_url")) throw new Error("DETAILS_MIXED");
  const field = (value, expected, label) => {
    if (value === undefined || value === null || value === "") throw new Error("DETAILS_"+label+"_ABSENT");
    if (typeof value !== "string") throw new Error("DETAILS_"+label+"_TYPE");
    if (expected !== undefined && value !== expected) throw new Error("DETAILS_"+label+"_MISMATCH");
  };
  field(data.authorization_id,id,"AUTHORIZATION_ID");
  field(data.client?.id,client,"CLIENT_ID");
  field(data.redirect_uri,callback,"REDIRECT_URI");
  field(data.user?.id,subject,"USER_ID");
  field(data.scope,undefined,"SCOPE");
  const scopes = data.scope.trim().split(/\s+/).filter(Boolean);
  if (!scopes.includes("openid")) throw new Error("DETAILS_SCOPE_OPENID_MISSING");
  if (scopes.some(scope => !approvedScopes.has(scope))) throw new Error("DETAILS_SCOPE_DENIED");
  return scopes;
}

export function isExistingConsent(data) {
  return !!data && typeof data === "object" && Object.keys(data).length === 1
    && typeof data.redirect_url === "string";
}

export function existingConsentDestination(data, grants) {
  const destination = consentDestination(data,"approve");
  // Supabase's redirect-only response is bound to the current authenticated user.
  // Confirm the dedicated client's current grant separately before following it.
  if (!Array.isArray(grants)) throw new Error("GRANTS_SHAPE");
  const matching = grants.filter(grant => grant?.client?.id === client);
  if (!matching.length) throw new Error("GRANT_CLIENT_MISSING");
  if (matching.length!==1) throw new Error("GRANT_CLIENT_AMBIGUOUS");
  const scopes=matching[0].scopes;
  if (!Array.isArray(scopes)) throw new Error("GRANT_SCOPE_TYPE");
  if (!scopes.includes("openid")) throw new Error("GRANT_SCOPE_OPENID_MISSING");
  if (scopes.some(scope=>!approvedScopes.has(scope))) throw new Error("GRANT_SCOPE_DENIED");
  return destination;
}

export function consentDestination(data, action) {
  if (!isExistingConsent(data)) throw new Error("RETURN_CONSENT_SHAPE");
  const url=new URL(safeCallback(data.redirect_url));
  const codes=url.searchParams.getAll("code");
  const states=url.searchParams.getAll("state");
  const errors=url.searchParams.getAll("error");
  if (states.length!==1 || !states[0]) throw new Error("RETURN_STATE");
  if (action==="approve") {
    if (errors.length) throw new Error("RETURN_ERROR");
    if (codes.length!==1 || !codes[0]) throw new Error("RETURN_CODE");
  } else if (action!=="deny" || errors.length!==1 || errors[0]!=="access_denied" || codes.length) {
    throw new Error("RETURN_ERROR");
  }
  return url.href;
}

export function diagnosticCode(stage,error) {
  if (knownCodes.has(error?.message)) return error.message;
  const allowed = {password:"PASSWORD",identity:"USER",details:"DETAILS",grants:"GRANTS",
    approve:"APPROVE",deny:"DENY",revoke:"REVOKE"};
  const prefix=Object.hasOwn(allowed,stage)?allowed[stage]:"AUTH";
  if (Number.isInteger(error?.http) && error.http>=400 && error.http<=599) return prefix+"_HTTP_"+error.http;
  return prefix+"_FAILED";
}

export function failureMessage(stage, error) {
  if (stage === "password") {
    if (error?.code === "invalid_credentials" || error?.http === 401) {
      return "Adresse ou mot de passe incorrect. Vérifiez la saisie ou utilisez la récupération du mot de passe.";
    }
    return "La connexion au compte n’a pas abouti. Réessayez ou utilisez la récupération du mot de passe.";
  }
  if (["consent","details","approve","deny"].includes(stage) &&
      (error?.http === 404 || error?.code === "oauth_authorization_not_found"
      || error?.oauthNoLongerPending)) {
    return "Cette demande OAuth a expiré, a déjà été traitée ou n’est plus disponible. Relancez la connexion depuis ChatGPT.";
  }
  if (stage === "identity") return "La session ou l’identité du compte n’a pas pu être vérifiée.";
  return "La demande de consentement n’a pas passé les contrôles de sécurité. Relancez depuis ChatGPT.";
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
  if (!response.ok) {
    const data = await response.json().catch(() => null);
    throw Object.assign(new Error("AUTH_REQUEST_FAILED"),{
      http:response.status,
      code:data?.error_code,
      oauthNoLongerPending:data?.error_code==="validation_failed" &&
        ["authorization request cannot be processed","authorization request is no longer pending"].includes(data?.msg),
    });
  }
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
  const diagnostic = value => { element("diagnostic").textContent = value; };
  if (element("ui-version").dataset.version!==version) {
    diagnostic("BUILD_MISMATCH");
    status("Versions de l’interface et du script incompatibles. Rechargez la page.");
    return;
  }
  diagnostic("SCRIPT_READY");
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
      try { await auth("/logout?scope=local", "POST", active); return "LOGOUT_OK"; }
      catch { return "LOGOUT_FAILED"; }
    }
    return "LOGOUT_NOT_NEEDED";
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
    let stage = "password";
    try {
      diagnostic("PASSWORD_PENDING");
      body = {email: element("email").value.trim(), password: password.value};
      password.value = "";
      const signed = await auth("/token?grant_type=password", "POST", null, body);
      body = null;
      stage = "identity";
      token = signed?.access_token;
      if (typeof token !== "string") throw new Error("SESSION_MISSING");
      const user = await auth("/user", "GET", token);
      if (!user?.id || !user?.email_confirmed_at) throw new Error("USER_UNVERIFIED");
      if (revoke) {
        element("revoke").hidden = false;
        status("Vous pouvez retirer le consentement au client Cockpit DEV de ce compte.");
      } else {
        stage = "details";
        diagnostic("DETAILS_PENDING");
        const details = await auth(authorizationPath, "GET", token);
        if (isExistingConsent(details)) {
          stage = "grants";
          diagnostic("GRANTS_PENDING");
          const grants = await auth("/user/oauth/grants", "GET", token);
          const destination = existingConsentDestination(details, grants);
          form.hidden = true;
          diagnostic("AUTO_RETURN_READY / " + await clear());
          location.replace(destination);
          return;
        }
        const scopes = checkDetails(details, id, user.id);
        element("scopes").textContent = scopes.join(", ");
        element("decision").hidden = false;
        diagnostic("DETAILS_FULL_OK");
        status("Vérifiez les permissions avant de prendre une décision.");
      }
      form.hidden = true;
    } catch (error) {
      diagnostic(diagnosticCode(stage,error) + " / " + await clear());
      status(failureMessage(stage, error));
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
        diagnostic(action==="approve"?"APPROVE_PENDING":"DENY_PENDING");
        const result = await auth(authorizationPath + "/consent", "POST", token, {action});
        const destination = consentDestination(result,action);
        diagnostic("RETURN_READY / " + await clear());
        location.replace(destination);
      } catch (error) {
        diagnostic(diagnosticCode(action,error) + " / " + await clear());
        status(failureMessage(action, error));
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
