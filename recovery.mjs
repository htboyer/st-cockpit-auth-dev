import {publishableKey} from "./auth-config.mjs";

const authOrigin = "https://dltbmcgnzjmyxcmnublu.supabase.co";
export const recoveryUrl = "https://htboyer.github.io/st-cockpit-auth-dev/recovery.html";
const storageKey = "st-cockpit-dev:recovery-pkce";
const lifetime = 15 * 60 * 1000;
const encoder = new TextEncoder();
const emailKey = value => value.trim().toLowerCase();
const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const hash = async text => b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));

export function readRecoveryCode(href) {
  const url = new URL(href);
  if (url.origin + url.pathname !== recoveryUrl || url.hash || url.username || url.password) throw Error("BAD_RETURN");
  if (["access_token","refresh_token","token_hash","error","error_code","error_description"]
    .some(key=>url.searchParams.has(key))) throw Error("BAD_RETURN");
  const codes = url.searchParams.getAll("code");
  if (!codes.length) return null;
  if (codes.length !== 1 || !/^[A-Za-z0-9_-]{1,256}$/.test(codes[0])) throw Error("BAD_RETURN");
  return codes[0];
}

export function recoveryFlow({storage, call, now=Date.now}) {
  let session = null;
  const close = async () => {
    const active = session;
    session = null;
    if (active) {
      try { await call("/logout?scope=local","POST",active.token); } catch { /* No tokens or provider messages reported. */ }
    }
  };
  return {
    async request(email) {
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const pending = {verifier,emailHash:await hash(emailKey(email)),created:now()};
      storage.setItem(storageKey,JSON.stringify(pending));
      try {
        await call("/recover?redirect_to="+encodeURIComponent(recoveryUrl),"POST",null,{
          email:email.trim(),code_challenge:await hash(verifier),code_challenge_method:"s256",
        });
      } catch {
        if (storage.getItem(storageKey) === JSON.stringify(pending)) storage.removeItem(storageKey);
        throw Error("REQUEST_FAILED");
      }
    },
    async exchange(code) {
      const raw = storage.getItem(storageKey);
      storage.removeItem(storageKey);
      const pending = raw ? JSON.parse(raw) : null;
      if (!/^[A-Za-z0-9_-]{1,256}$/.test(code??"") || !pending
          || !/^[A-Za-z0-9_-]{43}$/.test(pending.verifier??"")
          || !/^[A-Za-z0-9_-]{43}$/.test(pending.emailHash??"")
          || !Number.isSafeInteger(pending.created) || now() < pending.created
          || now()-pending.created > lifetime) throw Error("RECOVERY_EXPIRED_OR_OTHER_BROWSER");
      const exchanged = await call("/token?grant_type=pkce","POST",null,{
        auth_code:code,code_verifier:pending.verifier,
      });
      const token = exchanged?.access_token;
      if (typeof token !== "string" || !token) throw Error("NO_SESSION");
      session = {token};
      try {
        const user = await call("/user","GET",token);
        if (!user?.id || user.id!==exchanged?.user?.id || !user.email_confirmed_at
            || typeof user.email!=="string" || await hash(emailKey(user.email))!==pending.emailHash) {
          throw Error("ACCOUNT_MISMATCH");
        }
        session.subject = user.id;
        session.deadline = now()+lifetime;
      } catch (error) {
        await close();
        throw error;
      }
    },
    async update(password,confirm) {
      if (!session?.subject || now()>=session.deadline) {
        await close();
        throw Error("SESSION_EXPIRED");
      }
      if (password!==confirm || password.length<12) throw Error("PASSWORD_RULE");
      const saved = await call("/user","PUT",session.token,{password});
      if (saved?.id!==session.subject) {
        await close();
        throw Error("ACCOUNT_MISMATCH");
      }
      await close();
    },
  };
}

async function auth(path,method,session,body) {
  const response = await fetch(authOrigin+"/auth/v1"+path,{
    method,redirect:"error",cache:"no-store",credentials:"omit",
    headers:{apikey:publishableKey,...(session?{Authorization:"Bearer "+session}:{}),
      ...(body?{"Content-Type":"application/json"}:{})},
    ...(body?{body:JSON.stringify(body)}:{}),
  });
  if (!response.ok) throw Error("AUTH_REQUEST_FAILED");
  if (method==="POST" && path.startsWith("/logout")) return null;
  return response.status===204?null:response.json();
}

async function setup() {
  const el=id=>document.getElementById(id);
  const status=text=>{el("recovery-status").textContent=text;};
  const incoming=window.location.href;
  if (window.location.search || window.location.hash) history.replaceState(null,"",window.location.pathname);
  if (!/^sb_publishable_[A-Za-z0-9_-]+$/.test(publishableKey)) {
    status("Récupération DEV indisponible.");
    return;
  }
  const flow=recoveryFlow({storage:{getItem:k=>localStorage.getItem(k),
    setItem:(k,v)=>localStorage.setItem(k,v),removeItem:k=>localStorage.removeItem(k)},call:auth});
  const request=el("request-reset"), update=el("complete-reset");
  const bind=(form,callback)=>form.addEventListener("submit",async event=>{
    event.preventDefault();
    const button=form.querySelector("button");
    if(button.disabled) return;
    button.disabled=true;
    try { await callback(); } finally { button.disabled=false; }
  });
  bind(request, async ()=>{
    try {
      await flow.request(el("recovery-email").value);
      request.reset();
      status("Si le compte est éligible, un lien sera envoyé. Ouvrez le dernier lien reçu dans ce même navigateur et ce même profil.");
    } catch { status("Impossible de demander le lien. Réessayez dans quelques minutes."); }
  });
  bind(update,async ()=>{
    const password=el("new-password").value, confirmation=el("confirm-password").value;
    update.reset();
    try {
      await flow.update(password,confirmation);
      update.hidden=true;
      status("Mot de passe modifié. Relancez la connexion au plugin depuis ChatGPT.");
    } catch(error) {
      if(error.message==="SESSION_EXPIRED"||error.message==="ACCOUNT_MISMATCH") {
        update.hidden=true;
        request.hidden=false;
        status("Session de récupération non valide. Demandez un nouveau lien.");
      } else {
        status("Le mot de passe n’a pas pu être confirmé. Vérifiez la saisie et les règles de sécurité, ou demandez un nouveau lien.");
      }
    }
  });
  try {
    const code=readRecoveryCode(incoming);
    if (code) {
      await flow.exchange(code);
      update.hidden=false;
      status("Choisissez et confirmez votre nouveau mot de passe.");
    } else {
      request.hidden=false;
      status("Demandez un nouveau lien de récupération pour votre compte Cockpit DEV.");
    }
  } catch {
    request.hidden=false;
    status("Lien invalide, expiré ou ouvert dans un autre navigateur. Demandez un nouveau lien ici.");
  }
}

if (typeof document!=="undefined") void setup();
