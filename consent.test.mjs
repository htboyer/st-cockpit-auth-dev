import {test} from "node:test";
import assert from "node:assert/strict";
import {safeCallback, checkDetails, isExistingConsent, existingConsentDestination,
  failureMessage, diagnosticCode, consentDestination, version} from "./consent.mjs";
import {readFileSync} from "node:fs";

const callback = "https://chatgpt.com/connector/oauth/v6egAfnSarch";
const previous = "https://chatgpt.com/connector_platform_oauth_redirect";
// GoTrue authorize.go: AuthorizationDetailsResponse and ConsentResponse.
// Identifiers, code, and user data below are fabricated; wire shapes are upstream.
const authorizationId = "6a4efda8-75ed-44ad-84ac-895670d7d872";
const subject = "b7179271-70ee-4ae1-bd1f-264f6fd704ed";
const approvedClient = {id:"d134a677-1a86-4233-a159-2b6eefc481b8",name:"Cockpit DEV"};
const details = {
  authorization_id:authorizationId, redirect_uri:callback, scope:"email openid",
  client:approvedClient, user:{id:subject,email:"fixture@example.invalid"},
};
const redirectOnly = {redirect_url:callback+"?code=fixture-code&state=fixture-state"};
// GoTrue handlers.go: UserOAuthGrantResponse array.
const grants = [{client:approvedClient,scopes:["openid","email"],granted_at:"2026-12-05T22:56:22Z"}];

test("exact callback preserves returned parameters", () => {
  assert.equal(safeCallback(callback + "?code=fixture&state=fixture"),
    callback + "?code=fixture&state=fixture");
});
test("blocks alternate origin, path, fragments and userinfo", () => {
  for (const url of [callback + "/next", callback + "#code", callback + "?code=x#fragment",
    previous, "https://chatgpt.com.evil.invalid/x",
    callback.replace("chatgpt.com", "name@chatgpt.com"),
    callback.replace("chatgpt.com", "chatgpt.com:443"),
    callback.replace("/oauth/", "/oauth/../oauth/"),
    callback.replace("v6egAfnSarch", "V6egAfnSarch"), "javascript:void(0)"]) {
    assert.throws(() => safeCallback(url));
  }
});
test("binds consent to request, client, verified user and fixed callback", () => {
  assert.deepEqual(checkDetails(details, authorizationId, subject), ["email", "openid"]);
  for (const change of [{authorization_id: "other"}, {client: {id: "other"}},
    {user: {id: "other"}}, {redirect_uri: "https://other.invalid"}, {redirect_uri: previous}, {redirect_url: callback}]) {
    assert.throws(() => checkDetails({...details, ...change, ...(change.redirect_url ? {client: null} : {})},
      authorizationId, subject));
  }
});
test("rejects broader scopes and redirect-only results without client binding", () => {
  for (const scope of ["openid data:write", "email", ""]) {
    assert.throws(() => checkDetails({...details, scope}, authorizationId, subject));
  }
  assert.throws(() => checkDetails(redirectOnly, authorizationId, subject));
});

test("HTTP 200 auto-approved response uses the exact callback and an active grant for this client",()=>{
  assert.equal(isExistingConsent(redirectOnly),true);
  assert.equal(isExistingConsent(details),false);
  assert.equal(existingConsentDestination(redirectOnly,grants),redirectOnly.redirect_url);
  for (const bad of [[],[{...grants[0],client:{id:subject}}],
    [{...grants[0],scopes:["openid","data:write"]}], [...grants,...grants]]) {
    assert.throws(()=>existingConsentDestination(redirectOnly,bad));
  }
  for (const bad of [{redirect_url:previous+"?code=a&state=b"}, {redirect_url:callback+"?code=a"},
    {redirect_url:callback+"?code=a&state=b&state=c"}, {...details,...redirectOnly}]) {
    assert.throws(()=>existingConsentDestination(bad,grants));
  }
});

test("distinguishes login, expired or consumed requests and consent rejects",()=>{
  assert.match(failureMessage("password",{code:"invalid_credentials",http:400}),/mot de passe incorrect/);
  assert.doesNotMatch(failureMessage("password",{http:429}),/incorrect/);
  assert.match(failureMessage("consent",{http:404,code:"oauth_authorization_not_found"}),/expiré/);
  assert.match(failureMessage("consent",{http:400,oauthNoLongerPending:true}),/déjà été traité/);
  assert.match(failureMessage("consent",new Error("UNEXPECTED_GRANT")),/contrôles de sécurité/);
});

test("accepts exactly the observed openid email offline_access request and its existing grant",()=>{
  const scope = "openid email offline_access";
  assert.deepEqual(checkDetails({...details, scope}, authorizationId, subject),
    ["openid", "email", "offline_access"]);
  assert.equal(existingConsentDestination(redirectOnly,[{...grants[0],scopes:scope.split(" ")}]),
    redirectOnly.redirect_url);
  assert.throws(()=>checkDetails({...details,scope:scope+" data:write"},authorizationId,subject));
});

test("HTML identifies the exact script version and uses a separate cache key",()=>{
  const html=readFileSync(new URL("./index.html",import.meta.url),"utf8");
  assert.ok(html.includes('data-version="'+version+'"'));
  assert.ok(html.includes('src="./consent.mjs?v='+version+'"'));
});

test("every authorization binding reports separate codes without including input values",()=>{
  for(const [key,label,replace] of [
    ["authorization_id","AUTHORIZATION_ID",v=>v],
    ["client","CLIENT_ID",v=>({id:v})],
    ["redirect_uri","REDIRECT_URI",v=>v],
    ["user","USER_ID",v=>({id:v})],
  ]) {
    for(const [val,suffix] of [[undefined,"ABSENT"],[42,"TYPE"],["sensitive-fixture","MISMATCH"]]) {
      const code="DETAILS_"+label+"_"+suffix;
      assert.throws(()=>checkDetails({...details,[key]:replace(val)},authorizationId,subject),
        e=>e.message===code&&diagnosticCode("details",e)===code);
    }
  }
  for(const [scope,code] of [[undefined,"DETAILS_SCOPE_ABSENT"],[[],"DETAILS_SCOPE_TYPE"],
    ["email","DETAILS_SCOPE_OPENID_MISSING"],["openid unsafe:write","DETAILS_SCOPE_DENIED"]]) {
    assert.throws(()=>checkDetails({...details,scope},authorizationId,subject),{message:code});
  }
  assert.equal(diagnosticCode("details",{http:404,message:"untrusted-private-data"}),"DETAILS_HTTP_404");
  assert.equal(diagnosticCode("details",new Error("untrusted-private-data")),"DETAILS_FAILED");
});

test("approval or denial must return the expected OAuth response with a single state",()=>{
  assert.equal(consentDestination(redirectOnly,"approve"),redirectOnly.redirect_url);
  const denial={redirect_url:callback+"?error=access_denied&state=fixture"};
  assert.equal(consentDestination(denial,"deny"),denial.redirect_url);
  assert.throws(()=>consentDestination(denial,"approve"),{message:"RETURN_ERROR"});
  assert.throws(()=>consentDestination({redirect_url:callback+"?code=a"},"approve"),{message:"RETURN_STATE"});
  assert.throws(()=>consentDestination({redirect_url:callback+"?state=a&code=b&code=c"},"approve"),
    {message:"RETURN_CODE"});
});
