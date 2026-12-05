import {test} from "node:test";
import assert from "node:assert/strict";
import {safeCallback, checkDetails} from "./consent.mjs";

const callback = "https://chatgpt.com/connector_platform_oauth_redirect";
const details = {
  authorization_id: "fixture-request", redirect_uri: callback, scope: "openid email",
  client: {id: "d134a677-1a86-4233-a159-2b6eefc481b8"}, user: {id: "fixture-user"},
};

test("exact callback preserves returned parameters", () => {
  assert.equal(safeCallback(callback + "?code=fixture&state=fixture"),
    callback + "?code=fixture&state=fixture");
});
test("blocks alternate origin, path, fragments and userinfo", () => {
  for (const url of [callback + "/next", callback + "#code", "https://chatgpt.com.evil.invalid/x",
    "https://name@chatgpt.com/connector_platform_oauth_redirect", "javascript:void(0)"]) {
    assert.throws(() => safeCallback(url));
  }
});
test("binds consent to request, client, verified user and fixed callback", () => {
  assert.deepEqual(checkDetails(details, "fixture-request", "fixture-user"), ["openid", "email"]);
  for (const change of [{authorization_id: "other"}, {client: {id: "other"}},
    {user: {id: "other"}}, {redirect_uri: "https://other.invalid"}, {redirect_url: callback}]) {
    assert.throws(() => checkDetails({...details, ...change, ...(change.redirect_url ? {client: null} : {})},
      "fixture-request", "fixture-user"));
  }
});
test("rejects broader scopes and redirect-only results without client binding", () => {
  for (const scope of ["openid data:write", "email", ""]) {
    assert.throws(() => checkDetails({...details, scope}, "fixture-request", "fixture-user"));
  }
  assert.throws(() => checkDetails({redirect_url: callback}, "fixture-request", "fixture-user"));
});
