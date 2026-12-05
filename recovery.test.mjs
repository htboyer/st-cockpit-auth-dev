import {test} from "node:test";
import assert from "node:assert/strict";
import {readRecoveryCode,recoveryFlow,recoveryUrl} from "./recovery.mjs";

const user={id:"fixture-existing-account",email:"account@example.invalid",email_confirmed_at:"2026-01-01"};
function fixture({live=user}={}) {
  const data=new Map(), calls=[];
  let time=100;
  const flow=recoveryFlow({
    storage:{getItem:k=>data.get(k),setItem:(k,v)=>data.set(k,v),removeItem:k=>data.delete(k)},
    now:()=>time,
    call:async (...args)=>{
      calls.push(args);
      if(args[0].startsWith("/token?")) return {access_token:"fixture-access",user};
      if(args[0]==="/user") return args[1]==="GET"?live:user;
      return null;
    },
  });
  return {flow,calls,data,expire:()=>{time+=16*60*1000;}};
}

test("exact recovery URL only; reject fragments, injected tokens, errors and duplicate codes",()=>{
  assert.equal(readRecoveryCode(recoveryUrl),null);
  assert.equal(readRecoveryCode(recoveryUrl+"?code=fixture-code"),"fixture-code");
  for(const url of [recoveryUrl+"?code=a&code=b",recoveryUrl+"#access_token=demo",
    recoveryUrl+"?refresh_token=demo",recoveryUrl+"?error=denied",
    recoveryUrl.replace("recovery.html",""),recoveryUrl+"?code=%2Fpath"]) {
    assert.throws(()=>readRecoveryCode(url));
  }
});
test("PKCE request, single-use verifier, existing user only, password-only update and local sign-out",async ()=>{
  const {flow,calls,data}=fixture();
  await flow.request(user.email);
  assert.deepEqual(calls.map(x=>x[1]),["POST"]);
  assert.equal(new URL("https://example.invalid"+calls[0][0]).searchParams.get("redirect_to"),recoveryUrl);
  assert.match(calls[0][3].code_challenge,/^[\w-]{43}$/);
  assert.equal(calls[0][3].code_challenge_method,"s256");
  assert.ok(!JSON.stringify([...data]).includes(user.email));
  await flow.exchange("fixture-code");
  assert.equal(data.size,0);
  assert.equal(calls[1][3].auth_code,"fixture-code");
  assert.match(calls[1][3].code_verifier,/^[\w-]{43}$/);
  await assert.rejects(flow.exchange("fixture-code"),/RECOVERY_EXPIRED_OR_OTHER_BROWSER/);
  await assert.rejects(flow.update("synthetic-phrase","different"),/PASSWORD_RULE/);
  await flow.update("synthetic-phrase","synthetic-phrase");
  assert.deepEqual(calls.slice(2),[["/user","GET","fixture-access"],
    ["/user","PUT","fixture-access",{password:"synthetic-phrase"}],
    ["/logout?scope=local","POST","fixture-access"]]);
  await assert.rejects(flow.update("synthetic-phrase","synthetic-phrase"),/SESSION_EXPIRED/);
});
test("missing and expired verifier fail before exchange",async ()=>{
  const {flow,calls,expire}=fixture();
  await assert.rejects(flow.exchange("fixture-code"),/RECOVERY_EXPIRED_OR_OTHER_BROWSER/);
  await flow.request(user.email);
  expire();
  await assert.rejects(flow.exchange("fixture-code"),/RECOVERY_EXPIRED_OR_OTHER_BROWSER/);
  assert.equal(calls.length,1);
});
test("different account cannot update, and the recovered session is closed",async ()=>{
  const {flow,calls}=fixture({live:{...user,id:"another-account"}});
  await flow.request(user.email);
  await assert.rejects(flow.exchange("fixture-code"),/ACCOUNT_MISMATCH/);
  await assert.rejects(flow.update("synthetic-phrase","synthetic-phrase"),/SESSION_EXPIRED/);
  assert.equal(calls.some(x=>x[1]==="PUT"),false);
  assert.equal(calls.at(-1)[0],"/logout?scope=local");
});
