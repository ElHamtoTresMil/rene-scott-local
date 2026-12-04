import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {verifySiwcIdToken,finalizeSiwcCode} from '../siwc/complete-authorization.mjs';

const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const jwk=publicKey.export({format:'jwk'});
const clientId='oaiapp_fixture_2026';
const nonce='nonce_123456789012345678901234567890123456';
const nowMs=Date.UTC(2026,11,4,19);
const now=Math.floor(nowMs/1000);
const keys={keys:[{...jwk,kid:'synthetic-key-1',use:'sig',alg:'RS256'}]};
const enc=(data)=>Buffer.from(JSON.stringify(data)).toString('base64url');
function jwt(claims={},header={}){
 const h=enc({typ:'JWT',alg:'RS256',kid:'synthetic-key-1',...header});
 const p=enc({iss:'https://auth.openai.com',aud:clientId,sub:'user-a',nonce,iat:now-2,exp:now+3600,...claims});
 return h+'.'+p+'.'+sign('RSA-SHA256',Buffer.from(h+'.'+p),privateKey).toString('base64url');
}
const base={idToken:jwt(),jwks:keys,clientId,nonce,nowMs};
const pending={status:'unverified-code',code:'fixture_authorization_code_1234',clientId,
 codeVerifier:'x'.repeat(43),redirectUri:'http://127.0.0.1:4288/auth/callback',
 resource:'https://api.openai.com/v1',expectedNonce:nonce};
function mock({idToken=jwt(),scope='openid profile email',responseCode=200,jwks=keys}={}){
 const calls=[];
 const fetcher=async(url,opts)=>{
  calls.push({url,opts});
  if(url.endsWith('/oauth/token'))return Response.json({access_token:'SYNTHETIC_ACCESS',
   refresh_token:'SYNTHETIC_REFRESH',id_token:idToken,token_type:'Bearer',expires_in:3600,scope},
   {status:responseCode});
  if(url.endsWith('/jwks.json'))return Response.json(jwks);
  throw Error('ANY_OTHER_ENDPOINT_FORBIDDEN');
 };
 let active=true,used=false;
 return {calls,fetcher,close:()=>active=false,consumeAttempt:()=>{if(used)return false;used=true;return true;},
 sessionIsCurrent:()=>active};
}
const finalize=(f,extra={})=>finalizeSiwcCode({pending,fetcher:f.fetcher,
 enabled:true,eligibilityApproved:true,sessionIsCurrent:f.sessionIsCurrent,
 consumeAttempt:f.consumeAttempt,nowMs,...extra});

test('real RSA signature and claims verify only against pinned issuer key and nonce',()=>{
 assert.deepEqual(verifySiwcIdToken(base),{issuer:'https://auth.openai.com',
  clientId,subject:'user-a',email:null,expiresAt:(now+3600)*1000});
 for(const [value,code] of [
  [{...base,idToken:jwt({iss:'https://evil.invalid'})},'INVALID_ID_TOKEN_CLAIMS'],
  [{...base,idToken:jwt({aud:'different_client'})},'INVALID_ID_TOKEN_CLAIMS'],
  [{...base,idToken:jwt({nonce:'wrong_nonce'})},'INVALID_ID_TOKEN_CLAIMS'],
  [{...base,idToken:jwt({exp:now-10})},'INVALID_ID_TOKEN_CLAIMS'],
  [{...base,idToken:jwt({iat:now+30})},'INVALID_ID_TOKEN_CLAIMS'],
  [{...base,expectedSubject:'user-b'},'CHATGPT_ACCOUNT_MISMATCH'],
  [{...base,jwks:{keys:[]}},'ID_TOKEN_KEY_NOT_FOUND'],
  [{...base,jwks:{keys:[...keys.keys,...keys.keys]}},'ID_TOKEN_KEY_NOT_FOUND'],
  [{...base,idToken:jwt({}, {alg:'none'})},'UNTRUSTED_ID_TOKEN_ALG']
 ])assert.throws(()=>verifySiwcIdToken(value),{code});
});

test('tampering payload, signature, or JWKS key cannot authenticate',()=>{
 const parts=base.idToken.split('.');
 const changed=[parts[0],enc({iss:'https://auth.openai.com',aud:clientId,sub:'user-b',nonce,iat:now,exp:now+3600}),parts[2]].join('.');
 assert.throws(()=>verifySiwcIdToken({...base,idToken:changed}),{code:'INVALID_ID_TOKEN_SIGNATURE'});
 const swapped=[...parts.slice(0,2),'f'+parts[2].slice(1)].join('.');
 assert.throws(()=>verifySiwcIdToken({...base,idToken:swapped}),{code:'INVALID_ID_TOKEN_SIGNATURE'});
 assert.throws(()=>verifySiwcIdToken({...base,jwks:{keys:[{...keys.keys[0],n:'not-valid'}]}}),{code:'INVALID_JWKS_KEY'});
});

test('exchange stays OFF without explicit dual authorization and sends no HTTP',async()=>{
 const f=mock();
 await assert.rejects(finalizeSiwcCode({pending,fetcher:f.fetcher,sessionIsCurrent:()=>true,
 consumeAttempt:f.consumeAttempt,nowMs}),{code:'SIWC_DISABLED'});
 await assert.rejects(finalizeSiwcCode({pending,fetcher:f.fetcher,enabled:true,
 sessionIsCurrent:()=>true,consumeAttempt:f.consumeAttempt,nowMs}),{code:'SIWC_DISABLED'});
 assert.equal(f.calls.length,0);
});

test('identity-only callback can be verified without granting plan usage',async()=>{
 const f=mock();
 const result=await finalize(f);
 assert.equal(result.status,'verified');
 assert.equal(result.identity.subject,'user-a');
 assert.equal(result.planAuthorized,false);
 assert.deepEqual(result.scopes,['openid','profile','email']);
 assert.equal(result.grant.accessToken,'SYNTHETIC_ACCESS');
 assert.equal(f.calls.length,2);
 assert.deepEqual(f.calls.map(x=>x.url),[
  'https://auth.openai.com/api/accounts/oauth/token',
  'https://auth.openai.com/.well-known/jwks.json']);
 const fields=new URLSearchParams(f.calls[0].opts.body);
 assert.deepEqual(Object.fromEntries(fields),{
  grant_type:'authorization_code',client_id:clientId,code:pending.code,code_verifier:pending.codeVerifier,
  redirect_uri:pending.redirectUri,resource:pending.resource});
 assert.equal(f.calls[0].opts.redirect,'error');
 await assert.rejects(finalize(f),{code:'OAUTH_ATTEMPT_REPLAY'});
 assert.equal(f.calls.length,2);
});

test('plan consent must be actually granted; scope enables per-user plan only when returned',async()=>{
 const f=mock({scope:'openid profile email offline_access resource.invoke chatgpt.tokens.use.direct'});
 assert.equal((await finalize(f,{pending:{...pending,planUsage:true}})).planAuthorized,true);
 const g=mock({scope:'openid profile email chatgpt.tokens.use.direct'});
 assert.equal((await finalize(g,{pending:{...pending,planUsage:true}})).planAuthorized,false);
});

test('subject switch, revoked session, invalid JWT and rejected endpoint never create a verified grant',async()=>{
 const wrong=mock({idToken:jwt({sub:'user-b'})});
 await assert.rejects(finalize(wrong,{expectedSubject:'user-a'}),{code:'CHATGPT_ACCOUNT_MISMATCH'});
 const invalid=mock({idToken:'not.a.jwt'});
 await assert.rejects(finalize(invalid),{code:'INVALID_ID_TOKEN'});
 const rejected=mock({responseCode:403});
 await assert.rejects(finalize(rejected),{code:'SIWC_ENDPOINT_REJECTED'});
 const revoked=mock();revoked.close();
 await assert.rejects(finalize(revoked),{code:'SESSION_REQUIRED'});
 assert.equal(revoked.calls.length,0);
});

test('even a granted plan scope is denied when local user did not opt in',async()=>{
 const f=mock({scope:'openid profile email offline_access resource.invoke chatgpt.tokens.use.direct'});
 const result=await finalize(f,{pending:{...pending,planUsage:false}});
 assert.equal(result.status,'verified');
 assert.equal(result.planAuthorized,false);
});

test('logging out after starting token exchange invalidates the result',async()=>{
 const f=mock();
 const original=f.fetcher;
 f.fetcher=async(url,opts)=>{
  if(url.endsWith('/oauth/token'))f.close();
  return original(url,opts);
 };
 await assert.rejects(finalize(f),{code:'SESSION_REVOKED'});
 assert.equal(f.calls.length,1);
});
