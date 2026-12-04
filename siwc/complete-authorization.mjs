// R4D: independent OpenID verification + optional code exchange, not integrated.
// No OpenAI DevKit dependency. All requests are restricted to fixed issuer URLs.
// NO browser login, persistence, refresh, inference, or activation by default.
import {createPublicKey, verify as verifySignature, timingSafeEqual} from 'node:crypto';

const ISSUER='https://auth.openai.com';
const TOKEN_ENDPOINT=ISSUER+'/api/accounts/oauth/token';
const JWKS_ENDPOINT=ISSUER+'/.well-known/jwks.json';
const RESOURCE='https://api.openai.com/v1';
const fail=code=>Object.assign(new Error(code),{code});
const b64=/^[A-Za-z0-9_-]+$/;
const clientIdPattern=/^[A-Za-z0-9_-]{5,180}$/;
const secureEqual=(a,b)=>{
  if(typeof a!=='string'||typeof b!=='string')return false;
  const ab=Buffer.from(a),bb=Buffer.from(b);
  return ab.length>0&&ab.length===bb.length&&timingSafeEqual(ab,bb);
};
function decodeB64(text){
  if(typeof text!=='string'||!b64.test(text)||text.length>65536)throw fail('INVALID_ID_TOKEN');
  const buffer=Buffer.from(text,'base64url');
  if(buffer.toString('base64url')!==text)throw fail('INVALID_ID_TOKEN');
  return buffer;
}
function parsePart(part){
  try{
    const value=JSON.parse(decodeB64(part).toString('utf8'));
    if(!value||typeof value!=='object'||Array.isArray(value))throw Error('object required');
    return value;
  }catch{throw fail('INVALID_ID_TOKEN');}
}

/** Verify a signed OpenAI ID token against a *trusted* JWKS document.
 * Never supply keys obtained from a JWT header or a user-provided URL.
 * No authentication state is established until this function returns.
 */
export function verifySiwcIdToken({idToken,jwks,clientId,nonce,expectedSubject=null,nowMs=Date.now()}={}){
  if(!clientIdPattern.test(clientId||'')||typeof nonce!=='string'||nonce.length<16||nonce.length>256)
    throw fail('INVALID_VERIFICATION_CONTEXT');
  if(!Number.isSafeInteger(nowMs)||nowMs<0)throw fail('INVALID_VERIFICATION_CONTEXT');
  if(typeof idToken!=='string'||idToken.length>65536)throw fail('INVALID_ID_TOKEN');
  const segments=idToken.split('.');
  if(segments.length!==3)throw fail('INVALID_ID_TOKEN');
  const [headerPart,bodyPart,sigPart]=segments;
  const header=parsePart(headerPart);
  if(header.alg!=='RS256'||typeof header.kid!=='string'||!header.kid||header.kid.length>256)
    throw fail('UNTRUSTED_ID_TOKEN_ALG');
  if(!jwks||!Array.isArray(jwks.keys)||jwks.keys.length>100)throw fail('INVALID_JWKS');
  const matches=jwks.keys.filter(key=>key&&key.kid===header.kid);
  if(matches.length!==1)throw fail('ID_TOKEN_KEY_NOT_FOUND');
  const key=matches[0];
  if(key.kty!=='RSA'||(key.alg&&key.alg!=='RS256')||(key.use&&key.use!=='sig')||
    (key.key_ops&&(!Array.isArray(key.key_ops)||!key.key_ops.includes('verify')))||
    typeof key.n!=='string'||typeof key.e!=='string'||key.d)
    throw fail('INVALID_JWKS_KEY');
  let publicKey;
  try{
    publicKey=createPublicKey({key:{kty:'RSA',n:key.n,e:key.e},format:'jwk'});
    if((publicKey.asymmetricKeyDetails?.modulusLength||0)<2048)throw Error('weak RSA key');
  }catch{throw fail('INVALID_JWKS_KEY');}
  const valid=verifySignature('RSA-SHA256',Buffer.from(headerPart+'.'+bodyPart),publicKey,decodeB64(sigPart));
  if(!valid)throw fail('INVALID_ID_TOKEN_SIGNATURE');
  const claims=parsePart(bodyPart);
  const sec=nowMs/1000;
  if(claims.iss!==ISSUER||claims.aud!==clientId||
    typeof claims.sub!=='string'||!claims.sub.trim()||claims.sub.length>512||
    !Number.isInteger(claims.exp)||!Number.isInteger(claims.iat)||
    claims.exp<=sec-5||claims.iat>sec+5||claims.iat>claims.exp||
    (claims.nbf!==undefined&&(!Number.isInteger(claims.nbf)||claims.nbf>sec+5))||
    (claims.sid!==undefined&&(typeof claims.sid!=='string'||!claims.sid.trim()))||
    !secureEqual(claims.nonce,nonce))throw fail('INVALID_ID_TOKEN_CLAIMS');
  if(expectedSubject!==null&&!secureEqual(claims.sub,expectedSubject))
    throw fail('CHATGPT_ACCOUNT_MISMATCH');
  return Object.freeze({issuer:ISSUER,clientId,subject:claims.sub,
    email:typeof claims.email==='string'&&claims.email.length<=320?claims.email:null,
    expiresAt:claims.exp*1000});
}

async function readBoundedJson(response,limit){
  if(!response?.ok)throw fail('SIWC_ENDPOINT_REJECTED');
  if(!response.body||typeof response.body.getReader!=='function')throw fail('SIWC_INVALID_RESPONSE');
  const reader=response.body.getReader();
  let size=0;
  const buffers=[];
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.byteLength;
      if(size>limit)throw fail('SIWC_RESPONSE_TOO_LARGE');
      buffers.push(Buffer.from(value));
    }
  }finally{
    try{await reader.cancel();}catch{}
    reader.releaseLock();
  }
  try{return JSON.parse(Buffer.concat(buffers).toString('utf8'))}
  catch{throw fail('SIWC_INVALID_RESPONSE')}
}

/** Optional code exchange for an already-validated callback from an active local user.
 * Defaults to OFF. The caller must implement replay-safe one-time consumption,
 * own user/session validation, and a local protected vault separately.
 */
export async function finalizeSiwcCode({pending,fetcher,enabled=false,eligibilityApproved=false,
  sessionIsCurrent=()=>false,consumeAttempt=()=>false,
  expectedSubject=null,nowMs=Date.now()}={}){
  if(!enabled||!eligibilityApproved)throw fail('SIWC_DISABLED');
  if(typeof fetcher!=='function')throw fail('FETCHER_REQUIRED');
  if(!pending||pending.status!=='unverified-code'||!clientIdPattern.test(pending.clientId||'')||
    typeof pending.code!=='string'||pending.code.length<8||pending.code.length>8192||
    typeof pending.codeVerifier!=='string'||!/^[A-Za-z0-9_-]{43,128}$/.test(pending.codeVerifier)||
    typeof pending.expectedNonce!=='string'||pending.expectedNonce.length<16||
    pending.resource!==RESOURCE||!/^http:\/\/127\.0\.0\.1:\d{4,5}\/auth\/callback$/.test(pending.redirectUri||''))
    throw fail('INVALID_PENDING_CODE');
  if(!sessionIsCurrent())throw fail('SESSION_REQUIRED');
  if(!consumeAttempt())throw fail('OAUTH_ATTEMPT_REPLAY');
  const fields=new URLSearchParams({grant_type:'authorization_code',client_id:pending.clientId,
    code:pending.code,code_verifier:pending.codeVerifier,
    redirect_uri:pending.redirectUri,resource:RESOURCE});
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),5000);
  try{
    const opts={redirect:'error',signal:controller.signal};
    const resp=await fetcher(TOKEN_ENDPOINT,{method:'POST',...opts,
      headers:{'content-type':'application/x-www-form-urlencoded','accept':'application/json'},
      body:fields.toString()});
    const token=await readBoundedJson(resp,65536);
    if(!sessionIsCurrent())throw fail('SESSION_REVOKED');
    if(!token||typeof token.access_token!=='string'||!token.access_token||
      typeof token.id_token!=='string'||!token.id_token||token.token_type!=='Bearer'||
      typeof token.scope!=='string'||!Number.isInteger(token.expires_in)||
      token.expires_in<1||token.expires_in>86400)
      throw fail('SIWC_INVALID_TOKEN_RESPONSE');
    const jwksResp=await fetcher(JWKS_ENDPOINT,{method:'GET',...opts,
      headers:{accept:'application/json'}});
    const jwks=await readBoundedJson(jwksResp,262144);
    if(!sessionIsCurrent())throw fail('SESSION_REVOKED');
    const identity=verifySiwcIdToken({idToken:token.id_token,jwks,clientId:pending.clientId,
      nonce:pending.expectedNonce,expectedSubject,nowMs});
    const scopes=[...new Set(token.scope.split(/\s+/).filter(Boolean))];
    if(!scopes.includes('openid'))throw fail('SIWC_IDENTITY_SCOPE_MISSING');
    const planAuthorized=pending.planUsage===true&&scopes.includes('chatgpt.tokens.use.direct')&&scopes.includes('resource.invoke');
    // Raw token data stays inside this ephemeral in-process result. The caller must
    // implement per-account OS-protected storage and NEVER log/serialize to UI.
    if(!sessionIsCurrent())throw fail('SESSION_REVOKED');
    return Object.freeze({status:'verified',identity,scopes:Object.freeze(scopes),planAuthorized,
      grant:Object.freeze({accessToken:token.access_token,refreshToken:token.refresh_token||null,
        idToken:token.id_token,expiresAt:nowMs+token.expires_in*1000})});
  }finally{clearTimeout(timer)}
}
