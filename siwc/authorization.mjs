// René Scott Local / R4D: independent OAuth request-and-callback primitives.
// NO network, browser launch, tokens, ID-token verification, or credential storage.
// A callback code is NOT proof of identity or permission. The token exchange,
// OpenAI JWKS verification and local vault are separate, still-unimplemented gates.
// Deliberately not copied from or dependent on OpenAI's Noncommercial DevKit.
import {createHash, randomBytes, timingSafeEqual} from 'node:crypto';

const AUTH_ENDPOINT='https://auth.openai.com/api/accounts/authorize';
const RESOURCE='https://api.openai.com/v1';
const IDENTITY_SCOPES=['openid','profile','email'];
const PLAN_SCOPES=['offline_access','resource.invoke','chatgpt.tokens.use.direct'];
const MAX_CALLBACK_AGE_MS=5*60*1000;
const idPattern=/^[a-zA-Z0-9_-]{5,180}$/;
const hostPattern=/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const fail=code=>Object.assign(new Error(code),{code});
const secureMatch=(a,b)=>{
  if(typeof a!=='string'||typeof b!=='string')return false;
  const aa=Buffer.from(a),bb=Buffer.from(b);
  return aa.length===bb.length&&aa.length>0&&timingSafeEqual(aa,bb);
};
const one=(params,name)=>params.getAll(name).length===1;

export function prepareSiwcAuthorization({hostId,port,planUsage=false,issuedClientId=null,
  agentName='René Scott Local',now=Date.now()}={}){
  if(!hostPattern.test(hostId||''))throw fail('HOST_ID_REQUIRED');
  if(!Number.isInteger(port)||port<1024||port>65535)throw fail('INVALID_CALLBACK_PORT');
  if(typeof planUsage!=='boolean')throw fail('INVALID_CONSENT_MODE');
  if(issuedClientId!==null&&!idPattern.test(issuedClientId))throw fail('INVALID_ISSUED_CLIENT');
  if(typeof agentName!=='string'||agentName.length<3||agentName.length>100)throw fail('INVALID_APP_NAME');
  if(!Number.isSafeInteger(now)||now<0)throw fail('INVALID_CLOCK');

  const redirectUri=`http://127.0.0.1:${port}/auth/callback`;
  const state=randomBytes(32).toString('base64url');
  const nonce=randomBytes(32).toString('base64url');
  const verifier=randomBytes(32).toString('base64url');
  const challenge=createHash('sha256').update(verifier).digest('base64url');
  const params=new URLSearchParams({
    client_id:issuedClientId||'dynamic_agent_client',
    ext_agent_host_id:hostId,
    response_type:'code',redirect_uri:redirectUri,
    scope:[...IDENTITY_SCOPES,...(planUsage?PLAN_SCOPES:[])].join(' '),
    resource:RESOURCE,state,nonce,code_challenge_method:'S256',code_challenge:challenge
  });
  if(!issuedClientId)params.set('agent_name_hint',agentName);
  const authorizationUrl=AUTH_ENDPOINT+'?'+params.toString();
  return Object.freeze({authorizationUrl,redirectUri,state,nonce,verifier,
    issuedClientId,hostId,startedAt:now,planUsage});
}

export function validateSiwcCallback(attempt,callbackUrl,{now=Date.now()}={}){
  if(!attempt||typeof attempt!=='object'||!Number.isSafeInteger(attempt.startedAt))throw fail('ATTEMPT_REQUIRED');
  if(!Number.isSafeInteger(now)||now<attempt.startedAt||now-attempt.startedAt>MAX_CALLBACK_AGE_MS)
    throw fail('AUTH_ATTEMPT_EXPIRED');
  let url;
  try{url=new URL(callbackUrl);}catch{throw fail('INVALID_CALLBACK_URI');}
  let expected;
  try{expected=new URL(attempt.redirectUri);}catch{throw fail('ATTEMPT_REQUIRED');}
  if(url.origin!==expected.origin||url.pathname!==expected.pathname||url.hash||url.username||url.password)
    throw fail('INVALID_CALLBACK_URI');
  if(!one(url.searchParams,'state')||!secureMatch(url.searchParams.get('state'),attempt.state))
    throw fail('OAUTH_STATE_MISMATCH');
  if(url.searchParams.has('error')){
    if(!one(url.searchParams,'error')||url.searchParams.has('code'))throw fail('INVALID_OAUTH_RESPONSE');
    return Object.freeze({status:'denied',reason:'USER_OR_PROVIDER_DENIED'});
  }
  if(!one(url.searchParams,'code')||url.searchParams.get('code')?.length<8||
    url.searchParams.get('code').length>8192)throw fail('INVALID_OAUTH_RESPONSE');
  if(url.searchParams.has('client_id')&&!one(url.searchParams,'client_id'))
    throw fail('INVALID_OAUTH_RESPONSE');
  const callbackClient=url.searchParams.get('client_id');
  let clientId;
  if(attempt.issuedClientId){
    if(callbackClient&&callbackClient!==attempt.issuedClientId)throw fail('CLIENT_BINDING_MISMATCH');
    clientId=attempt.issuedClientId;
  }else{
    if(!callbackClient||callbackClient==='dynamic_agent_client'||!idPattern.test(callbackClient))
      throw fail('ISSUED_CLIENT_REQUIRED');
    clientId=callbackClient;
  }
  // Do not treat this as authenticated; exchange code and validate ID token
  // signature, issuer, audience, nonce and scopes before storing a grant.
  return Object.freeze({status:'unverified-code',code:url.searchParams.get('code'),
    clientId,codeVerifier:attempt.verifier,redirectUri:attempt.redirectUri,
    resource:RESOURCE,expectedNonce:attempt.nonce,planUsage:attempt.planUsage===true});
}
