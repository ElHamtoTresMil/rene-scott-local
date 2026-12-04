import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareSiwcAuthorization,validateSiwcCallback} from '../siwc/authorization.mjs';
const hostId='urn:uuid:5bf86cc8-2767-4e19-970d-709fad59ee14';
const make=(over={})=>prepareSiwcAuthorization({hostId,port:4288,now:1000,...over});
const returnUrl=(a,query={})=>{
 const url=new URL(a.redirectUri);url.searchParams.set('state',a.state);
 for(const [k,v] of Object.entries(query))url.searchParams.set(k,v);
 return url.toString();
};
test('initial request is official dynamic-agent authorization with fresh PKCE and identity-only default',()=>{
 const a=make(),b=make();
 const u=new URL(a.authorizationUrl);
 assert.equal(u.origin,'https://auth.openai.com');
 assert.equal(u.pathname,'/api/accounts/authorize');
 assert.equal(u.searchParams.get('client_id'),'dynamic_agent_client');
 assert.equal(u.searchParams.get('agent_name_hint'),'René Scott Local');
 assert.equal(u.searchParams.get('ext_agent_host_id'),hostId);
 assert.equal(u.searchParams.get('redirect_uri'),'http://127.0.0.1:4288/auth/callback');
 assert.equal(u.searchParams.get('resource'),'https://api.openai.com/v1');
 assert.equal(u.searchParams.get('scope'),'openid profile email');
 assert.equal(u.searchParams.get('code_challenge_method'),'S256');
 assert.equal(u.searchParams.get('code_challenge'),createHash('sha256').update(a.verifier).digest('base64url'));
 assert.notEqual(a.state,b.state);assert.notEqual(a.nonce,b.nonce);
 assert.notEqual(a.verifier,b.verifier);assert.equal(a.verifier.length,43);
});
test('plan-use scopes are opt-in; existing client reused without registration metadata',()=>{
 const a=make({planUsage:true,issuedClientId:'oaiapp_fixture_1'}),u=new URL(a.authorizationUrl);
 assert.equal(u.searchParams.get('client_id'),'oaiapp_fixture_1');
 assert.equal(u.searchParams.has('agent_name_hint'),false);
 assert.equal(u.searchParams.get('scope'),'openid profile email offline_access resource.invoke chatgpt.tokens.use.direct');
});
test('callback requires exact path, host, state, non-expired attempt and issued client ID',()=>{
 const a=make();
 const good=returnUrl(a,{code:'synthetic_code_123456',client_id:'oaiapp_fixture_1'});
 assert.deepEqual(validateSiwcCallback(a,good,{now:1010}),{
  status:'unverified-code',code:'synthetic_code_123456',clientId:'oaiapp_fixture_1',
  codeVerifier:a.verifier,redirectUri:a.redirectUri,resource:'https://api.openai.com/v1',expectedNonce:a.nonce,planUsage:false
 });
 assert.throws(()=>validateSiwcCallback(a,returnUrl(a,{code:'synthetic_code_123456',client_id:'dynamic_agent_client'}),{now:1010}),{code:'ISSUED_CLIENT_REQUIRED'});
 assert.throws(()=>validateSiwcCallback(a,good.replace('127.0.0.1','localhost'),{now:1010}),{code:'INVALID_CALLBACK_URI'});
 assert.throws(()=>validateSiwcCallback(a,good.replace('/auth/callback','/callback'),{now:1010}),{code:'INVALID_CALLBACK_URI'});
 assert.throws(()=>validateSiwcCallback(a,good.replace(a.state,'wrong'),{now:1010}),{code:'OAUTH_STATE_MISMATCH'});
 assert.throws(()=>validateSiwcCallback(a,good,{now:301001}),{code:'AUTH_ATTEMPT_EXPIRED'});
 assert.throws(()=>validateSiwcCallback(a,good+'&state='+a.state,{now:1010}),{code:'OAUTH_STATE_MISMATCH'});
});
test('returning-client binding remains exact and user denial is not an authorization',()=>{
 const a=make({issuedClientId:'oaiapp_fixture_1'});
 assert.equal(validateSiwcCallback(a,returnUrl(a,{error:'access_denied'}),{now:1010}).status,'denied');
 assert.equal(validateSiwcCallback(a,returnUrl(a,{code:'synthetic_code_123456'}),{now:1010}).clientId,'oaiapp_fixture_1');
 assert.throws(()=>validateSiwcCallback(a,returnUrl(a,{code:'synthetic_code_123456',client_id:'oaiapp_other_2'}),{now:1010}),{code:'CLIENT_BINDING_MISMATCH'});
});
test('invalid or unsafe host metadata and callback ports fail closed',()=>{
 assert.throws(()=>make({hostId:'user@example.com'}),{code:'HOST_ID_REQUIRED'});
 assert.throws(()=>make({port:80}),{code:'INVALID_CALLBACK_PORT'});
 assert.throws(()=>make({issuedClientId:'../../x'}),{code:'INVALID_ISSUED_CLIENT'});
});
