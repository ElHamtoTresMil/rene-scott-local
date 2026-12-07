// Isolated server-side credential vault. Never expose these methods through HTTP.
// Trusted callers must supply a server-owned session validator and verified SIWC result.
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {isAbsolute} from 'node:path';
const fail=code=>Object.assign(new Error(code),{code});
const accountPattern=/^[A-Za-z0-9_-]{16,128}$/;
const opaque=(v,max)=>typeof v==='string'&&v.length>0&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v);
const keyFor=id=>createHash('sha256').update('rene-scott-local:siwc:v1\0'+id).digest('hex');
const issuer='https://auth.openai.com';
const maxBytes=65536;
function validateRecord(record){
 if(!record||record.version!==1||record.issuer!==issuer||!opaque(record.subject,512)||
  !opaque(record.clientId,180)||!opaque(record.accessToken,16384)||
  !(record.refreshToken===null||opaque(record.refreshToken,16384))||
  !Number.isSafeInteger(record.expiresAt)||record.expiresAt<=0||
  typeof record.planAuthorized!=='boolean')throw fail('INVALID_VAULT_RECORD');
 return Object.freeze({version:1,issuer,subject:record.subject,clientId:record.clientId,
  accessToken:record.accessToken,refreshToken:record.refreshToken,
  expiresAt:record.expiresAt,planAuthorized:record.planAuthorized});
}
export function createAccountVault({backend,sessionIsCurrent,enabled=false,clock=Date.now}={}){
 if(enabled!==true)throw fail('VAULT_DISABLED');
 if(!backend||!['read','write','remove'].every(m=>typeof backend[m]==='function')||
  typeof sessionIsCurrent!=='function'||typeof clock!=='function')throw fail('INVALID_VAULT_CONFIG');
 // One queue per instance. The owning server must be the sole writer to this namespace.
 const queues=new Map();
 function run(session,task){
  if(!session||!accountPattern.test(session.accountId||'')||!opaque(session.sessionId,256))
   return Promise.reject(fail('SESSION_REQUIRED'));
  const context=Object.freeze({accountId:session.accountId,sessionId:session.sessionId});
  const key=keyFor(context.accountId);
  const check=()=>{if(sessionIsCurrent(context)!==true)throw fail('SESSION_REQUIRED');};
  const prior=queues.get(key)||Promise.resolve();
  const next=prior.catch(()=>{}).then(async()=>{check();return task(key,check);});
  queues.set(key,next);
  const clean=()=>{if(queues.get(key)===next)queues.delete(key);};
  next.then(clean,clean);
  return next;
 }
 return Object.freeze({
  save(session,verified){return run(session,async(key,check)=>{
   if(verified?.status!=='verified'||verified.identity?.issuer!==issuer||
    typeof verified.planAuthorized!=='boolean'||!Array.isArray(verified.scopes)||
    !verified.scopes.includes('openid')||!verified.grant||
    (verified.planAuthorized&&(!verified.scopes.includes('resource.invoke')||
    !verified.scopes.includes('chatgpt.tokens.use.direct'))))throw fail('VERIFIED_GRANT_REQUIRED');
   const record=validateRecord({version:1,issuer,subject:verified.identity.subject,
    clientId:verified.identity.clientId,accessToken:verified.grant.accessToken,
    refreshToken:verified.grant.refreshToken,expiresAt:verified.grant.expiresAt,
    planAuthorized:verified.planAuthorized});
   if(record.expiresAt<=clock())throw fail('GRANT_EXPIRED');
   const existing=await backend.read(key);check();
   if(existing!==null){const old=validateRecord(existing);
    if(old.subject!==record.subject||old.clientId!==record.clientId)throw fail('VAULT_ACCOUNT_MISMATCH');}
   await backend.write(key,record);
   try{check();}catch{
    // A revoked session must not leave a newly written grant behind.
    // If deletion fails, surface the distinct failure and require operator recovery.
    try{await backend.remove(key);}catch{throw fail('VAULT_REVOKED_CLEANUP_FAILED');}
    throw fail('SESSION_REVOKED');
   }
   return Object.freeze({status:'stored',expiresAt:record.expiresAt,planAuthorized:record.planAuthorized});
  });},
  load(session){return run(session,async(key,check)=>{
   const record=await backend.read(key);check();
   if(record===null)return null;
   const value=validateRecord(record);
   if(value.expiresAt<=clock())throw fail('GRANT_EXPIRED');
   return value; // privileged in-process use only; never serialize to UI or logs
  });},
  remove(session){return run(session,async(key,check)=>{
   await backend.remove(key);check();return Object.freeze({status:'removed'});
  });}
 });
}
// Native helper must be installed and signature-verified by a trusted owner first.
// No shell, environment inheritance, tokens in argv, fallback files, or stderr logging.
export function createMacKeychainBackend({helperPath,enabled=false,reviewApproved=false}={}){
 if(enabled!==true||reviewApproved!==true)throw fail('KEYCHAIN_DISABLED');
 if(process.platform!=='darwin')throw fail('MACOS_REQUIRED');
 if(typeof helperPath!=='string'||!isAbsolute(helperPath))throw fail('INVALID_HELPER_PATH');
 function invoke(op,key,record){
  if(!/^[0-9a-f]{64}$/.test(key))return Promise.reject(fail('INVALID_VAULT_KEY'));
  const input=Buffer.from(JSON.stringify({op,key,...(op==='write'?{record:validateRecord(record)}:{})}));
  if(input.length>maxBytes)return Promise.reject(fail('VAULT_REQUEST_TOO_LARGE'));
  return new Promise((resolve,reject)=>{
   const child=spawn(helperPath,[],{shell:false,env:{PATH:'/usr/bin:/bin'},stdio:['pipe','pipe','ignore']});
   let size=0,finished=false;const chunks=[];
   const finish=(error,result)=>{if(finished)return;finished=true;clearTimeout(timer);
    error?reject(error):resolve(result);};
   const timer=setTimeout(()=>{child.kill('SIGKILL');finish(fail('KEYCHAIN_TIMEOUT'));},5000);
   child.on('error',()=>finish(fail('KEYCHAIN_UNAVAILABLE')));
   child.stdin.on('error',()=>finish(fail('KEYCHAIN_UNAVAILABLE')));
   child.stdout.on('data',chunk=>{if(finished)return;size+=chunk.length;
    if(size>maxBytes){child.kill('SIGKILL');finish(fail('KEYCHAIN_RESPONSE_TOO_LARGE'));return;}chunks.push(chunk);});
   child.on('close',code=>{if(finished)return;
    if(code!==0){finish(fail('KEYCHAIN_OPERATION_FAILED'));return;}
    try{const out=JSON.parse(Buffer.concat(chunks).toString('utf8'));
     if(out?.ok!==true)throw fail('KEYCHAIN_OPERATION_FAILED');
     if(op==='read')finish(null,out.record===null?null:validateRecord(out.record));
     else finish(null,undefined);
    }catch{finish(fail('KEYCHAIN_INVALID_RESPONSE'));}
   });
   child.stdin.end(input);
  });
 }
 return Object.freeze({read:key=>invoke('read',key),write:(key,value)=>invoke('write',key,value),remove:key=>invoke('remove',key)});
}
