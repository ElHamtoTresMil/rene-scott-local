import test from 'node:test';
import assert from 'node:assert/strict';
import {createAccountVault,createMacKeychainBackend} from '../siwc/account-vault.mjs';
const A={accountId:'local_account_a_1234',sessionId:'session-a'};
const B={accountId:'local_account_b_1234',sessionId:'session-b'};
const now=1000;
const grant=(subject='subject-a')=>({status:'verified',identity:{issuer:'https://auth.openai.com',subject,clientId:'client-example'},scopes:['openid'],planAuthorized:false,grant:{accessToken:'FIXTURE_ACCESS',refreshToken:'FIXTURE_REFRESH',expiresAt:2000,idToken:'NOT_STORED'}});
function fixture(){
 const records=new Map(),active=new Set([A.sessionId,B.sessionId]);
 const backend={read:async key=>records.get(key)??null,write:async(key,value)=>{records.set(key,value);},remove:async key=>{records.delete(key);}};
 const vault=createAccountVault({backend,enabled:true,clock:()=>now,sessionIsCurrent:s=>(s.accountId===A.accountId&&s.sessionId===A.sessionId||s.accountId===B.accountId&&s.sessionId===B.sessionId)&&active.has(s.sessionId)});
 return {vault,backend,records,active};
}
test('vault and native bridge fail closed by default',()=>{
 assert.throws(()=>createAccountVault(),{code:'VAULT_DISABLED'});
 assert.throws(()=>createMacKeychainBackend(),{code:'KEYCHAIN_DISABLED'});
 assert.throws(()=>createMacKeychainBackend({enabled:true}),{code:'KEYCHAIN_DISABLED'});
});
test('metadata-only save, scoped reads and removals isolate accounts',async()=>{
 const {vault,records}=fixture();
 assert.deepEqual(await vault.save(A,grant()),{status:'stored',expiresAt:2000,planAuthorized:false});
 assert.equal(await vault.load(B),null);
 await vault.save(B,grant('subject-b'));
 assert.equal((await vault.load(A)).subject,'subject-a');
 assert.equal((await vault.load(B)).subject,'subject-b');
 assert.equal(records.size,2);assert.ok([...records.keys()].every(k=>/^[0-9a-f]{64}$/.test(k)));
 assert.equal([...records.values()][0].idToken,undefined);
 await vault.remove(A);assert.equal(await vault.load(A),null);
 assert.equal((await vault.load(B)).subject,'subject-b');
});
test('session binding and invalid grants never write',async()=>{
 const {vault,records,active}=fixture();
 await assert.rejects(vault.save({...A,accountId:B.accountId},grant()),{code:'SESSION_REQUIRED'});
 await assert.rejects(vault.save(A,{...grant(),status:'unverified-code'}),{code:'VERIFIED_GRANT_REQUIRED'});
 await assert.rejects(vault.save(A,{...grant(),planAuthorized:true}),{code:'VERIFIED_GRANT_REQUIRED'});
 await assert.rejects(vault.save(A,{...grant(),grant:{...grant().grant,expiresAt:now}}),{code:'GRANT_EXPIRED'});
 active.delete(A.sessionId);await assert.rejects(vault.load(A),{code:'SESSION_REQUIRED'});
 assert.equal(records.size,0);
});
test('existing grant rejects account substitution and same-account concurrent writes serialize',async()=>{
 const {vault}=fixture();
 const results=await Promise.allSettled([vault.save(A,grant()),vault.save(A,grant('other-subject'))]);
 assert.equal(results[0].status,'fulfilled');assert.equal(results[1].reason.code,'VAULT_ACCOUNT_MISMATCH');
 assert.equal((await vault.load(A)).subject,'subject-a');
});
test('revocation while writing removes just the affected grant',async()=>{
 const {vault,records,backend,active}=fixture();await vault.save(B,grant('subject-b'));
 const write=backend.write;backend.write=async(key,value)=>{await write(key,value);active.delete(A.sessionId);};
 await assert.rejects(vault.save(A,grant()),{code:'SESSION_REVOKED'});
 assert.equal(records.size,1);assert.equal((await vault.load(B)).subject,'subject-b');
});
test('revocation during read prevents plaintext result',async()=>{
 const {vault,backend,active}=fixture();await vault.save(A,grant());
 const read=backend.read;backend.read=async key=>{const value=await read(key);active.delete(A.sessionId);return value;};
 await assert.rejects(vault.load(A),{code:'SESSION_REQUIRED'});
});
test('backend failure is propagated with no disk fallback or silent success',async()=>{
 const {vault,backend,records}=fixture();backend.write=async()=>{throw Error('FIXTURE_BACKEND_UNAVAILABLE');};
 await assert.rejects(vault.save(A,grant()),/FIXTURE_BACKEND_UNAVAILABLE/);assert.equal(records.size,0);
});
test('failed revocation cleanup is a distinct error, not a successful save',async()=>{
 const {vault,backend,active}=fixture();const write=backend.write;
 backend.write=async(key,value)=>{await write(key,value);active.delete(A.sessionId);};
 backend.remove=async()=>{throw Error('FIXTURE_DELETE_FAILED');};
 await assert.rejects(vault.save(A,grant()),{code:'VAULT_REVOKED_CLEANUP_FAILED'});
});
