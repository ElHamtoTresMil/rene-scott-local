// Explicit opt-in native QA, never part of npm test. Synthetic records only.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

if(process.platform!=='darwin')throw Error('MACOS_REQUIRED');
const work=mkdtempSync(join(tmpdir(),'rene-scott-keychain-qa-'));
const binary=join(work,'keychain-qa');
const source=fileURLToPath(new URL('../native/KeychainVault.swift',import.meta.url));
const a=randomBytes(32).toString('hex'),b=randomBytes(32).toString('hex');
const cleanup=new Set();
let passed=0,failed=false;
function call(op,key,record){
 const result=spawnSync(binary,[],{
  input:JSON.stringify({qa:true,op,key,...(op==='write'?{record}:{})}),
  encoding:'utf8',timeout:8000,maxBuffer:131072,env:{PATH:'/usr/bin:/bin'}
 });
 if(result.error||result.status!==0){
  const diagnostic=(result.stderr||'').match(/KEYCHAIN_QA_OSSTATUS=-?\d+/)?.[0]||'NO_OSSTATUS';
  throw Error(op+' failed: '+diagnostic);
 }
 const value=JSON.parse(result.stdout);
 assert.equal(value.ok,true);
 return value.record;
}
const ok=name=>{passed++;console.log('PASS '+name);};
try{
 const build=spawnSync('/usr/bin/swiftc',['-warnings-as-errors','-D','RENE_SCOTT_KEYCHAIN_QA',
  '-framework','Security','-framework','LocalAuthentication',source,'-o',binary],
  {stdio:'inherit',timeout:120000});
 if(build.error||build.status!==0)throw Error('SWIFT_BUILD_FAILED');
 console.log('PASS Swift build, warnings treated as errors');
 const recA={fixture:'QA_ONLY_A',sequence:1},recB={fixture:'QA_ONLY_B',sequence:1};
 assert.equal(call('read',a),null);assert.equal(call('read',b),null);
 ok('fresh random keys are empty');
 cleanup.add(a);call('write',a,recA);assert.deepEqual(call('read',a),recA);
 ok('native write and read across separate processes');
 assert.equal(call('read',b),null);cleanup.add(b);call('write',b,recB);
 assert.deepEqual(call('read',b),recB);assert.deepEqual(call('read',a),recA);
 ok('two separate records remain isolated');
 const updated={...recA,sequence:2};call('write',a,updated);
 assert.deepEqual(call('read',a),updated);assert.deepEqual(call('read',b),recB);
 ok('duplicate-key update changes only the intended record');
 call('remove',a);assert.equal(call('read',a),null);
 assert.deepEqual(call('read',b),recB);cleanup.delete(a);
 ok('deletion does not affect the other record');
 call('remove',b);call('remove',b);assert.equal(call('read',b),null);cleanup.delete(b);
 ok('idempotent deletion and confirmed cleanup');
}catch(error){
 failed=true;console.error('NATIVE_QA_FAIL: '+error.message);
}finally{
 for(const key of cleanup){
  try{call('remove',key);assert.equal(call('read',key),null);}
  catch{failed=true;console.error('QA_CLEANUP_FAILED: service=net.renescott.local.siwc.qa.v1 account='+key);}
 }
 rmSync(work,{recursive:true,force:true});
}
console.log('Native Keychain QA: '+passed+'/6 checks passed');
process.exitCode=failed||passed!==6?1:0;
