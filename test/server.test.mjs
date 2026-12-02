import test from 'node:test';
import assert from 'node:assert/strict';
import {createApp} from '../server.mjs';

function setup(){
 let calls=[];
 const fetchImpl=async(url,options)=>{
  calls.push({url,options});
  if(url.endsWith('/api/tags'))return {ok:true,json:async()=>({models:[{name:'local-fixture:1'}]})};
  if(url.endsWith('/api/chat'))return {ok:true,json:async()=>({message:{content:'Respuesta local sintética'}})};
  throw Error('Unrecognized URL');
 };
 const server=createApp({fetchImpl});
 return {calls,server};
}
async function live(t){
 const f=setup();await new Promise(resolve=>f.server.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>f.server.close(resolve)));
 const url='http://127.0.0.1:'+f.server.address().port;
 const token=(await (await fetch(url+'/api/session')).json()).csrf;
 return {...f,url,token};
}
test('Local client starts on loopback, serves page, shows disabled cloud providers',async t=>{
 const f=await live(t);
 assert.equal((await fetch(f.url)).status,200);
 const status=await (await fetch(f.url+'/api/status')).json();
 assert.equal(status.chatgpt,'not-connected');
 assert.equal(status.claude,'not-connected');
 assert.equal(f.calls.length,0);
});
test('Only local Ollama model and exact same-origin authorized POST are allowed',async t=>{
 const f=await live(t);
 const models=await (await fetch(f.url+'/api/models')).json();
 assert.deepEqual(models.models,['local-fixture:1']);
 const body={model:'local-fixture:1',messages:[{role:'user',content:'Hola'}]};
 const options={method:'POST',headers:{'content-type':'application/json','origin':f.url,'x-rs-session':f.token},body:JSON.stringify(body)};
 const ok=await fetch(f.url+'/api/chat',options);
 assert.equal(ok.status,200);
 assert.deepEqual(await ok.json(),{model:'local-fixture:1',text:'Respuesta local sintética',provider:'ollama-local'});
 assert.equal(f.calls.filter(c=>c.url.endsWith('/api/chat')).length,1);
 assert.equal((await fetch(f.url+'/api/chat',{...options,headers:{...options.headers,'origin':'https://evil.invalid'}})).status,403);
 assert.equal((await fetch(f.url+'/api/chat',{...options,headers:{...options.headers,'x-rs-session':'bad'}})).status,403);
 assert.equal((await fetch(f.url+'/api/chat',{...options,body:JSON.stringify({...body,model:'remote-unapproved'})})).status,400);
 assert.equal(f.calls.filter(c=>c.url.endsWith('/api/chat')).length,1);
});
test('No outward Ollama base URL is permitted',()=>{
 assert.throws(()=>createApp({fetchImpl:async()=>null,ollamaBase:'https://api.openai.com'}),{message:'OLLAMA_MUST_BE_LOOPBACK'});
 assert.throws(()=>createApp({fetchImpl:async()=>null,ollamaBase:'http://192.168.1.1:11434'}),{message:'OLLAMA_MUST_BE_LOOPBACK'});
});

async function customLive(t,fetchImpl){
 const server=createApp({fetchImpl});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 const url='http://127.0.0.1:'+server.address().port;
 const token=(await (await fetch(url+'/api/session')).json()).csrf;
 const post=async(model='qwen3.5:4b')=>fetch(url+'/api/chat',{
  method:'POST',headers:{'content-type':'application/json','origin':url,'x-rs-session':token},
  body:JSON.stringify({model,messages:[{role:'user',content:'hola'}]})
 });
 return {post};
}
test('Qwen 3.5 inference explicitly disables thinking and returns the final answer',async t=>{
 let req=null;
 const f=await customLive(t,async(url,options)=>{
  if(url.endsWith('/api/tags'))return {ok:true,json:async()=>({models:[{name:'qwen3.5:4b'}]})};
  req=JSON.parse(options.body);
  return {ok:true,json:async()=>({message:{content:'Hola desde Qwen.'}})};
 });
 const res=await f.post();assert.equal(res.status,200);
 const json=await res.json();assert.equal(json.text,'Hola desde Qwen.');
 assert.equal(req.think,false);
 assert.equal(req.options.num_predict,512);
 assert.equal(req.stream,false);
});
test('Qwen thinking-only response reports an explicit error, not a fabricated answer',async t=>{
 const f=await customLive(t,async(url,options)=>{
  if(url.endsWith('/api/tags'))return {ok:true,json:async()=>({models:[{name:'qwen3.5:4b'}]})};
  return {ok:true,json:async()=>({message:{content:'',thinking:'Synthetic reasoning'}})};
 });
 const res=await f.post();assert.equal(res.status,502);
 assert.deepEqual(await res.json(),{error:'OLLAMA_THINKING_ONLY'});
});
test('Ollama timeout returns an explicit 504 diagnosis',async t=>{
 const f=await customLive(t,async(url,options)=>{
  if(url.endsWith('/api/tags'))return {ok:true,json:async()=>({models:[{name:'qwen3.5:4b'}]})};
  throw Object.assign(Error('timed out'),{name:'TimeoutError'});
 });
 const res=await f.post();assert.equal(res.status,504);
 assert.deepEqual(await res.json(),{error:'OLLAMA_TIMEOUT'});
});

test('homepage safely removes Safari-style URL queries while APIs still reject queries',async t=>{
 const f=await live(t);
 const empty=await fetch(f.url+'/?',{redirect:'manual'});
 assert.ok([200,302].includes(empty.status)); // WHATWG fetch may normalize an empty '?'.
 for(const path of ['/?utm_source=safari', '/?q=hola']){
  const res=await fetch(f.url+path,{redirect:'manual'});
  assert.equal(res.status,302);
  assert.equal(res.headers.get('location'),'/');
 }
 assert.equal((await fetch(f.url+'/?utm_source=safari')).status,200);
 for(const path of ['/api/status?utm_source=safari','/api/session?q=secret','/app.js?v=1']){
  const res=await fetch(f.url+path);
  assert.equal(res.status,400);
  assert.deepEqual(await res.json(),{error:'QUERY_NOT_SUPPORTED'});
 }
 assert.equal(f.calls.length,0);
});
