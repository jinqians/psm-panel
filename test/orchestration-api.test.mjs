// Fully local Worker + D1 integration; credentials and upstream content are fixtures.
import assert from 'node:assert/strict'
import test from 'node:test'
import {Miniflare,convertV4MiniflareOptions} from 'miniflare'
import {build} from 'esbuild'
import {encrypt} from '../worker/src/crypto.ts'
import {parse} from 'yaml'
import {mkdtemp,rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
const key=Buffer.alloc(32,1).toString('base64')
const A={name:'premium',type:'trojan',server:'premium.example.com',port:443,password:'synthetic-a'}
const B={name:'budget',type:'ss',server:'budget.example.com',port:443,cipher:'aes-128-gcm',password:'synthetic-b'}
const V={name:'vps',type:'snell',server:'vps.example.com',port:1234,psk:'synthetic-v',version:4}
test('admin endpoints, migration, encrypted source, full profiles and legacy compatibility',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'psm-orchestration-'))
 await build({entryPoints:['worker/src/index.ts'],bundle:true,format:'esm',platform:'browser',conditions:['worker','browser'],loader:{'.sql':'text'},outfile:join(dir,'worker.mjs')})
 let fetches=0
 const mf=new Miniflare(convertV4MiniflareOptions({workers:[{modules:true,modulesRoot:dir,rootPath:dir,scriptPath:join(dir,'worker.mjs'),compatibilityDate:'2026-09-01',d1Databases:{DB:'local-test-db'},bindings:{ADMIN_PASSWORD:'synthetic-password',TOKEN_KEY:key},outboundService:async req=>{fetches++;const h=new URL(req.url).hostname;return h==='premium.example.com'||h==='budget.example.com'?new Response('proxies:\n - '+JSON.stringify(h==='premium.example.com'?A:B)):new Response('',{status:403})}}]}))
 try {
  const request=(path,init={})=>mf.dispatchFetch('http://localhost'+path,init)
  const session=await request('/api/session');assert.equal(session.status,200)
  const anonymous=await request('/api/external-sources');assert.equal(anonymous.status,401)
  const login=await request('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({password:'synthetic-password'})});assert.equal(login.status,200)
  const cookie=login.headers.get('set-cookie').split(';')[0]
  const api=async(path,method='GET',body)=>request(path,{method,headers:{cookie,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})})
  const db=await mf.getD1Database('DB')
  const add=async(name,url)=>{const r=await api('/api/external-sources','POST',{name,url});assert.equal(r.status,201);return await r.json()}
  const a=await add('Premium','https://premium.example.com/sub?token=fake-p')
  const b=await add('Budget','https://budget.example.com/sub?token=fake-b')
  assert.ok(!('url' in a));assert.ok(!('url_enc' in a))
  assert.equal((await api('/api/external-sources','POST',{name:'Bad',url:'http://127.0.0.1/'})).status,400)
  const rows=(await db.prepare('SELECT * FROM external_sources').all()).results
  assert.equal(rows.length,2);assert.ok(!JSON.stringify(rows).includes('fake-p'))
  for(const src of [a,b]){const refresh=await api('/api/external-sources/'+src.id+'/refresh','POST');assert.equal(refresh.status,200);assert.equal((await refresh.json()).count,1)}
  assert.equal(fetches,2)
  const cached=(await db.prepare('SELECT * FROM external_sources').all()).results
  assert.ok(!JSON.stringify(cached).includes('synthetic-a'))
  await db.prepare("INSERT INTO servers(name) VALUES ('fixture')").run()
  await db.prepare("INSERT INTO nodes(server_id,protocol,variant,engine,psm_protocol,name,address,port,params_enc,clash_enc,status,labels) VALUES (1,'snell','v4','standalone','snell','fixture','vps.example.com',1234,?,?,'applied','[]')").bind(await encrypt(key,'{}'),await encrypt(key,JSON.stringify(V))).run()
  const created=await api('/api/subscriptions','POST',{name:'scenario',labels:[]});assert.equal(created.status,201)
  const s=await created.json(), path=new URL(s.url).pathname
  assert.equal(s.orchestration,null)
  assert.equal((await request(path+'?format=clash')).status,200)
  const conf={aiSource:a.id,regularSource:b.id,aiRoute:'viaEntry',regularRoute:'regular'}
  const patch=await api('/api/subscriptions/'+s.id,'PATCH',{orchestration:conf});assert.equal(patch.status,200)
  const surge=await request(path+'?format=surge');assert.equal(surge.status,200)
  assert.match(await surge.text(),/underlying-proxy=AI 入口/)
  const clash=await request(path+'?format=clash');assert.equal(clash.status,200)
  assert.equal(clash.headers.get('cache-control'),'no-store')
  const result=parse(await clash.text());assert.equal(result.proxies.filter(x=>x['dialer-proxy']).length,2); assert.equal(fetches,2)
  assert.equal((await request(path+'?format=uri')).status,400)
  assert.equal((await api('/api/external-sources/'+a.id,'DELETE')).status,409)
  assert.equal((await api('/api/subscriptions/'+s.id,'PATCH',{orchestration:null})).status,200)
  assert.equal((await request(path+'?format=clash')).status,200)
  assert.equal((await api('/api/external-sources/'+a.id,'DELETE')).status,204)
  assert.equal((await api('/api/subscriptions/'+s.id,'POST',{})).status,404)
 }finally{await mf.dispose();await rm(dir,{recursive:true,force:true})}
})
