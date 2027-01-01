import assert from 'node:assert/strict'
import test from 'node:test'
import {parse} from 'yaml'
import {buildOrchestration,parseSource,sourceURL,validOrchestration,normalizeProxy,fetchSource} from '../worker/src/orchestration.ts'

const config={aiSource:1,regularSource:2,aiRoute:'viaEntry',regularRoute:'regular'}
const a={name:'premium',type:'trojan',server:'premium.example.com',port:443,password:'test-a'}
const b={name:'budget',type:'ss',server:'budget.example.com',port:443,cipher:'aes-128-gcm',password:'test-b'}
const vp={name:'exit',type:'snell',server:'exit.example.com',port:1234,psk:'test-psk',version:4}
const own=[{name:'exit',server:'server',link:null,outbound:null,clash:vp}]
const u='https://panel.example.com/sub/synthetic-test-token'

test('YAML extracts only node definitions, strips old chain, preserves credentials',()=>{
 const result=parseSource('proxies:\n  - '+JSON.stringify({...a,'dialer-proxy':'old',interface:'eth0'})+'\nrules: [MATCH,DIRECT]')
 assert.equal(result.length,1);assert.equal(result[0].password,'test-a');assert.equal(result[0]['dialer-proxy'],undefined)
})
test('URI and Surge input',()=>{
 assert.equal(parseSource('ss://'+Buffer.from('aes-128-gcm:test').toString('base64url')+'@budget.example.com:443#budget')[0].type,'ss')
 assert.equal(parseSource('[Proxy]\nPremium = snell, premium.example.com, 443, psk=test, version=4\n[Rule]\nFINAL,DIRECT')[0].version,4)
})
test('only valid HTTPS public hostnames, no panel recursion or redirect',()=>{
 for(const url of ['http://a.example.com/','https://127.0.0.1/','https://[::1]/','https://router.local/','https://localhost/','https://panel.example.com/sub/x','https://user:pass@foo.example.com/','https://foo.example.com:8443/'])assert.throws(()=>sourceURL(url,['panel.example.com']))
 assert.equal(sourceURL('https://foo.example.com/path?token=synthetic'), 'https://foo.example.com/path?token=synthetic')
})
test('reject empty, oversize, incompatible and invalid nodes',()=>{
 for(const text of ['hello','proxies: []','proxies: [{name: invalid, type: ss, server: foo.example.com, port: 0}]','x'.repeat(1048577)]) assert.throws(()=>parseSource(text))
 assert.equal(normalizeProxy({...b,password:''}),null)
})
test('Mihomo uses correct dialer directions and complete groups, no AI DIRECT',()=>{
 const d=parse(buildOrchestration('clash',config,own,[a],[b],u,'test'))
 const routes=d['proxy-groups']
 assert.equal(routes[0].proxies[0],'AI 入口 → VPS')
 assert.equal(routes[1].proxies[0],'普通入口')
 assert.ok(!routes[0].proxies.includes('DIRECT'))
 assert.equal(d.proxies.filter(p=>p['dialer-proxy']).length,2)
 assert.equal(d.proxies.find(p=>p.name.startsWith('AI 入口 → VPS')).server,'exit.example.com')
 assert.equal(d.proxies.find(p=>p.name.startsWith('AI 入口 → VPS'))['dialer-proxy'],'AI 入口')
 assert.ok(d.rules.includes('DOMAIN-SUFFIX,chatgpt.com,AI'))
 assert.ok(d.dns.nameserver.every(x=>x.startsWith('https://')))
})
test('Surge full managed profile with chains, independently named VPS and correct groups',()=>{
 const p=buildOrchestration('surge',config,own,[a],[b],u,'test')
 assert.ok(p.startsWith('#!MANAGED-CONFIG '+u+'?format=surge'))
 assert.match(p,/AI 入口 → VPS \| VPS \| server-exit = snell, exit.example.com, 1234, psk=test-psk, version=4, underlying-proxy=AI 入口/)
 assert.match(p,/普通入口 → VPS .*underlying-proxy=普通入口/)
 assert.match(p,/^VPS \| server-exit = snell/m)
 assert.doesNotMatch(p,/^AI = .*DIRECT/m)
 assert.match(p,/\[Rule\]/)
})
test('UDP exits are direct only; requested impossible chain fails closed',()=>{
 const node={...own[0],clash:{...vp,type:'hysteria2',password:'test'}}
 assert.throws(()=>buildOrchestration('clash',config,[node],[a],[b],u,'test'),/TCP/)
})
test('unsupported ordinary Surge transport gives an error, not DIRECT',()=>{
 assert.throws(()=>buildOrchestration('surge',config,own,[a],[{...b,type:'vless',uuid:'example',network:'xhttp'}],u,'test'),/兼容/)
})
test('name collision and delimiter sanitation',()=>{
 const d=parse(buildOrchestration('clash',config,own,[{...a,name:'foo,bar'},{...a,name:'foo=bar'}],[b],u,'test'))
 assert.equal(new Set(d.proxies.map(p=>p.name)).size,d.proxies.length)
 assert.ok(d.proxies.every(p=>!/[=,\r\n]/.test(p.name)))
})
test('config rejects equal or missing sources and invalid paths',()=>{
 assert.ok(validOrchestration(config));assert.ok(!validOrchestration({...config,regularSource:1}));assert.ok(!validOrchestration({...config,aiRoute:'DIRECT'}))
})
test('bounded fetch rejects redirect, does not print source URL',async()=>{
 const before=globalThis.fetch
 try{
  globalThis.fetch=async (url,opts)=>{assert.equal(opts.redirect,'manual');return new Response('proxies:\n - '+JSON.stringify(a))}
  assert.equal((await fetchSource('https://example.com/sub',[])).length,1)
  globalThis.fetch=async()=>new Response('',{status:302,headers:{Location:'https://elsewhere.example.com/secret'}})
  await assert.rejects(fetchSource('https://example.com/sub',[]),/失败/)
  globalThis.fetch=async()=>new Response('x'.repeat(1048577))
  await assert.rejects(fetchSource('https://example.com/sub',[]),/过大/)
 }finally{globalThis.fetch=before}
})
test('IEPL substring filter, extra domains and AI group cannot select budget',()=>{
 const c={...config,aiFilter:'IEPL|专线',aiDomains:['extra.example.com'],directDomains:['office.example.net']}
 const d=parse(buildOrchestration('clash',c,own,[a,{...a,name:'IEPL Hong Kong'}],[b],u,'test'))
 assert.ok(d.proxies.some(x=>x.name.includes('IEPL Hong Kong')))
 assert.ok(!d.proxies.some(x=>x.name.includes('premium')))
 assert.ok(d.rules.includes('DOMAIN-SUFFIX,extra.example.com,AI'))
 assert.ok(d.rules.includes('DOMAIN-SUFFIX,office.example.net,DIRECT'))
 assert.ok(d['proxy-groups'][0].proxies.every(x=>!x.startsWith('普通')))
 assert.throws(()=>buildOrchestration('clash',{...c,aiFilter:'no-match'},own,[a],[b],u,'test'))
})
test('Surge recent VLESS TCP/TLS and WS/TLS can be imported',()=>{
 const p={...b,type:'vless',uuid:'0d55ab33-9e5d-4772-96e8-22b722ae44c1',network:'ws',tls:true,'ws-opts':{path:'/vless',headers:{Host:'example.net'}}}
 const d=buildOrchestration('surge',config,own,[a],[p],u,'test')
 assert.match(d,/vless, budget.example.com, 443, username=.*tls=true.*ws=true, ws-path=\/vless, ws-headers=Host:example.net/)
})
