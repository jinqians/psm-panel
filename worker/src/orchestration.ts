// Client-side chaining only: the worker downloads configuration, never relays traffic.
import { parse } from 'yaml'
import { linkProxy, surgeLine } from './templates'
import type { SubNode } from './subscription'
import { displayName } from './subscription'

export type SourceProxy = Record<string, unknown> & { name: string; type: string; server: string; port: number }
export type Route = 'entry' | 'regular' | 'viaEntry' | 'viaRegular' | 'directVps'
export type Orchestration = { aiSource: number; regularSource: number; aiRoute: Route; regularRoute: Route; aiFilter?: string; regularFilter?: string; aiDomains?: string[]; directDomains?: string[] }
export const AI_ROUTES: Route[] = ['entry','viaEntry','directVps']
const validFilter = (v:unknown) => v === undefined || typeof v === 'string' && v.length <= 200 && !/[\r\n]/.test(v)
const validDomains = (v:unknown) => v === undefined || Array.isArray(v) && v.length <= 100 && v.every(d=>typeof d === 'string' && d.length<=253 && /^(?:[a-z0-9-]+\.)+[a-z0-9-]+$/i.test(d))
const ROUTES: Route[] = ['entry', 'regular', 'viaEntry', 'viaRegular', 'directVps']
export const validOrchestration = (raw: unknown): raw is Orchestration => {
  if (!raw || typeof raw !== 'object') return false
  const o = raw as Orchestration
  return Number.isSafeInteger(o.aiSource) && o.aiSource > 0 &&
    Number.isSafeInteger(o.regularSource) && o.regularSource > 0 && o.aiSource !== o.regularSource &&
    AI_ROUTES.includes(o.aiRoute) && ROUTES.includes(o.regularRoute) && validFilter(o.aiFilter) && validFilter(o.regularFilter) && validDomains(o.aiDomains) && validDomains(o.directDomains)
}
const MAX_BYTES = 1024 * 1024
const MAX_PROXIES = 300
const TYPES = new Set(['ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic', 'anytls', 'snell', 'socks5', 'http'])
// Accept only public HTTPS DNS names, and never follow redirects (including to
// our own Worker). The configured admin is the only party able to set a URL.
export function sourceURL(raw: unknown, denied: string[] = []): string {
  if (typeof raw !== 'string' || raw.length > 4096) throw Error('订阅地址无效')
  const u = new URL(raw)
  const h = u.hostname.toLowerCase().replace(/\.$/, '')
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || (u.port && u.port !== '443') ||
    !/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(h) ||
    /(?:^|\.)(localhost|local|internal|lan|test|invalid|onion)$/.test(h) ||
    denied.some(x => x.toLowerCase().replace(/\.$/, '') === h)) throw Error('只允许外部公开 HTTPS 域名订阅，不允许面板自身地址')
  return u.href
}
export function normalizeProxy(raw: unknown): SourceProxy | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const p = raw as SourceProxy
  if (typeof p.name !== 'string' || !p.name.trim() || p.name.length > 200 ||
    typeof p.type !== 'string' || !TYPES.has(p.type) ||
    typeof p.server !== 'string' || !/^[a-zA-Z0-9.:_-]+$/.test(p.server) ||
    !Number.isInteger(p.port) || p.port < 1 || p.port > 65535) return null
  const has = (k:string) => typeof p[k] === 'string' && !!p[k]
  if (['ss','ssr','trojan','hysteria2','anytls'].includes(p.type) && !has('password')) return null
  if (['ss','ssr'].includes(p.type) && !has('cipher')) return null
  if (['vmess','vless','tuic'].includes(p.type) && !has('uuid')) return null
  if (p.type === 'snell' && (!has('psk') || ![1,2,3,4,5,6].includes(Number(p.version ?? 1)))) return null
  // Node input is data, not a whole remote configuration. Remove any inherited
  // chaining or routing fields: all chain targets are generated locally.
  const { 'dialer-proxy': _d, 'underlying-proxy': _u, 'routing-mark': _r, interface: _i, 'interface-name': _in, ...clean } = p
  return clean as SourceProxy
}
function fromSurge(line: string): SourceProxy | null {
  const m = /^([^=\r\n]+?)\s*=\s*(snell|ss|trojan|anytls|socks5|https|http),\s*([^,]+),\s*(\d+)(.*)$/.exec(line)
  if (!m) return null
  const [, name, kind, server, port, rest] = m
  const opts: Record<string, string> = {}
  for (const part of rest.split(',').map(x => x.trim()).filter(Boolean)) {
    const i = part.indexOf('=')
    if (i > 0) opts[part.slice(0, i)] = part.slice(i + 1)
    else return null // positional credentials require a real parser
  }
  const p: Record<string, unknown> = {name: name.trim(), type: kind === 'https' ? 'http' : kind, server, port: Number(port)}
  if (kind === 'snell') {
    p.psk = opts.psk; p.version = Number(opts.version || 1)
    if (opts['obfs']) p['obfs-opts'] = { mode: opts.obfs, host: opts['obfs-host'] }
    if (opts.userkey) p.userkey = opts.userkey
  } else if (opts.password) p.password = opts.password
  if (kind === 'ss') p.cipher = opts['encrypt-method']
  if (kind === 'https') p.tls = true
  if (opts.sni) p.sni = opts.sni
  if (opts['skip-cert-verify']) p['skip-cert-verify'] = opts['skip-cert-verify'] === 'true'
  return normalizeProxy(p)
}
function standardUri(line:string):Record<string,unknown>|null {
  try {
    const u=new URL(line)
    const kind=u.protocol.slice(0,-1)
    if (!['trojan','anytls','hysteria2','socks5','http','https'].includes(kind) || !u.port) return null
    // Keep only URI variants representable without dropping transport settings.
    const allowed=new Set(['sni','peer','allowInsecure','insecure','type','security','obfs','obfs-password'])
    for(const k of u.searchParams.keys()) if(!allowed.has(k))return null
    const type=u.searchParams.get('type')
    if(type && type!=='tcp')return null
    const security=u.searchParams.get('security')
    if(security && security!=='tls')return null
    const p:Record<string,unknown>={type:kind==='https'?'http':kind,server:u.hostname.replace(/^\[|\]$/g,''),port:Number(u.port)}
    if(['socks5','http','https'].includes(kind)){
      if(u.username)p.username=decodeURIComponent(u.username)
      if(u.password)p.password=decodeURIComponent(u.password)
      if(kind==='https')p.tls=true
    }else{
      p.password=decodeURIComponent(u.username)
      if(u.searchParams.has('obfs'))p.obfs=u.searchParams.get('obfs')
      if(u.searchParams.has('obfs-password'))p['obfs-password']=u.searchParams.get('obfs-password')
      if(kind==='trojan'||kind==='anytls')p.tls=true
    }
    const sni=u.searchParams.get('sni')||u.searchParams.get('peer')
    if(sni)p.sni=sni
    if(['1','true'].includes(u.searchParams.get('allowInsecure')??u.searchParams.get('insecure')??''))p['skip-cert-verify']=true
    return p
  }catch{return null}
}
export function parseSource(text: string): SourceProxy[] {
  if (new TextEncoder().encode(text).length > MAX_BYTES) throw Error('订阅内容过大')
  let list: unknown[] = []
  try {
    const yaml = parse(text, { maxAliasCount: 0 })
    if (yaml && Array.isArray(yaml.proxies)) list = yaml.proxies
  } catch { /* plain link or Surge list */ }
  if (!list.length) {
    const section = /(?:^|\n)\[Proxy\]\s*\n([\s\S]*?)(?=\n\[|$)/i.exec(text)
    let input = section?.[1] ?? text
    if (/^[a-z0-9+/=_-]+$/i.test(text.trim())) {
      try { input = new TextDecoder().decode(Uint8Array.from(atob(text.trim().replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))) } catch {}
    }
    list = input.split(/\r?\n/).map(line => {
      const p = linkProxy(line.trim()) ?? standardUri(line.trim())
      if (p) {
        let name = String(p.server)
        try { name = decodeURIComponent(new URL(line.trim()).hash.slice(1)) || name } catch {}
        return {...p, name}
      }
      return fromSurge(line.trim())
    })
  }
  const result = list.map(normalizeProxy).filter((p): p is SourceProxy => p !== null)
  if (!result.length || result.length > MAX_PROXIES) throw Error('外部订阅无可识别节点或超过 300 个节点')
  return result
}
export async function fetchSource(url: string, denied: string[]): Promise<SourceProxy[]> {
  const res = await fetch(sourceURL(url, denied), {redirect: 'manual', headers: {'User-Agent':'mihomo/1.19', Accept:'text/yaml, text/plain'}, signal: AbortSignal.timeout(10000)})
  if (!res.ok || !res.body || Number(res.headers.get('Content-Length')) > MAX_BYTES) throw Error('外部订阅拉取失败')
  const reader = res.body.getReader()
  let size = 0
  const decoder = new TextDecoder()
  let text = ''
  try {
    while (true) {
      const {done, value} = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > MAX_BYTES) throw Error('订阅内容过大')
      text += decoder.decode(value, {stream: true})
    }
    text += decoder.decode()
    return parseSource(text)
  } finally { await reader.cancel().catch(() => {}) }
}

const safeName = (s: string) => s.replace(/[\r\n,=\[\]#;{}]/g, ' ').trim().slice(0, 100) || '节点'
const eligibleExit = (p: SourceProxy) => ['ss', 'snell', 'trojan', 'anytls', 'socks5', 'http'].includes(p.type) && (!p.network || p.network === 'tcp') && !p.plugin && !p['obfs-opts'] && !p['reality-opts']
const group: Record<Route, string> = {entry:'AI 入口', regular:'普通入口', viaEntry:'AI 入口 → VPS', viaRegular:'普通入口 → VPS', directVps:'直连 VPS'}
const AI_DOMAINS = ['openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com','anthropic.com','claude.ai','gemini.google.com','generativelanguage.googleapis.com','ai.google.dev']
const TEST_URL = 'https://www.gstatic.com/generate_204'
type Entry = {name: string; proxy: SourceProxy; surge: string | null}
function safeSurge(p: SourceProxy): string | null {
  // Do not interpolate unsafe external strings or produce partial auth.
  const unsafe = (v:unknown):boolean => typeof v === 'string' ? /[,\r\n]/.test(v) : Array.isArray(v) ? v.some(unsafe) : !!v && typeof v === 'object' && Object.values(v).some(unsafe)
  if (Object.entries(p).some(([k,v])=>k!=='ports' && unsafe(v))) return null
  if (p.type === 'snell') {
    p = {...p,version:p.version ?? 1}
    if (typeof p.psk !== 'string' || !p.psk || ![1,2,3,4,5,6].includes(Number(p.version))) return null
    if (p.userkey || p.mode && p.mode !== 'default') return null
    const obfs = p['obfs-opts'] as Record<string,unknown> | undefined
    if (obfs && (!['http','tls'].includes(String(obfs.mode)) || Number(p.version) > 3 || typeof obfs.host !== 'string' || !/^[a-z0-9.-]+$/i.test(obfs.host))) return null
    return `${p.name} = snell, ${p.server}, ${p.port}, psk=${p.psk}, version=${p.version}` +
      (obfs ? `, obfs=${obfs.mode}, obfs-host=${obfs.host}` : '')
  }
  if (p.type === 'vless') {
    const net=String(p.network??'tcp')
    if (!['tcp','ws'].includes(net) || p.encryption && p.encryption !== 'none' || p['reality-opts'] || p['ech-opts'] || p.flow && p.flow !== 'xtls-rprx-vision' || p.flow && (net !== 'tcp' || !p.tls)) return null
    if (typeof p.uuid !== 'string' || !p.uuid) return null
    const ws=p['ws-opts'] as Record<string,unknown>|undefined
    if (net==='ws' && ws && (Object.keys(ws).some(k=>!['path','headers'].includes(k)))) return null
    const hdr=ws?.headers as Record<string,unknown>|undefined
    if (hdr && Object.keys(hdr).some(k=>k.toLowerCase()!=='host')) return null
    const host=hdr?.Host??hdr?.host
    return `${p.name} = vless, ${p.server}, ${p.port}, username=${p.uuid}`+
      (p.tls ? `, tls=true, sni=${p.servername||p.sni||p.server}, skip-cert-verify=${p['skip-cert-verify']===true}`:'')+
      (p.flow ? `, flow=${p.flow}`:'')+
      (net==='ws'? `, ws=true, ws-path=${ws?.path||'/'}`+(host?`, ws-headers=Host:${host}`:''):'')
  }
  if (p.type === 'http') {
    if (p.username && !p.password) return null
    return `${p.name} = ${p.tls ? 'https' : 'http'}, ${p.server}, ${p.port}` +
      (p.username ? `, ${p.username}, ${p.password}` : '')
  }
  if (['ss','trojan','anytls'].includes(p.type) && (typeof p.password !== 'string' || !p.password)) return null
  if (p.type === 'ss' && (typeof p.cipher !== 'string' || (p.plugin && p.plugin !== 'shadow-tls'))) return null
  // Existing renderer deliberately skips unsupported protocols/transports.
  const line = surgeLine(p.name, p)
  return line && !/[\r\n]/.test(line) ? line : null
}
export function buildOrchestration(format: 'clash' | 'surge', config: Orchestration, own: SubNode[],
  entry: SourceProxy[], regular: SourceProxy[], selfUrl: string, profileName: string): string {
  const used = new Set<string>()
  const make = (prefix: string, p: SourceProxy): Entry => {
    const base = `${prefix} | ${safeName(p.name)}`
    let name = base
    for (let i=2; used.has(name); i++) name = `${base} ${i}`
    used.add(name)
    const proxy = {...p, name}
    return {name, proxy, surge:safeSurge(proxy)}
  }
  const filtered = (items:SourceProxy[], expression?:string) => {
    const tokens=(expression??'').split('|').map(x=>x.trim().toLowerCase()).filter(Boolean)
    return !tokens.length ? items : items.filter(p=>tokens.some(t=>p.name.toLowerCase().includes(t)))
  }
  const usable = (items: Entry[]) => format === 'surge' ? items.filter(x=>x.surge) : items
  const a = usable(filtered(entry,config.aiFilter).map(p=>make('AI入口', p)))
  const b = usable(filtered(regular,config.regularFilter).map(p=>make('普通', p)))
  const v = usable(own.flatMap(n=>{
    const p = normalizeProxy({...((n.clash ?? linkProxy(n.link)) || fromSurge(n.link || '') || {}), name:displayName(n)})
    return p ? [make('VPS',p)] : []
  }))
  if (!a.length || !b.length || !v.length) throw Error('所选客户端有订阅源无兼容节点，未生成不完整配置')
  const chain = (route: 'viaEntry'|'viaRegular', via: string): Entry[] => v.filter(x=>eligibleExit(x.proxy)).map(x=>{
    const e = make(group[route], x.proxy)
    e.proxy['dialer-proxy'] = via
    if (e.surge) e.surge += `, underlying-proxy=${via}`
    return e
  })
  const av = chain('viaEntry',group.entry), bv = chain('viaRegular',group.regular)
  const paths: Record<Route, Entry[]> = {entry:a,regular:b,directVps:v,viaEntry:av,viaRegular:bv}
  if (!paths[config.aiRoute].length || !paths[config.regularRoute].length) throw Error('首选落地路径没有兼容 TCP 节点')
  const all = [...a,...b,...v,...av,...bv]
  const options = ROUTES.filter(r=>paths[r].length)
  // No DIRECT in the AI group. The ordinary group may explicitly select DIRECT,
  // but an upstream failure never silently falls back to it.
  const select = (r: Route, ai: boolean) => [r,...options.filter(k=>k!==r && (!ai || AI_ROUTES.includes(k)))].map(k=>group[k]).concat(ai ? [] : ['DIRECT'])
  const rules = [...new Set([...AI_DOMAINS,...(config.aiDomains??[])].map(x=>x.toLowerCase()))].map(x=>`DOMAIN-SUFFIX,${x},AI`)
  rules.push(...new Set((config.directDomains??[]).map(x=>`DOMAIN-SUFFIX,${x.toLowerCase()},DIRECT`)), 'GEOIP,CN,DIRECT')
  if(format==='clash') return [
    `# PSM orchestration: ${safeName(profileName)}`,
    'mixed-port: 7890','allow-lan: false','mode: rule','log-level: info',
    'dns:', '  enable: true','  enhanced-mode: fake-ip',
    '  default-nameserver: ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]',
    '  nameserver: ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]',
    '  proxy-server-nameserver: ["https://223.5.5.5/dns-query", "https://120.53.53.53/dns-query"]',
    'proxies:',...all.map(e=>'  - '+JSON.stringify(e.proxy)),
    'proxy-groups:',
    '  - '+JSON.stringify({name:'AI',type:'select',proxies:select(config.aiRoute,true)}),
    '  - '+JSON.stringify({name:'普通流量',type:'select',proxies:select(config.regularRoute,false)}),
    ...options.map(r=>'  - '+JSON.stringify({name:group[r],type:'url-test',proxies:paths[r].map(x=>x.name),url:TEST_URL,interval:300,lazy:true})),
    'rules:',...rules.map(r=>'  - '+r),'  - MATCH,普通流量',''
  ].join('\n')
  return [
    `#!MANAGED-CONFIG ${selfUrl}?format=surge interval=43200 strict=false`,
    `# PSM orchestration: ${safeName(profileName)}`,'[General]','loglevel = notify',
    'dns-server = 223.5.5.5, 120.53.53.53',
    'encrypted-dns-server = https://223.5.5.5/dns-query, https://120.53.53.53/dns-query',
    '[Proxy]',...all.map(e=>e.surge!), '[Proxy Group]',
    `AI = select, ${select(config.aiRoute,true).join(', ')}`,
    `普通流量 = select, ${select(config.regularRoute,false).join(', ')}`,
    ...options.map(r=>`${group[r]} = url-test, ${paths[r].map(x=>x.name).join(', ')}, url=${TEST_URL}, interval=300`),
    '[Rule]',...rules,'FINAL,普通流量',''
  ].join('\n')
}
