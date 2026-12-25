import assert from 'node:assert/strict'
import test from 'node:test'
import { surgeLine, renderTemplate } from '../worker/src/templates.ts'
import { clashVia } from '../worker/src/relayed.ts'

const base = {type: 'hysteria2', server: 'example.test', port: 443, password: 'auth-test', sni: 'tls.example.test'}
const plain = 'HY2 = hysteria2, example.test, 443, password=auth-test, sni=tls.example.test, skip-cert-verify=false'

test('plain Hysteria2 remains unchanged', () => assert.equal(surgeLine('HY2', base), plain))
test('Salamander and Gecko preserve the requested obfuscation', () => {
  for (const obfs of ['salamander', 'gecko']) {
    assert.equal(surgeLine('HY2', {...base, obfs, 'obfs-password': 'obfs-test'}), plain + ', ' + obfs + '-password=obfs-test')
  }
})
test('port hopping preserves a PSM range and formats a comma-separated list for Surge', () => {
  assert.equal(surgeLine('HY2', {...base, ports: '20000-20999'}), plain + ', port-hopping=20000-20999')
  assert.equal(surgeLine('HY2', {...base, ports: '443, 20000-20999', 'hop-interval': 45}), plain + ', port-hopping=443;20000-20999, port-hopping-interval=45')
})
test('obfuscation, port hopping, and certificate pinning can coexist', () => {
  const fingerprint = 'a'.repeat(64)
  const line = surgeLine('HY2', {...base, obfs: 'salamander', 'obfs-password': 'obfs-test', ports: '20000-20999', fingerprint, 'skip-cert-verify': true})
  assert.match(line, /skip-cert-verify=false, server-cert-fingerprint-sha256=/)
  assert.match(line, /salamander-password=obfs-test/)
  assert.match(line, /port-hopping=20000-20999/)
})
test('unknown obfuscation or invalid parameter values are still rejected', () => {
  for (const p of [
    {obfs: 'unknown', 'obfs-password': 'test'},
    {obfs: 'salamander'},
    {obfs: 'gecko', 'obfs-password': 'bad, password'},
    {ports: '20000-1'}, {ports: '0'}, {ports: '65536'}, {ports: '443, invalid'},
    {ports: '443', 'hop-interval': '15-30'},
  ]) assert.equal(surgeLine('HY2', {...base, ...p}), null)
})
test('relayed HY2 stays fixed-port, preserving its obfuscation', () => {
  const p = clashVia({...base, ports: '20000-20999', obfs: 'salamander', 'obfs-password': 'obfs-test'}, {host: 'relay.example.test', port: 8443})
  const line = surgeLine('HY2', p)
  assert.match(line, /relay.example.test, 8443/)
  assert.match(line, /salamander-password=obfs-test/)
  assert.doesNotMatch(line, /port-hopping/)
})
test('full Surge template includes both direct nodes and excludes unsupported nodes', () => {
  const nodes = [
    {name: 'hopping', clash: {...base, ports: '20000-20999'}},
    {name: 'obfuscated', clash: {...base, obfs: 'salamander', 'obfs-password': 'obfs-test'}},
    {name: 'unsupported', clash: {...base, obfs: 'unknown', 'obfs-password': 'obfs-test'}},
  ]
  const result = renderTemplate('surge', '[Proxy]\n{{proxies}}\n[Proxy Group]\nPSM = select, {{names}}DIRECT', {name: 'test', selfUrl: 'https://example.test/sub', nodes, displayName: n => n.name, surgeLineOf: () => null})
  assert.match(result, /^hopping = hysteria2,/m)
  assert.match(result, /^obfuscated = hysteria2,/m)
  assert.match(result, /PSM = select, hopping, obfuscated, DIRECT/)
  assert.doesNotMatch(result, /unsupported/)
})
