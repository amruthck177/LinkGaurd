import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIp, unshortenUrl, resolveDns } from '../engine/resolver.js';

const publicRecord = { address: '8.8.8.8', family: 4 };
const internalRecord = { address: '127.0.0.1', family: 4 };
const noNetwork = () => { throw Error('Unexpected network request'); };
const goodResponse = { statusCode: 200, headers: {} };

test('public address classification rejects IPv4, IPv6 and invalid non-public addresses', () => {
  for (const address of ['0.0.0.0', '10.0.0.1', '127.1.2.3', '169.254.0.1', '172.16.2.3', '192.168.0.1',
    '100.64.0.1', '192.0.2.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '::1', '::ffff:127.0.0.1',
    'fe80::1', 'fd00::1', '2001:db8::1', '2002::1', '', 'invalid']) assert.equal(isPrivateIp(address), true);
  for (const address of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111']) assert.equal(isPrivateIp(address), false);
});

test('private literals, credentials, unsupported schemes and nonstandard ports never call HTTP', async () => {
  let requests = 0;
  const request = () => { requests++; return goodResponse; };
  for (const url of ['http://127.0.0.1/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/',
    'https://user:pass@example.com/', 'ftp://example.com/', 'http://example.com:8080/']) {
    assert.equal((await unshortenUrl(url, 3, { lookup: noNetwork, request })).success, false);
  }
  assert.equal(requests, 0);
});

test('DNS errors, empty records and mixed public/private records fail closed', async () => {
  let requests = 0;
  const request = () => { requests++; return goodResponse; };
  for (const lookup of [async () => { throw Error('test DNS failure'); }, async () => [],
    async () => [publicRecord, internalRecord], async () => [publicRecord, { address: 'fd00::1', family: 6 }]]) {
    assert.equal((await unshortenUrl('https://example.com/', 3, { lookup, request })).success, false);
  }
  assert.equal(requests, 0);
});

test('pinned request receives the exact validated address and original host', async () => {
  let lookups = 0;
  const result = await unshortenUrl('https://example.com/', 3, {
    lookup: async (host, options) => { lookups++; assert.equal(host, 'example.com'); assert.equal(options.all, true); return [publicRecord]; },
    request: async (url, record) => { assert.equal(url.hostname, 'example.com'); assert.equal(record, publicRecord); return goodResponse; },
  });
  assert.equal(result.success, true);
  assert.equal(lookups, 1);
});

test('each redirect is checked against the address policy again', async () => {
  let requests = 0;
  const result = await unshortenUrl('https://example.com/', 3, {
    lookup: async host => host === 'example.com' ? [publicRecord] : [internalRecord],
    request: async () => { requests++; return { statusCode: 302, headers: { location: 'http://other.example/' } }; },
  });
  assert.equal(result.success, false);
  assert.equal(requests, 1);
});

test('relative redirects work and a pending final redirect is not treated as success', async () => {
  let requests = 0;
  const result = await unshortenUrl('https://example.com/', 3, {
    lookup: async () => [publicRecord],
    request: async () => ++requests === 1 ? { statusCode: 302, headers: { location: '/next' } } : goodResponse,
  });
  assert.equal(result.success, true);
  assert.equal(result.finalUrl, 'https://example.com/next');
  const capped = await unshortenUrl('https://example.com/', 1, {
    lookup: async () => [publicRecord],
    request: async () => ({ statusCode: 302, headers: { location: '/next' } }),
  });
  assert.equal(capped.success, false);
  assert.equal(capped.maxHopsReached, true);
});

test('DNS enrichment reports both address families without performing HTTP', async () => {
  const result = await resolveDns('example.com', async () => [publicRecord, { address: 'fd00::1', family: 6 }]);
  assert.equal(result.resolved, true);
  assert.equal(result.records.length, 2);
  assert.equal(result.isPrivateRange, true);
});
