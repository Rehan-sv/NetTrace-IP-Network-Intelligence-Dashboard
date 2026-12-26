// Run with: node --test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../SentinelRoute/modules.js', import.meta.url), 'utf8');
const { TLSInspector, AIInvestigator } = vm.runInNewContext(`${source}\n({ TLSInspector, AIInvestigator });`, {});

const NOW = new Date('2026-06-01T00:00:00Z');
const certificate = (changes = {}) => ({
    issued_to: 'example.com',
    issued_by: 'Test CA',
    valid_from: '2026-05-01T00:00:00Z',
    valid_to: '2026-08-01T00:00:00Z',
    alternate_names: ['DNS:example.com', 'DNS:*.example.com'],
    ...changes
});
const check = (changes, domain = 'example.com') =>
    TLSInspector.parseCertificate(certificate(changes), domain, NOW);

test('accepts a current certificate for the right website', () => {
    const cert = check();
    assert.equal(cert.status, 'secure');
    assert.equal(cert.problem, null);
    assert.equal(cert.daysLeft, 61);
});

test('warns when the certificate expires soon', () => {
    assert.equal(check({ valid_to: '2026-06-06T00:00:00Z' }).status, 'warning');
});

test('reports an expired certificate', () => {
    const cert = check({ valid_to: '2026-05-22T00:00:00Z' });
    assert.equal(cert.status, 'error');
    assert.equal(cert.problem, 'Expired 10 days ago');
});

test('reports a certificate that is not valid yet', () => {
    assert.equal(check({ valid_from: '2026-07-01T00:00:00Z' }).problem, 'Not valid yet');
});

test('reports a certificate for another website', () => {
    assert.equal(check({}, 'example.org').problem, 'Issued for a different website');
});

test('a wildcard covers one level of subdomain only', () => {
    assert.equal(check({}, 'www.example.com').status, 'secure');
    assert.equal(check({}, 'a.b.example.com').status, 'error');
});

test('reports a self-signed certificate', () => {
    assert.match(check({ issued_by: 'example.com' }).problem, /^Self-signed/);
});

test('reports a missing expiry date', () => {
    assert.equal(check({ valid_to: undefined }).status, 'error');
});

test('escapes HTML placed in a certificate', () => {
    const sentence = TLSInspector.describe(check({ issued_by: '<img src=x onerror=alert(1)>' }));
    const text = AIInvestigator.formatMessage(sentence);
    assert.ok(!text.includes('<img'));
});
