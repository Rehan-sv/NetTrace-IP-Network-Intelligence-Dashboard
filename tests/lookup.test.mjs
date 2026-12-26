// Run with: node --test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../SentinelRoute/lookup.js', import.meta.url), 'utf8');

const LOCATION = {
    ip: '192.0.2.1', success: true, country: 'India', country_code: 'IN', region: 'Kerala', city: 'Kochi',
    latitude: 9.93, longitude: 76.26, postal: '682001', timezone: { id: 'Asia/Kolkata' },
    connection: { asn: 64500, org: 'Example Org', isp: 'Example ISP', type: 'hosting' }
};

const BACKUP = {
    ip: '192.0.2.1', country: 'India', country_code: 'IN', city: 'Chennai', latitude: '13.08', longitude: '80.27',
    organization: 'AS64500 Example Org', organization_name: 'Example Org'
};

// Loads the module with canned answers instead of the network. A number stands for an HTTP error.
function load({ dns = {}, location = LOCATION, backup = BACKUP, exposure = { tags: [] } } = {}) {
    const requested = [];
    const fetch = async (url) => {
        requested.push(url);
        const { host, searchParams } = new URL(url);
        const answers = {
            'dns.google': dns[searchParams.get('type')] ?? { Status: 0 },
            'ipwho.is': location,
            'get.geojs.io': backup,
            'internetdb.shodan.io': exposure
        };
        const answer = answers[host];
        if (answer instanceof Error) throw answer;
        return typeof answer === 'number'
            ? { ok: false, status: answer }
            : { ok: true, status: 200, json: async () => answer };
    };
    const quiet = { warn() {} };
    const NetLookup = vm.runInNewContext(`${source}\nNetLookup;`, { fetch, URL, AbortSignal, console: quiet });
    return { NetLookup, requested };
}

const parse = (input) => ({ ...load().NetLookup.parseTarget(input) });
const ip = { kind: 'ip', value: '192.0.2.1' };
const domain = { kind: 'domain', value: 'example.com' };

test('recognises addresses, domains and pasted links', () => {
    assert.deepEqual(parse(' 8.8.8.8 '), { kind: 'ip', value: '8.8.8.8' });
    assert.deepEqual(parse('2606:4700:4700::1111'), { kind: 'ip', value: '2606:4700:4700::1111' });
    assert.deepEqual(parse('GitHub.com'), { kind: 'domain', value: 'github.com' });
    assert.deepEqual(parse('https://www.amrita.edu/about?x=1'), { kind: 'domain', value: 'www.amrita.edu' });
    assert.deepEqual(parse('http://8.8.8.8:8080/a'), { kind: 'ip', value: '8.8.8.8' });
    assert.deepEqual(parse('münchen.de'), { kind: 'domain', value: 'xn--mnchen-3ya.de' });
});

test('rejects input that is not an address or a domain', () => {
    for (const input of ['hello', '8.8', '12345', '999.1.1.1', 'two words', 'a@b', '<b>']) {
        assert.throws(() => load().NetLookup.parseTarget(input), /Enter an IP address/, input);
    }
});

test('turns the location reply into one record', async () => {
    const record = await load().NetLookup.lookup(ip);
    assert.equal(record.as, 'AS64500 Example Org');
    assert.equal(record.city, 'Kochi');
    assert.equal(record.hosting, true);
    assert.equal(record.anonymityTags.length, 0);
});

test('follows an alias to the address behind a domain', async () => {
    const dns = { A: { Status: 0, Answer: [{ type: 5, data: 'alias.example.' }, { type: 1, data: '192.0.2.7' }] } };
    const { NetLookup, requested } = load({ dns });
    await NetLookup.lookup(domain);
    assert.ok(requested.includes('https://ipwho.is/192.0.2.7'));
});

test('uses IPv6 when a domain has no IPv4 address', async () => {
    const { NetLookup, requested } = load({ dns: { AAAA: { Status: 0, Answer: [{ type: 28, data: '2001:db8::1' }] } } });
    await NetLookup.lookup(domain);
    assert.ok(requested.includes('https://ipwho.is/2001%3Adb8%3A%3A1'));
});

test('explains the common failures in plain words', async () => {
    const fails = (answers, target, message) => assert.rejects(load(answers).NetLookup.lookup(target), message);
    await fails({ dns: { A: { Status: 3 } } }, domain, /could not be found/);
    await fails({}, domain, /has no IP address/);
    await fails({ location: { success: false, message: 'Reserved range' } }, ip, /private or reserved/);
    await fails({ location: 429, backup: 429 }, ip, /limit for today/);
    await fails({ location: 500, backup: 500 }, ip, /returned an error \(500\)/);
    await fails({ location: new Error('offline'), backup: new Error('offline') }, ip, /Could not reach the location service/);
    await fails({ location: { ...LOCATION, latitude: undefined } }, ip, /No public location is known/);
});

test('uses the backup service when the main one has reached its limit', async () => {
    const record = await load({ location: 429 }).NetLookup.lookup(ip);
    assert.equal(record.city, 'Chennai');
    assert.equal(record.lat, 13.08);
    assert.equal(record.as, 'AS64500 Example Org');
    assert.equal(record.networkType, '');
    assert.equal(record.isLimited, true);
});

test('does not use the backup when the address itself is the problem', async () => {
    const { NetLookup, requested } = load({ location: { success: false, message: 'Reserved range' } });
    await assert.rejects(NetLookup.lookup(ip));
    assert.ok(!requested.some((url) => url.includes('geojs')));
});

test('reports Tor, VPN and proxy tags only', async () => {
    const record = await load({ exposure: { tags: ['self-signed', 'tor'] } }).NetLookup.lookup(ip);
    assert.deepEqual([...record.anonymityTags], ['tor']);
});

test('separates "not listed" from "could not check"', async () => {
    const tags = async (exposure) => (await load({ exposure }).NetLookup.lookup(ip)).anonymityTags;
    assert.equal((await tags(404)).length, 0);
    assert.equal(await tags(500), null);
    assert.equal(await tags(new Error('offline')), null);
});
