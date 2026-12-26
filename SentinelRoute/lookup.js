/* ╔══════════════════════════════════════════════════════════════╗
   ║  SENTINEL ROUTE — Network Lookup                            ║
   ║  Domain → IP · Location and owner · Tor/VPN tags             ║
   ╚══════════════════════════════════════════════════════════════╝ */

const NetLookup = (() => {
    // Free services that work over HTTPS and need no key
    const DNS_API = 'https://dns.google/resolve';
    const LOCATION_API = 'https://ipwho.is/';
    const BACKUP_LOCATION_API = 'https://get.geojs.io/v1/ip/geo';
    const EXPOSURE_API = 'https://internetdb.shodan.io/';

    const REQUEST_TIMEOUT_MS = 12000;
    const HTTP_TOO_MANY_REQUESTS = 429;
    const DNS_NAME_NOT_FOUND = 3;
    const DNS_RECORD_TYPES = { A: 1, AAAA: 28 };
    const ANONYMITY_TAGS = ['tor', 'vpn', 'proxy'];

    const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
    const DOMAIN = /^([a-z0-9_-]+\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
    const BAD_INPUT = 'Enter an IP address or a domain such as github.com';

    // Accepts "8.8.8.8", "2606:4700::1111", "github.com" or a pasted link
    function parseTarget(input) {
        const text = input.trim();
        const isBareIPv6 = /^[0-9a-f:.]+$/i.test(text) && text.split(':').length > 2;
        const link = isBareIPv6 ? `http://[${text}]` : /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `http://${text}`;

        let host;
        try {
            host = new URL(link).hostname.replace(/\.$/, '');
        } catch {
            throw new Error(BAD_INPUT);
        }

        if (host.startsWith('[')) return { kind: 'ip', value: host.slice(1, -1) };
        // The URL parser turns "8.8" into 8.0.0.8, so the address must have been typed in full
        if (IPV4.test(host) && text.includes(host)) return { kind: 'ip', value: host };
        if (DOMAIN.test(host)) return { kind: 'domain', value: host };
        throw new Error(BAD_INPUT);
    }

    async function getJSON(url, serviceName) {
        let res;
        try {
            res = await fetch(url, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
        } catch {
            throw new Error(`Could not reach the ${serviceName} service. Check your connection and try again`);
        }
        if (res.status === HTTP_TOO_MANY_REQUESTS) {
            throw new Error(`The free ${serviceName} service has reached its limit for today. Please try again tomorrow`);
        }
        if (!res.ok) throw new Error(`The ${serviceName} service returned an error (${res.status})`);
        return res.json();
    }

    async function resolveDomain(domain) {
        for (const [name, type] of Object.entries(DNS_RECORD_TYPES)) {
            const reply = await getJSON(`${DNS_API}?name=${encodeURIComponent(domain)}&type=${name}`, 'DNS');
            if (reply.Status === DNS_NAME_NOT_FOUND) throw new Error('This domain could not be found');
            const record = (reply.Answer || []).find((answer) => answer.type === type);
            if (record) return record.data;
        }
        throw new Error('This domain has no IP address');
    }

    function describeFailure(message) {
        if (/reserved|private/i.test(message || '')) {
            return 'This is a private or reserved address, so it has no public location';
        }
        return 'No information was found for this address';
    }

    // One flat record, used by the dashboard, the risk rules, the Investigator and the exports
    function toRecord(reply) {
        const network = reply.connection || {};
        const isp = network.isp || network.org || 'Unknown';
        return {
            query: reply.ip,
            country: reply.country || 'Unknown',
            countryCode: reply.country_code || '',
            regionName: reply.region || '',
            city: reply.city || 'Unknown city',
            zip: reply.postal || '',
            lat: reply.latitude,
            lon: reply.longitude,
            timezone: reply.timezone?.id || '',
            isp,
            org: network.org || isp,
            as: network.asn ? `AS${network.asn} ${network.org || isp}` : '',
            networkType: network.type || '',
            hosting: network.type === 'hosting'
        };
    }

    // The backup does not say what kind of network it is, so that stays unknown
    function toBackupRecord(reply) {
        const isp = reply.organization_name || 'Unknown';
        return {
            query: reply.ip,
            country: reply.country || 'Unknown',
            countryCode: reply.country_code || '',
            regionName: reply.region || '',
            city: reply.city || 'Unknown city',
            zip: '',
            lat: Number.parseFloat(reply.latitude),
            lon: Number.parseFloat(reply.longitude),
            timezone: reply.timezone || '',
            isp,
            org: isp,
            as: reply.organization || '',
            networkType: '',
            hosting: false,
            isLimited: true
        };
    }

    async function locateWithBackup(ip) {
        const path = ip ? `/${encodeURIComponent(ip)}` : '';
        return toBackupRecord(await getJSON(`${BACKUP_LOCATION_API}${path}.json`, 'location'));
    }

    async function locate(ip) {
        let reply;
        try {
            reply = await getJSON(LOCATION_API + encodeURIComponent(ip), 'location');
        } catch (err) {
            console.warn('[Lookup] Using the backup location service', err);
            return locateWithBackup(ip);
        }
        if (!reply.success) throw new Error(describeFailure(reply.message));
        return toRecord(reply);
    }

    function requireCoordinates(record) {
        if (Number.isFinite(record.lat) && Number.isFinite(record.lon)) return record;
        throw new Error('No public location is known for this address');
    }

    // The visitor's own approximate location. It uses the backup service to save the main one's daily limit.
    async function locateVisitor() {
        return requireCoordinates(await locateWithBackup(''));
    }

    // Tor, VPN or proxy tags from Shodan. An empty list means "not listed", which is not proof of absence.
    // The lookup still works without this service, so a failure returns null ("could not check").
    async function findAnonymityTags(ip) {
        try {
            const res = await fetch(EXPOSURE_API + encodeURIComponent(ip), {
                signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
            });
            if (res.status === 404) return []; // Shodan has nothing on this address
            if (!res.ok) return null;
            const { tags = [] } = await res.json();
            return tags.filter((tag) => ANONYMITY_TAGS.includes(tag));
        } catch (err) {
            console.warn('[Lookup] Tor/VPN check unavailable', err);
            return null;
        }
    }

    async function lookup(target) {
        const ip = target.kind === 'domain' ? await resolveDomain(target.value) : target.value;
        const [record, anonymityTags] = await Promise.all([locate(ip), findAnonymityTags(ip)]);
        return { ...requireCoordinates(record), anonymityTags };
    }

    return { parseTarget, lookup, locateVisitor };
})();
