/* ╔══════════════════════════════════════════════════════════════╗
   ║  SENTINEL ROUTE — AI Investigator & TLS Inspector Modules   ║
   ╚══════════════════════════════════════════════════════════════╝ */

// ─────────── TLS / SSL Certificate Inspector ───────────
const TLSInspector = (() => {
    const CERTIFICATE_API = 'https://networkcalc.com/api/security/certificate/';
    const REQUEST_TIMEOUT_MS = 20000;
    const EXPIRY_WARNING_DAYS = 14;
    const MS_PER_DAY = 1000 * 60 * 60 * 24;
    const MAX_NAMES_SHOWN = 10;

    const LOOKUP_ERRORS = {
        HOST_NOT_RESOLVED: 'This domain could not be found',
        TIMEOUT: 'The website did not answer in time'
    };

    let cachedCert = null;
    let latestRequest = 0;

    function isDomain(input) {
        const domainRegex = /^(?!:\/\/)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/;
        const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
        return domainRegex.test(input.trim()) && !ipRegex.test(input.trim());
    }

    // Names inside a certificate are chosen by whoever made it, so never trust them as HTML.
    function escapeHTML(value) {
        const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
        return String(value ?? '').replace(/[&<>"']/g, (char) => entities[char]);
    }

    function nameMatches(name, domain) {
        const pattern = name.toLowerCase();
        const host = domain.toLowerCase();
        if (!pattern.startsWith('*.')) return pattern === host;
        return host.split('.').slice(1).join('.') === pattern.slice(2);
    }

    function findProblem({ names, domain, subject, issuer, daysLeft, notBefore, now }) {
        if (daysLeft === null) return 'The certificate has no readable expiry date';
        if (daysLeft < 0) return `Expired ${Math.abs(daysLeft)} days ago`;
        if (notBefore && notBefore > now) return 'Not valid yet';
        if (!names.some((name) => nameMatches(name, domain))) return 'Issued for a different website';
        if (issuer && issuer === subject) return 'Self-signed, not from a certificate authority';
        return null;
    }

    async function requestCertificate(domain) {
        const res = await fetch(CERTIFICATE_API + encodeURIComponent(domain), {
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });
        const data = await res.json().catch(() => ({}));
        if (data.status !== 'OK' || !data.certificate) {
            throw new Error(LOOKUP_ERRORS[data.status] || `Certificate lookup failed (${data.status || res.status})`);
        }
        return data.certificate;
    }

    async function fetchCertificate(input) {
        const domain = input.trim();
        const request = ++latestRequest;
        const tlsSection = document.getElementById('tls-section');
        const tlsBody = document.getElementById('tls-body');

        tlsSection.style.display = 'block';
        tlsBody.innerHTML = `
            <div class="intel-placeholder">
                <div class="ai-typing-indicator"><span></span><span></span><span></span></div>
                <p>Reading TLS certificate…</p>
            </div>`;

        try {
            const cert = parseCertificate(await requestCertificate(domain), domain);
            if (request !== latestRequest) return null; // a newer lookup has started
            cachedCert = cert;
            renderTLS(cert);
            return cert;
        } catch (err) {
            if (request !== latestRequest) return null;
            console.error('[TLS Inspector]', err);
            cachedCert = null;
            const message = err.name === 'TimeoutError' ? LOOKUP_ERRORS.TIMEOUT : err.message;
            tlsBody.innerHTML = `
                <div class="intel-group">
                    <div class="intel-row">
                        <span class="intel-key">Status</span>
                        <span class="intel-val danger">⚠ ${escapeHTML(message)}</span>
                    </div>
                </div>`;
            return null;
        }
    }

    function parseCertificate(certificate, domain, now = new Date()) {
        const toDate = (value) => {
            const date = new Date(value);
            return value && !Number.isNaN(date.getTime()) ? date : null;
        };
        const notBefore = toDate(certificate.valid_from);
        const notAfter = toDate(certificate.valid_to);
        const daysLeft = notAfter ? Math.floor((notAfter - now) / MS_PER_DAY) : null;
        const subject = certificate.issued_to || '';
        const issuer = certificate.issued_by || '';
        const altNames = (certificate.alternate_names || []).map((name) => name.replace(/^DNS:/, ''));
        const names = altNames.length > 0 ? altNames : [subject];

        const problem = findProblem({ names, domain, subject, issuer, daysLeft, notBefore, now });
        const expiresSoon = !problem && daysLeft < EXPIRY_WARNING_DAYS;

        return {
            domain,
            subject: subject || domain,
            issuer: issuer || 'Unknown',
            validFrom: notBefore ? notBefore.toLocaleDateString() : 'Unknown',
            expiration: notAfter ? notAfter.toLocaleDateString() : 'Unknown',
            daysLeft,
            problem,
            status: problem ? 'error' : expiresSoon ? 'warning' : 'secure',
            sans: altNames
        };
    }

    function renderNames(names) {
        if (names.length === 0) return '';
        const shown = names.slice(0, MAX_NAMES_SHOWN)
            .map((name) => `<div class="tls-san-item">› ${escapeHTML(name)}</div>`).join('');
        const more = names.length > MAX_NAMES_SHOWN
            ? `<div class="tls-san-item" style="color:var(--text-dim)">…and ${names.length - MAX_NAMES_SHOWN} more</div>` : '';
        return `<div class="intel-row" style="flex-direction:column;align-items:flex-start;gap:4px;">
                <span class="intel-key">Covers (${names.length})</span>
                <div class="tls-san-list">${shown}${more}</div>
               </div>`;
    }

    function renderTLS(cert) {
        const statusLabel = { secure: '✓ VALID', warning: '⚠ EXPIRES SOON', error: '✕ PROBLEM FOUND' }[cert.status];
        const row = (key, value, cls = '') =>
            `<div class="intel-row"><span class="intel-key">${key}</span><span class="intel-val ${cls}">${escapeHTML(value)}</span></div>`;

        document.getElementById('tls-body').innerHTML = `
            <div class="intel-group" style="animation-delay:0s">
                <div style="margin-bottom:12px;"><span class="tls-badge ${cert.status}">${statusLabel}</span></div>
                ${cert.problem ? row('Problem', cert.problem, 'danger') : ''}
                ${row('Issued To', cert.subject, 'highlight')}
                ${row('Issuer', cert.issuer)}
                ${row('Valid From', cert.validFrom)}
                ${row('Expires', cert.expiration)}
                ${cert.problem ? '' : row('Days Left', cert.daysLeft, cert.status === 'warning' ? 'danger' : '')}
                ${renderNames(cert.sans)}
            </div>`;
    }

    function getCachedCert() { return cachedCert; }
    function clear() {
        latestRequest++;
        cachedCert = null;
        const s = document.getElementById('tls-section');
        if (s) s.style.display = 'none';
    }

    // One plain sentence for the Investigator chat
    function describe(cert) {
        const issuer = escapeHTML(cert.issuer);
        if (cert.status === 'error') return `🚨 The TLS certificate has a problem: **${escapeHTML(cert.problem)}**. Issuer: ${issuer}.`;
        if (cert.status === 'warning') return `⚠️ The TLS certificate expires in **${cert.daysLeft} days**. Issuer: ${issuer}.`;
        return `The TLS certificate is **valid**, issued by **${issuer}**, and expires on ${cert.expiration} (${cert.daysLeft} days left).`;
    }

    return { isDomain, fetchCertificate, parseCertificate, describe, getCachedCert, clear };
})();


// ─────────── AI Investigation Assistant ───────────
const AIInvestigator = (() => {
    const chatBody = () => document.getElementById('ai-chat-body');
    let investigationContext = null;

    // Known cloud/hosting providers for classification
    const CLOUD_PROVIDERS = [
        { pattern: /amazon|aws|ec2/i, name: 'Amazon AWS' },
        { pattern: /google|gcp|goog/i, name: 'Google Cloud' },
        { pattern: /microsoft|azure/i, name: 'Microsoft Azure' },
        { pattern: /digitalocean/i, name: 'DigitalOcean' },
        { pattern: /linode|akamai/i, name: 'Linode/Akamai' },
        { pattern: /cloudflare/i, name: 'Cloudflare' },
        { pattern: /ovh/i, name: 'OVH' },
        { pattern: /hetzner/i, name: 'Hetzner' },
        { pattern: /vultr/i, name: 'Vultr' },
        { pattern: /contabo/i, name: 'Contabo' },
        { pattern: /hostinger/i, name: 'Hostinger' },
        { pattern: /godaddy/i, name: 'GoDaddy' },
        { pattern: /alibaba|aliyun/i, name: 'Alibaba Cloud' },
        { pattern: /oracle/i, name: 'Oracle Cloud' },
        { pattern: /rackspace/i, name: 'Rackspace' },
    ];

    const ISP_RESIDENTIAL = [
        /comcast|xfinity/i, /at&t|att\b/i, /verizon/i, /spectrum|charter/i,
        /cox\b/i, /frontier/i, /centurylink/i, /vodafone/i, /orange\b/i,
        /telefonica|movistar/i, /bt\b|british telecom/i, /airtel/i, /jio/i,
        /bsnl/i, /tata\b/i, /t-mobile|tmobile/i, /sprint/i,
    ];

    function classifyInfrastructure(isp, org, hosting, mobile) {
        const combined = `${isp} ${org}`.toLowerCase();
        for (const cp of CLOUD_PROVIDERS) {
            if (cp.pattern.test(combined)) return { type: 'cloud', provider: cp.name };
        }
        if (hosting) return { type: 'datacenter', provider: org || isp };
        if (mobile) return { type: 'mobile', provider: isp };
        for (const re of ISP_RESIDENTIAL) {
            if (re.test(combined)) return { type: 'residential', provider: isp };
        }
        if (/hosting|server|data.?center|colocation|colo\b/i.test(combined)) {
            return { type: 'datacenter', provider: org || isp };
        }
        return { type: 'isp', provider: isp };
    }

    function generateAnalysis(data, risk, tlsCert) {
        const infra = classifyInfrastructure(data.isp, data.org, data.hosting, data.mobile);
        const parts = [];

        // Infrastructure ownership
        parts.push(`📡 **Infrastructure Analysis:**`);
        if (infra.type === 'cloud') {
            parts.push(`This IP (${data.query}) belongs to **${infra.provider}** cloud infrastructure located in **${data.city}, ${data.country}**. As a cloud data center network, this address likely hosts websites, APIs, VPN endpoints, or containerized services.`);
        } else if (infra.type === 'datacenter') {
            parts.push(`This IP (${data.query}) is registered to **${infra.provider}** — a data center/hosting provider in **${data.city}, ${data.country}**. The server likely hosts web services, mail servers, or application backends.`);
        } else if (infra.type === 'mobile') {
            parts.push(`This IP (${data.query}) belongs to mobile carrier **${infra.provider}** in **${data.city}, ${data.country}**. This is a cellular network address, typically assigned to mobile devices dynamically.`);
        } else if (infra.type === 'residential') {
            parts.push(`This IP (${data.query}) is a residential connection from **${infra.provider}** in **${data.city}, ${data.country}**. This suggests a home user or small office environment.`);
        } else {
            parts.push(`This IP (${data.query}) is operated by **${infra.provider}** in **${data.city}, ${data.country}** (ASN: ${data.as || 'N/A'}).`);
        }

        // Proxy/VPN detection
        if (data.proxy) {
            parts.push(`\n🛡️ **Anonymization Detected:** This IP is flagged as a proxy or VPN exit node. The true origin of traffic through this IP may be obfuscated.`);
        }

        // Risk assessment
        parts.push(`\n⚡ **Threat Assessment:** Risk score is **${risk.score}/100 (${risk.level})**.`);
        if (risk.reasons.length > 0) {
            parts.push(`Flags: ${risk.reasons.join('; ')}.`);
        } else {
            parts.push(`No significant threat indicators were detected.`);
        }

        // TLS analysis
        if (tlsCert) {
            parts.push(`\n🔒 **TLS Security:**`);
            parts.push(TLSInspector.describe(tlsCert));
        }

        return parts.join('\n');
    }

    function addMessage(role, text) {
        const body = chatBody();
        const welcome = body.querySelector('.ai-welcome-msg');
        if (welcome && role === 'assistant') welcome.remove();

        const now = new Date();
        const time = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const msgDiv = document.createElement('div');
        msgDiv.className = `ai-msg ${role}`;

        const avatar = role === 'assistant' ? 'AI' : 'YOU';
        // Convert **bold** markdown to <strong> tags
        const formatted = text.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>').replace(/\n/g, '<br>');

        msgDiv.innerHTML = `
            <div class="ai-msg-avatar">${avatar}</div>
            <div class="ai-msg-content">
                <p>${formatted}</p>
                <span class="ai-msg-time">${time}</span>
            </div>`;
        body.appendChild(msgDiv);
        body.scrollTop = body.scrollHeight;
    }

    function showTyping() {
        const body = chatBody();
        const typing = document.createElement('div');
        typing.className = 'ai-msg assistant';
        typing.id = 'ai-typing';
        typing.innerHTML = `
            <div class="ai-msg-avatar">AI</div>
            <div class="ai-msg-content">
                <div class="ai-typing-indicator"><span></span><span></span><span></span></div>
            </div>`;
        body.appendChild(typing);
        body.scrollTop = body.scrollHeight;
    }

    function hideTyping() {
        const t = document.getElementById('ai-typing');
        if (t) t.remove();
    }

    async function onInvestigationComplete(data, risk, tlsCert) {
        investigationContext = { data, risk, tlsCert };
        
        // Expand AI panel if collapsed
        const panel = document.getElementById('ai-panel');
        if (panel.classList.contains('collapsed')) {
            panel.classList.remove('collapsed');
        }
        if (panel.classList.contains('hidden')) {
            panel.classList.remove('hidden');
            document.getElementById('ai-toggle-btn').classList.add('active');
        }

        showTyping();
        await new Promise(r => setTimeout(r, 1200));
        hideTyping();

        const analysis = generateAnalysis(data, risk, tlsCert);
        addMessage('assistant', analysis);
    }

    function handleUserQuery(query) {
        if (!query.trim()) return;
        addMessage('user', query);

        showTyping();
        setTimeout(() => {
            hideTyping();
            const response = processQuery(query);
            addMessage('assistant', response);
        }, 800);
    }

    function processQuery(query) {
        const q = query.toLowerCase();
        const ctx = investigationContext;

        if (!ctx) {
            return 'No investigation data available yet. Please run an investigation first by entering an IP or domain in the search bar.';
        }

        const { data, risk, tlsCert } = ctx;

        if (q.includes('ip') || q.includes('address')) {
            return `The target IP is **${data.query}**, located in **${data.city}, ${data.country}** (${data.regionName}). Coordinates: ${data.lat}, ${data.lon}.`;
        }
        if (q.includes('isp') || q.includes('provider') || q.includes('who owns')) {
            return `The ISP is **${data.isp}**. The registered organization is **${data.org}**. ASN: **${data.as || 'N/A'}**.`;
        }
        if (q.includes('risk') || q.includes('threat') || q.includes('danger') || q.includes('suspicious')) {
            if (risk.score > 50) {
                return `⚠️ This target has a **${risk.level}** threat level (${risk.score}/100). Flags: ${risk.reasons.join(', ')}.`;
            }
            return `The threat level is **${risk.level}** (${risk.score}/100). ${risk.reasons.length ? 'Flags: ' + risk.reasons.join(', ') + '.' : 'No significant threats detected.'}`;
        }
        if (q.includes('vpn') || q.includes('proxy') || q.includes('tor')) {
            return data.proxy ? '🛡️ Yes, this IP is flagged as a **proxy/VPN** exit node. Traffic origin may be masked.' : 'No proxy or VPN indicators were detected for this IP.';
        }
        if (q.includes('tls') || q.includes('ssl') || q.includes('cert') || q.includes('https')) {
            if (!tlsCert) return 'No TLS certificate data available. Certificates are only checked for domain lookups.';
            return `🔒 ${TLSInspector.describe(tlsCert)}`;
        }
        if (q.includes('location') || q.includes('where') || q.includes('country') || q.includes('city')) {
            return `📍 The target is geolocated to **${data.city}, ${data.regionName}, ${data.country}**. Timezone: ${data.timezone}.`;
        }
        if (q.includes('cloud') || q.includes('hosting') || q.includes('datacenter') || q.includes('data center')) {
            const infra = classifyInfrastructure(data.isp, data.org, data.hosting, data.mobile);
            return `Infrastructure type: **${infra.type}** (Provider: **${infra.provider}**). ${data.hosting ? 'This is confirmed as a hosting/data center IP.' : 'This does not appear to be a hosting IP.'}`;
        }
        if (q.includes('summary') || q.includes('report') || q.includes('analyze') || q.includes('full')) {
            return generateAnalysis(data, risk, tlsCert);
        }
        if (q.includes('help')) {
            return 'You can ask me about: **IP address**, **ISP/owner**, **risk/threat level**, **VPN/proxy**, **TLS/SSL certificate**, **location**, **cloud/hosting**, or request a full **summary**.';
        }

        return `I can help with investigation queries. Try asking about the **IP**, **ISP**, **risk level**, **TLS certificate**, **location**, or **infrastructure type**. Type "help" for a list of topics.`;
    }

    function clear() {
        investigationContext = null;
        const body = chatBody();
        if (body) {
            body.innerHTML = `
                <div class="ai-welcome-msg">
                    <div class="ai-msg assistant">
                        <div class="ai-msg-avatar">AI</div>
                        <div class="ai-msg-content">
                            <p>Hello, I'm your AI Investigation Assistant. I'll analyze targets and provide intelligence insights when you run an investigation.</p>
                            <span class="ai-msg-time">System</span>
                        </div>
                    </div>
                </div>`;
        }
    }

    return { onInvestigationComplete, handleUserQuery, addMessage, clear };
})();
