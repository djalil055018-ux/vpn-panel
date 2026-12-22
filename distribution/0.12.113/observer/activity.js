import crypto from 'crypto';

// Access-log phase only. Never persist a URL, token, IP address or user agent.
function event(r) {
    try {
        if (r.method !== 'GET' || String(r.variables.status) !== '200' ||
            !r.variables.pauk_activity_origin || r.variables.pauk_activity_relay === '1') return '';
        const mime = String(r.variables.sent_http_content_type || '').toLowerCase();
        if (mime.indexOf('text/html') !== -1 || mime.indexOf('image/') === 0) return '';
        const ua = String(r.headersIn['User-Agent'] || '');
        const app = /(INCY|Happ|Hiddify|v2RayTun|v2rayNG|v2rayN|Neko|Clash|Mihomo|sing-box|Stash|Shadowrocket)/i.test(ua);
        if (/PAUK-(?:Probe|Health|Migration-Test)/i.test(ua)) return '';
        if (!app && (/text\/html/i.test(String(r.headersIn.Accept || '')) || r.headersIn.RSC === '1')) return '';
        if (/^(browser|info)$/i.test(String(r.args.format || '')) || /\/(?:browser|info)\/?$/i.test(String(r.variables.uri))) return '';
        const match = /^\/(?:sub|api\/v1\/public\/imported-subscriptions)\/([A-Za-z0-9_-]{16,128})(?:\/[A-Za-z0-9_-]+)?$/.exec(String(r.variables.uri));
        if (!match) return '';
        const token = match[1];
        const hash = crypto.createHash('sha256').update(token).digest('hex');
        let native = '';
        if (token.length === 75) {
            const raw = Buffer.from(token.replace(/-/g, '+').replace(/_/g, '/') + '=', 'base64');
            if (raw.length === 56) native = crypto.createHash('sha256').update(raw).digest('hex');
        }
        return JSON.stringify({t: Number(r.variables.msec), h: hash, n: native, origin: String(r.variables.pauk_activity_origin)});
    } catch (error) {
        // An observation failure must not expose a token in an Nginx error log
        // or affect the profile response that has already been delivered.
        return '';
    }
}

export default {event};
