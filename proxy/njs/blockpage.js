/*
 * Our own page for a WAF refusal.
 *
 * Every refusal nginx itself makes -- reputation, country, maintenance,
 * an access rule -- already goes through error_page and gets the
 * styled page. A WAF block does not: the attachment finalises the
 * request inside its own module and writes a 274 KB vendor page, so
 * nginx's error_page chain never sees it. The policy asks for
 * `response-code-only`; the attachment ignores that and sends the page
 * anyway.
 *
 * What it DOES do is use nginx's normal output chain, which means a
 * body filter can replace what it wrote. That is what this is.
 *
 * Two filters, not one. A body filter alone leaves the original
 * Content-Length in the headers -- 274179 announced, seventeen bytes
 * delivered -- which is malformed HTTP: measured here, curl reported a
 * transfer error and a stricter client would wait for the rest. The
 * header filter corrects the length before the headers go out, so the
 * two always agree.
 */

/* ASCII only. Content-Length counts bytes and String.length counts
 * characters, and the two part company the moment a curly quote or a
 * non-breaking space is pasted in -- producing exactly the malformed
 * response this file exists to avoid. */
function build(eventID, requestID) {
    var ref = eventID || requestID || "none";
    return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
        '<meta name="viewport" content="width=device-width,initial-scale=1">' +
        '<meta name="robots" content="noindex,nofollow">' +
        '<title>Request refused</title><style>' +
        ':root{--bg:#F7F9FB;--fg:#0E1B2A;--dim:#5B6B7F;--rule:#DCE3EB;--card:#FFF}' +
        '@media(prefers-color-scheme:dark){:root{--bg:#0B1220;--fg:#E7EDF4;' +
        '--dim:#93A3B5;--rule:#1E2A3C;--card:#111A2B}}' +
        'html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);' +
        'font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}' +
        '.w{min-height:100%;display:flex;align-items:center;justify-content:center;padding:24px}' +
        '.c{max-width:520px;width:100%;background:var(--card);border:1px solid var(--rule);' +
        'border-radius:14px;padding:28px}' +
        '.code{font:600 13px/1 ui-monospace,SFMono-Regular,Menlo,monospace;' +
        'letter-spacing:.14em;color:var(--dim);text-transform:uppercase}' +
        'h1{font-size:21px;margin:12px 0 8px;letter-spacing:-.02em}' +
        'p{margin:0 0 14px;color:var(--dim)}' +
        '.mk{display:block;margin:0 0 14px}' +
        '.r{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--dim);' +
        'border-top:1px solid var(--rule);padding-top:12px;word-break:break-all}' +
        '</style></head><body><div class="w"><div class="c">' +
        '<svg class="mk" viewBox="0 0 48 48" width="34" height="34" aria-hidden="true">' +
        '<path d="M24 4.5 44 13.5 24 22.5 4 13.5z" fill="#8FB4DC"/>' +
        '<path d="M24 26.2 44 17.2v6.1L24 32.3 4 23.3v-6.1z" fill="#2FB3AE"/>' +
        '<path d="M24 36 44 27v6.1L24 42.1 4 33.1V27z" fill="#E5A93C"/>' +
        '</svg>' +
        '<div class="code">403 &middot; refused</div>' +
        '<h1>That request was refused</h1>' +
        '<p>It matched a rule that protects this site. If you were doing something ' +
        'ordinary, this is worth reporting &mdash; quote the reference below and it ' +
        'can be looked up exactly.</p>' +
        '<div class="r">reference: ' + ref + '</div>' +
        '</div></div></body></html>';
}

/* Only the attachment's own blocks.
 *
 * X-Event-ID is set by the attachment and by nothing else here, so it
 * distinguishes a WAF block from the 403s nginx already handles
 * properly -- which must be left alone, since they are already our
 * page and replacing them would strip their own reference. */
function isWAFBlock(r) {
    return r.status === 403 && !!r.headersOut["X-Event-ID"];
}

function header(r) {
    if (!isWAFBlock(r)) { return; }
    var body = build(r.headersOut["X-Event-ID"], r.variables.request_id);
    r.variables.rpm_block_body = body;
    r.headersOut["Content-Length"] = String(body.length);
    r.headersOut["Content-Type"] = "text/html; charset=utf-8";
    /* A refusal must not be cached by anything in front of us: the next
     * visitor is a different request and may not be refused. */
    r.headersOut["Cache-Control"] = "no-store";
}

function body(r, data, flags) {
    if (!isWAFBlock(r)) { r.sendBuffer(data, flags); return; }
    /* Swallow the vendor page entirely, then send ours once, at the end.
     * Sending on each buffer would repeat it for every chunk of the
     * 274 KB being discarded. */
    if (flags.last) {
        r.sendBuffer(r.variables.rpm_block_body || "", flags);
    } else {
        r.sendBuffer("", flags);
    }
}

export default { header, body };
