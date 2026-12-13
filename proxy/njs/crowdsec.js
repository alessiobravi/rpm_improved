/*
 * CrowdSec remediation for stock nginx, in njs.
 *
 * Why ours rather than the official bouncer: that one is Lua, and running it
 * here would mean adding the Lua module plus vendoring three third-party
 * libraries (lua-resty-http, resty.string, the bouncer itself) because
 * Alpine packages resty.string only for the Lua-bundled flavour. njs is
 * already in our image as a distribution package, and js_shared_dict_zone,
 * js_periodic and js_set are all supported by it -- verified against
 * nginx 1.30.8 with nginx-mod-http-js 1.30.8-r0.
 *
 * Design decisions worth knowing before relying on this:
 *
 *  - It FAILS OPEN. If the local API is unreachable the cached decisions keep
 *    working and new ones simply stop arriving; traffic is never refused
 *    because the decision service is down. A reputation layer that takes the
 *    site offline when it breaks is worse than no reputation layer.
 *
 *  - Decisions are held in a shared dictionary keyed by exact address. The
 *    local API also issues RANGE decisions; those are expanded only for
 *    prefixes small enough to be worth it (/24 and longer for IPv4) and are
 *    otherwise recorded as skipped and reported, rather than silently
 *    ignored. Pretending to enforce a /8 we did not expand would be the
 *    worst of both.
 *
 *  - The address checked is $remote_addr, which is the real client only when
 *    trusted proxies are configured. That is the same prerequisite as every
 *    other address rule here.
 */

var POLL_SECONDS = 10;

// Expanding anything larger than this costs more memory than it is worth; a
// /16 would be 65k entries per decision.
var MAX_IPV4_PREFIX_ENTRIES = 256; // a /24

function key(ip) {
    return ip;
}

/* ------------------------------------------------------------- checking */

/*
 * banned is bound to a variable, so it runs only where the configuration
 * asks for it. Returning "1"/"0" rather than a boolean because an nginx
 * variable is a string and an empty one is falsy -- "0" is TRUE in nginx's
 * `if`, so the caller must compare explicitly.
 */
function banned(r) {
    try {
        var v = ngx.shared.cs_decisions.get(key(r.variables.remote_addr));
        return v ? v : "";
    } catch (e) {
        return ""; // never refuse traffic because our own lookup failed
    }
}

/* -------------------------------------------------------------- polling */

async function poll(s) {
    var dict = ngx.shared.cs_decisions;
    var first = !dict.get("__started__");
    // njs only sees variables nginx declares with `env`; see nginx.conf.
    var url = process.env.CS_LAPI_URL;
    var apiKey = process.env.CS_API_KEY;

    if (!url || !apiKey) {
        return; // not configured; nothing to do and nothing to complain about
    }

    var endpoint = url + "/v1/decisions/stream?startup=" + (first ? "true" : "false");
    try {
        var reply = await ngx.fetch(endpoint, {
            headers: { "X-Api-Key": apiKey },
            // Short: this runs on a timer and a slow API must not pile up.
            // njs has no per-request timeout here, so the API side is
            // expected to answer promptly.
        });
        if (reply.status !== 200) {
            ngx.log(ngx.WARN, "crowdsec: local API returned " + reply.status);
            return;
        }
        var body = await reply.json();
        applyStream(dict, body);
        dict.set("__started__", "1");
    } catch (e) {
        // Fail open, and say so once per poll rather than per request.
        ngx.log(ngx.WARN, "crowdsec: cannot reach the local API: " + e.message +
                " (existing decisions still apply)");
    }
}

function applyStream(dict, body) {
    var added = 0, removed = 0, skipped = 0;

    var del = body.deleted || [];
    for (var i = 0; i < del.length; i++) {
        var dv = del[i].value;
        if (dv.indexOf("/") < 0) {
            dict.delete(key(dv));
            removed++;
        } else {
            var dexp = expand(dv);
            for (var j = 0; j < dexp.length; j++) {
                dict.delete(key(dexp[j]));
                removed++;
            }
        }
    }

    var unsupported = {};
    var add = body.new || [];
    for (var k = 0; k < add.length; k++) {
        var d = add[k];
        // Only ban. CrowdSec also issues captcha and throttle decisions,
        // which this cannot carry out -- treating them as bans would be
        // stricter than the operator asked for.
        if (d.type !== "ban") {
            continue;
        }
        /*
         * Only decisions this can actually match on.
         *
         * Every decision used to be stored under its own value as if it were
         * an address. A Country decision ("IT"), or a Username one, therefore
         * became a key that no remote_addr will ever equal: accepted by the
         * API, listed by cscli, counted here as added, and enforcing nothing.
         * Silently. That is precisely the failure this product exists to make
         * visible, sitting in our own bouncer.
         *
         * CrowdSec documents ip, range and username as its scopes. Country
         * decisions are accepted by the API but no bouncer acts on them, so
         * they are counted and named here rather than quietly dropped -- an
         * operator who creates one should learn it does nothing, instead of
         * believing a country is blocked.
         */
        var scope = String(d.scope || "ip").toLowerCase();
        if (scope !== "ip" && scope !== "range") {
            unsupported[scope] = (unsupported[scope] || 0) + 1;
            continue;
        }
        var v = d.value;
        if (v.indexOf("/") < 0) {
            dict.set(key(v), d.scenario || "ban");
            added++;
            continue;
        }
        var exp = expand(v);
        if (exp.length === 0) {
            skipped++;
            continue;
        }
        for (var m = 0; m < exp.length; m++) {
            dict.set(key(exp[m]), d.scenario || "ban");
            added++;
        }
    }

    var ign = "";
    for (var sc in unsupported) {
        ign += " " + unsupported[sc] + " " + sc;
    }
    if (added || removed || skipped) {
        ngx.log(ngx.INFO, "crowdsec: +" + added + " -" + removed +
                (skipped ? " (" + skipped + " range(s) too large to expand)" : ""));
    }
    /*
     * WARN, not INFO. error_log runs at warn, so an info line is written
     * nowhere -- which is how the first version of this message managed to
     * be invisible while reporting an invisible problem. A decision the
     * operator created and this cannot carry out is exactly a warning.
     */
    if (ign) {
        ngx.log(ngx.WARN, "crowdsec: NOT enforced, scope cannot be matched " +
                "against a client address here:" + ign +
                " -- these decisions exist in CrowdSec and do nothing at this proxy");
    }
    dict.set("__stats__", added + "/" + removed + "/" + skipped);
}

/*
 * expand turns a small IPv4 prefix into addresses. Returns an empty list for
 * anything too large, and for IPv6 -- a shared dictionary cannot hold a
 * prefix, and quietly dropping one would leave an operator believing a range
 * is blocked when it is not.
 */
function expand(cidr) {
    var parts = cidr.split("/");
    var addr = parts[0];
    var bits = parseInt(parts[1], 10);
    if (addr.indexOf(":") >= 0) {
        return []; // IPv6 prefix: not expandable here
    }
    var octets = addr.split(".");
    if (octets.length !== 4 || isNaN(bits) || bits < 0 || bits > 32) {
        return [];
    }
    var count = Math.pow(2, 32 - bits);
    if (count > MAX_IPV4_PREFIX_ENTRIES) {
        return [];
    }
    var base = ((parseInt(octets[0], 10) << 24) >>> 0) +
               (parseInt(octets[1], 10) << 16) +
               (parseInt(octets[2], 10) << 8) +
                parseInt(octets[3], 10);
    base = base - (base % count);
    var out = [];
    for (var i = 0; i < count; i++) {
        var n = base + i;
        out.push(((n >>> 24) & 255) + "." + ((n >>> 16) & 255) + "." +
                 ((n >>> 8) & 255) + "." + (n & 255));
    }
    return out;
}

/* ------------------------------------------------------------- reporting */

/* Served on an internal endpoint so the agent can report what this node is
   actually enforcing -- the same intent-versus-fact discipline as the WAF. */
function status(r) {
    var dict = ngx.shared.cs_decisions;
    var stats = dict.get("__stats__") || "0/0/0";
    var items = dict.items ? dict.items().length : -1;
    r.return(200, JSON.stringify({
        decisions: items > 0 ? items - 2 : items, // minus the two bookkeeping keys
        last_poll: stats,
        started: dict.get("__started__") ? true : false,
    }));
}

export default { banned, poll, status };
