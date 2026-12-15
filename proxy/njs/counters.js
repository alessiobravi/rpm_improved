/*
 * Per-host request counting, in njs.
 *
 * "Attacks per day" rises and falls with traffic, so on its own it cannot
 * tell a successful tuning change from a quiet week. The rate per thousand
 * requests can, and that needs a denominator nothing was collecting.
 *
 * A shared dictionary incremented per request is the cheapest honest way to
 * get one: no log parsing, no sampling, no extra process. The cost is a
 * dictionary write per request, which is a few hundred nanoseconds.
 *
 * Counters are monotonic and never reset here. The control plane stores
 * deltas between polls, so a worker restart shows as a gap rather than as a
 * sudden negative.
 */

var warned = false;

/*
 * Latency buckets, in milliseconds, exclusive.
 *
 * A histogram rather than a running average: an average hides the tail,
 * and the tail is the part anyone is actually asked about. Percentiles
 * are interpolated from these by the control plane and are therefore
 * approximate -- which is stated wherever they are shown, because a
 * precise-looking number derived from buckets is a lie with a decimal
 * point.
 */
var BUCKETS = [10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

function bucketFor(ms) {
    for (var i = 0; i < BUCKETS.length; i++) {
        if (ms < BUCKETS[i]) { return i; }
    }
    return BUCKETS.length;
}

function count(r) {
    try {
        var host = r.variables.host || "-";
        var d = ngx.shared.rpm_counters;
        d.incr(host, 1, 0);
        d.incr("__total__", 1, 0);

        /*
         * This runs from the LOG format, so $upstream_cache_status and
         * $request_time are already set. Counting them at request time
         * would record an empty status and a zero duration for every
         * request -- which is what a reasonable reading of "count each
         * request" would have produced.
         *
         * "~" cannot begin a hostname, so these keys never collide with
         * the per-host counters sharing the dictionary.
         */
        var cs = r.variables.upstream_cache_status;
        if (cs) { d.incr("~c|" + host + "|" + cs, 1, 0); }

        var rt = parseFloat(r.variables.request_time);
        if (rt >= 0) { d.incr("~l|" + host + "|" + bucketFor(rt * 1000), 1, 0); }

        /*
         * What the BACKEND did, as this proxy experienced it.
         *
         * The control plane probes backends from its own container, which
         * sits on a different network, so it has been answering "can I
         * reach this?" and reporting it as "is this site up?". For a
         * backend only the proxy can see, that is permanently "down" while
         * the site serves perfectly -- and that answer reaches the public
         * status page.
         *
         * This is the other signal, and the honest one: not a synthetic
         * probe from somewhere a visitor never stands, but what actually
         * happened to real requests on the path they really took.
         *
         * upstream_addr is empty when nginx never reached a backend at all
         * -- refused, unresolvable, no peer left in the pool. That is a
         * failure of the backend's availability. A 5xx FROM the backend is
         * also a failure. A 4xx is not: the backend answered, and it
         * answered about the request rather than about itself.
         *
         * Requests nginx handled alone -- a redirect, a refusal from the
         * WAF, a cache hit -- never touched a backend and are counted
         * nowhere here, which is why this cannot be derived from the status
         * code on its own.
         */
        var ua = r.variables.upstream_addr;
        if (ua) {
            var us = parseInt(r.variables.upstream_status, 10);
            d.incr("~u|" + host + "|" + (us >= 500 ? "fail" : "ok"), 1, 0);
        } else if (r.variables.upstream_time !== undefined &&
                   r.variables.upstream_time !== "") {
            // It tried to reach one and never got there.
            d.incr("~u|" + host + "|fail", 1, 0);
        }
    } catch (e) {
        // Counting must never affect serving, so this is swallowed -- but
        // ONCE, loudly. A silent catch here is how the first version left
        // every counter at zero with nothing in the log to explain it.
        if (!warned) {
            warned = true;
            ngx.log(ngx.ERR, "rpm counters disabled: " + e.message);
        }
    }
    return "";
}

/* Served on the loopback-only port for the agent to read. */
function report(r) {
    var out = {};
    try {
        var d = ngx.shared.rpm_counters;
        var keys = d.keys();
        for (var i = 0; i < keys.length; i++) {
            out[keys[i]] = d.get(keys[i]) || 0;
        }
    } catch (e) {
        r.return(200, "{}");
        return;
    }
    r.return(200, JSON.stringify(out));
}

export default { count, report };
