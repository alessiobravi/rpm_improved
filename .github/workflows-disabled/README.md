# Workflows — switched off until go-live

GitHub only runs workflows under `.github/workflows/`. These live one
directory across, so nothing here is scheduled, triggered or billed.

**Why.** Verification happens on the lab, against a real two-proxy fleet with
a real WAF, a real CA and a real GeoIP database. That is where the bugs have
actually been found — every one of them so far came from exercising a running
system, not from a build passing. CI that only rebuilds an image it cannot
exercise costs minutes and proves little, and `proxy-image` had been failing
on every run, which is worse than nothing: a red tick nobody acts on teaches
you to stop reading them.

**To switch them back on**

```bash
mkdir -p .github/workflows
git mv .github/workflows-disabled/upstream-watch.yml .github/workflows/
git mv .github/workflows-disabled/proxy-image.yml   .github/workflows/
```

**Before doing so**, fix what was failing:

- `proxy-image` built the proxy with the repository root as its context. That
  Dockerfile expects its own directory (`COPY agent/ ./`), so the build has to
  run as `docker build -t rpm-proxy:dev ./proxy`.
- The attachment is compiled from source against the exact nginx in the image,
  which is slow and needs the full build dependencies. Budget for it, or split
  the attachment into a cached base layer.

**What CI should cover at go-live**, in rough order of value:

1. `go vet` and the unit tests — cheap, and they catch the ordinary mistakes.
2. `npx tsc --noEmit` for the interface.
3. Build all four images; fail on any CRITICAL or HIGH from a vulnerability
   scan, which is how the pgx advisory was caught.
4. The render golden tests: the same database must produce byte-identical
   output, because that digest is a revision's identity.
5. Only then an end-to-end job, if one can be made to exercise a real attack
   against a real proxy. Anything less does not test what matters here.

## `proxy-image.yml` cannot be switched on as it stands

It builds nginx from source and reads `.nginx.version` and
`.openappsec.attachment_sha` out of `versions.yaml` with `yq`. Neither
survives: `proxy/Dockerfile` installs nginx from the Alpine package and
pins the attachment SHA itself, and `versions.yaml` was rewritten to say
where each version is decided rather than to carry one.

That drift is how `versions.yaml` came to advertise nginx 1.30.7
compiled from source while the shipped image ran 1.30.9 from a package.
Re-enabling this workflow means rewriting it against how the image is
actually built, not restoring the file it used to read.
