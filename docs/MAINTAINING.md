# Maintaining

For whoever cuts releases of this project. Nothing here is needed to
*run* RPM Improved — if you are installing or operating it, you want
[INSTALL.md](INSTALL.md) instead.

## Cutting a release

The version appears in several places that a reader will copy and run,
so it is checked rather than remembered. `scripts/check-versions.sh`
compares all of them against the newest `v*` tag and fails CI on any
disagreement:

| Where | Why it matters |
|---|---|
| `.env.example`, `deploy/.env.example` | `RPM_VERSION` — a clone pointing at a deleted release fails on `docker compose up -d` |
| `deploy/compose.yaml` | the worked example in its header |
| `README.md`, `docs/INSTALL.md` | `rpm_improved/vX.Y.Z/install.sh` URLs and `--version` examples — a stale one is a 404 in the reader's terminal |

To cut `X.Y.Z`:

```bash
scripts/check-versions.sh X.Y.Z     # names every file that disagrees
# update those files
scripts/check-versions.sh X.Y.Z     # until clean
git commit -am "..."
git tag -a vX.Y.Z -F notes.txt && git push origin main vX.Y.Z
```

The release workflow rewrites `RPM_VERSION` inside the archive it
attaches, so the published tarball is always correct. This check is
about the repository itself, which is what anyone cloning gets — and
both of those drifted to `0.4.1` and `v0.5.0` before this existed.



## The other checks CI runs

| Script | What it refuses |
|---|---|
| `scripts/check-versions.sh` | a version example older than the newest tag |
| `scripts/check-action-pins.sh` | a pinned GitHub Action behind its current release |
| `scripts/check-pins.sh` | a package pinned to a version when it need not be |
| `scripts/regress.sh` | run on a lab fleet before a release, not in CI |

`scripts/gen-docs.py` regenerates `ENDPOINTS.md` and `ENVIRONMENT.md`
from the source. Run it when routes or variables change; both files say
at the top that they are generated.
