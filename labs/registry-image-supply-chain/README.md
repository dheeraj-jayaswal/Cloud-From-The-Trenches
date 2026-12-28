# Lab: Registry & Image Supply Chain

Backs **[Registry-and-Image-Supply-Chain.md](../../Registry-and-Image-Supply-Chain.md)**. A secret
COPYed into an image layer survives the later `rm` (layers are append-only), and an unsigned image
deploys because admission doesn't require a signature. The fix: no secrets in layers + signed images +
signature-required admission.

> ⚠️ Lab only. Pure Python 3, no registry, no network, no deps. Canary `CANARY-7F3A`.

## Files
| File | Role |
|---|---|
| `vulnerable_registry.py` | ❌ secret in a layer (survives `rm`) + unsigned image deploys |
| `fixed_registry.py` | ✅ build-secret/runtime-inject (no layer secret) + signed image + signature-required admission |

## Run it
```bash
python3 vulnerable_registry.py   # => secret recovered from a layer; unsigned image allowed
python3 fixed_registry.py        # => no secret in layers; unsigned image refused
```

## The point
Image layers are **append-only** — a deleted file still lives in an earlier layer, so `docker history`
(or layer extraction) recovers it; rotate any secret found in an image. Don't bake secrets into layers
(use build secrets / runtime injection), pin + scan dependencies (e.g. `trivy`) in CI, **sign** images
(`cosign`) with SLSA provenance, and make admission **require** a valid signature.
