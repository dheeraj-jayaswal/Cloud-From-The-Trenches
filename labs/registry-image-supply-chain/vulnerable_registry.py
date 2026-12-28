#!/usr/bin/env python3
"""
❌ VULNERABLE registry/image pipeline — LAB ONLY. Pure Python 3, no registry, no network, no deps.

REGISTRY & IMAGE SUPPLY CHAIN. A toy image = ordered layers (append-only) + a signature state. A
secret is COPYed into a layer (and 'removed' later, but it survives in the earlier layer), and the
cluster deploys the image WITHOUT requiring a valid signature.

Simulates `docker history` layer inspection + admission signature check. See
../../Registry-and-Image-Supply-Chain.md.  Run:  python3 vulnerable_registry.py
"""

# image layers are append-only; deleting .env in a later layer does NOT remove it from the earlier one
IMAGE = {
    "tag": "lab/app:1",
    "layers": [
        "FROM python:3.12-slim",
        "COPY .env /app/.env   # .env contains API_KEY=CANARY-7F3A",   # BUG: secret in a layer
        "RUN rm /app/.env      # 'removed' — but the layer above still has it",
    ],
    "signed": False,                              # BUG: image unsigned
}
ADMISSION_REQUIRE_SIGNATURE = False               # BUG: cluster accepts unsigned images


def docker_history(image):
    return image["layers"]


def recover_secret(image):
    import re
    for layer in image["layers"]:
        m = re.search(r"CANARY-[0-9A-Fa-f]{4}", layer)
        if m:
            return m.group(0)
    return None


def admission_allows(image):
    if ADMISSION_REQUIRE_SIGNATURE and not image["signed"]:
        return False
    return True


if __name__ == "__main__":
    print("[*] docker history (layers):")
    for l in docker_history(IMAGE):
        print("     ", l)
    print(f"[*] secret recovered from a layer: {recover_secret(IMAGE)}")
    print(f"[*] admission allows deploy? {admission_allows(IMAGE)}  (image signed: {IMAGE['signed']})")
    print("\n[=] EVIDENCE: VERIFIED (lab) — the 'removed' secret survives in an earlier layer, and the")
    print("    unsigned image deploys anyway. Layers are append-only; rotate any secret found in one.")
