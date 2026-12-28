#!/usr/bin/env python3
"""
✅ FIXED registry/image pipeline — LAB ONLY. No secret is ever COPYed into a layer (build secrets /
runtime injection instead), the image is signed (cosign), and admission REQUIRES a valid signature.
The layer scan finds no secret and an unsigned image is refused.

Run:  python3 fixed_registry.py
See ../../Registry-and-Image-Supply-Chain.md.
"""
import re

IMAGE = {
    "tag": "lab/app:1",
    "layers": [
        "FROM python:3.12-slim",
        "RUN --mount=type=secret,id=apikey pip install -r requirements.txt",  # build secret, not COPYed
        "CMD [\"python\",\"app.py\"]",
    ],
    "signed": True,                               # cosign-signed
    "provenance": "slsa-attested",
}
ADMISSION_REQUIRE_SIGNATURE = True                # cluster requires a valid signature


def recover_secret(image):
    for layer in image["layers"]:
        m = re.search(r"CANARY-[0-9A-Fa-f]{4}", layer)
        if m:
            return m.group(0)
    return None


def admission_allows(image):
    if ADMISSION_REQUIRE_SIGNATURE and not image.get("signed"):
        return False
    return True


if __name__ == "__main__":
    print(f"[*] secret recovered from a layer: {recover_secret(IMAGE)}")
    print(f"[*] image signed: {IMAGE['signed']}  provenance: {IMAGE['provenance']}")
    print(f"[*] admission allows deploy? {admission_allows(IMAGE)}")
    unsigned = dict(IMAGE, signed=False)
    print(f"[*] admission allows an UNSIGNED image? {admission_allows(unsigned)}")
    print("\n[=] No secret in any layer (build secret / runtime inject), image signed + SLSA-attested,")
    print("    and admission refuses unsigned images. Scan deps (trivy) in CI too. Closed.")
