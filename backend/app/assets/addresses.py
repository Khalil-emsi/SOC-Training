"""Made-up internet addresses, for visitors, scanners and attackers."""

from __future__ import annotations

import random

# First octets of commonly seen public address space (excludes private/reserved ranges, so
# none of these can be one of the company's own or known addresses).
PUBLIC_FIRST_OCTETS = [
    5, 23, 31, 37, 45, 46, 62, 77, 78, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 91, 92, 93,
    94, 95, 102, 103, 109, 141, 151, 176, 178, 185, 188, 193, 194, 195, 212, 213, 217,
]  # fmt: skip


def random_public_ip(rng: random.Random) -> str:
    return (
        f"{rng.choice(PUBLIC_FIRST_OCTETS)}.{rng.randint(0, 255)}."
        f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    )


def random_public_ips(rng: random.Random, count: int) -> list[str]:
    """``count`` different ones."""
    chosen: dict[str, None] = {}
    while len(chosen) < count:
        chosen[random_public_ip(rng)] = None
    return list(chosen)
