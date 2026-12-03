import struct
from typing import Any

import bubble_life as L


class StrandError(ValueError):
    """Raised for violations of the Strand API (e.g., backward era moves or bad tokens)."""
    pass


class Strand:
    """
    A stateful holder of the current era and its associated 32‑byte key.

    The key material is stored in plaintext; callers must treat the result of
    :meth:`export` as sensitive data.
    """

    era: int
    key: bytes

    def __init__(self, era: int, key: bytes, steps: int = 0) -> None:
        self.era = era
        self.key = key
        self._steps = steps

    @classmethod
    def start(cls, seed: bytes) -> "Strand":
        """
        Initialise a strand at era 1 with the given seed.

        The seed is validated by ``bubble_life``; an invalid seed propagates the
        ``bubble_life.LifeError`` exception.
        """
        # ``key_at`` validates the seed and returns the seed for era 1.
        # Propagate any LifeError directly.
        _ = L.key_at(seed, 1)  # validation side‑effect
        return cls(era=1, key=seed, steps=0)

    def advance_to(self, target: int) -> "Strand":
        """
        Advance the strand forward to ``target`` era, stepping the ratchet once
        per era crossed.

        Raises:
            StrandError: if ``target`` is less than the current era, or not a
                positive integer.
        """
        if not isinstance(target, int):
            raise StrandError("target era must be an integer")
        if target < 1:
            raise StrandError("era must be >= 1")
        if target < self.era:
            raise StrandError("cannot move backwards in era")
        if target == self.era:
            return self

        # Step forward one era at a time.
        for epoch in range(self.era + 1, target + 1):
            # Each call to ratchet counts as one step.
            self.key = L.ratchet(self.key, epoch)
            self._steps += 1
        self.era = target
        return self

    def export(self) -> bytes:
        """
        Serialize the strand to 40 bytes: 8‑byte big‑endian era followed by the
        32‑byte key.

        The key is stored in plaintext; callers must handle the token securely.
        """
        return struct.pack(">Q", self.era) + self.key

    @classmethod
    def resume(cls, token: Any) -> "Strand":
        """
        Recreate a strand from a token produced by :meth:`export`.

        The token must be exactly 40 bytes; otherwise a ``StrandError`` is raised.
        The resumed strand starts with a step count of zero.
        """
        if not isinstance(token, (bytes, bytearray)):
            raise StrandError("token must be bytes")
        if len(token) != 40:
            raise StrandError("token must be exactly 40 bytes")
        era = struct.unpack(">Q", token[:8])[0]
        if era < 1:
            raise StrandError("era must be >= 1")
        key = token[8:]
        return cls(era=era, key=key, steps=0)

    def steps_taken(self) -> int:
        """Return the number of ratchet calls performed since creation or resume."""
        return self._steps
