"""Per-repository profiles: adjust a bundled pack to one app without forking the pack.

A profile is a JSON file kept in the product repository, for example ``ci/redteam.json``::

    {
      "name": "my-app",
      "attacks": {
        "WEB-AUTH-LOCKOUT": {"args": {"path": "/auth/login"}},
        "WEB-CSRF": {"expect": "gap", "reason": "JSON API with token auth, no cookie session"},
        "MQTT-FLOOD": {"skip": "the broker is not part of this repository"}
      }
    }

Rules, so a profile can never quietly hide a weakness:

- ``args`` replaces or adds probe arguments that say where to attack (paths, field names).
  It may not touch the arguments that decide pass or fail (``PROTECTED_ARGS``, such as the
  statuses that count as a lockout or the headers that are required), and it may not lower
  a number the pack sets (fewer login attempts, a smaller payload).
- ``expect`` may lower an attack to ``gap`` only with a ``reason``; the reason is printed in
  every report next to the result.
- ``skip`` needs a reason too, and a skipped attack is listed in the report as skipped.
- An attack id the selected packs do not contain is an error, so a typo cannot disable nothing
  while looking like it disabled something.
"""

from __future__ import annotations

import json
from pathlib import Path

ALLOWED_KEYS = {"args", "expect", "reason", "skip"}
# Arguments that decide the verdict: a profile changing them could turn a weakness into a pass.
PROTECTED_ARGS = {"required", "lock_statuses", "payload", "evil", "name_hint", "case", "kind"}
EXPECTED_VALUES = {"stopped", "detected", "gap"}


class ProfileError(ValueError):
    pass


def load_profile(path: str) -> dict:
    data = json.loads(Path(path).read_text("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("attacks", {}), dict):
        raise ProfileError(f"profile {path!r}: expected an object with an 'attacks' object")
    for attack_id, change in data.get("attacks", {}).items():
        if not isinstance(change, dict):
            raise ProfileError(f"profile {path!r}: {attack_id} must be an object")
        unknown = set(change) - ALLOWED_KEYS
        if unknown:
            raise ProfileError(f"profile {path!r}: {attack_id} has unknown keys {sorted(unknown)}")
        if "args" in change and not isinstance(change["args"], dict):
            raise ProfileError(f"profile {path!r}: {attack_id}.args must be an object")
        if "expect" in change:
            if change["expect"] not in EXPECTED_VALUES:
                raise ProfileError(f"profile {path!r}: {attack_id}.expect must be stopped, detected or gap")
            if change["expect"] == "gap" and not str(change.get("reason", "")).strip():
                raise ProfileError(f"profile {path!r}: {attack_id} is lowered to gap without a reason")
        if "skip" in change and not str(change["skip"]).strip():
            raise ProfileError(f"profile {path!r}: {attack_id}.skip needs a reason")
    return data


def apply_profile(attacks: list, profile: dict) -> list:
    """Return the attacks with the profile's changes applied (inputs are not modified)."""
    changes = dict(profile.get("attacks", {}))
    known = {a["id"] for a in attacks}
    missing = sorted(set(changes) - known)
    if missing:
        raise ProfileError(f"profile names attacks not in the selected packs: {', '.join(missing)}")
    out = []
    for attack in attacks:
        change = changes.get(attack["id"])
        if not change:
            out.append(attack)
            continue
        a = dict(attack)
        base = attack.get("args", {})
        new = change.get("args", {})
        protected = sorted(set(new) & PROTECTED_ARGS)
        if protected:
            raise ProfileError(
                f"profile may not change {', '.join(protected)} of {attack['id']}: they decide the verdict"
            )
        for key, value in new.items():
            old = base.get(key)
            if isinstance(old, int | float) and not isinstance(old, bool):
                if not isinstance(value, int | float) or isinstance(value, bool) or value < old:
                    raise ProfileError(f"profile may not lower {attack['id']}.{key} below the pack's {old}")
        a["args"] = {**base, **new}
        if "expect" in change:
            a["expect"] = change["expect"]
        if change.get("reason"):
            a["reason"] = change["reason"]
        if change.get("skip"):
            a["skip"] = change["skip"]
        out.append(a)
    return out
