"""The design sheet: what it may say, the rules it must satisfy, and what it costs.

A design names, for every authenticated fact Alpenglow relies on, the evidence a node accepts
for it. This module (1) parses the sheet strictly, (2) checks the rules that carry the paper's
safety and liveness arguments, the security floor and the packet limit, and (3) computes the
bytes and verification work of the design exactly, with rationals, in the reference deployment
of contract.py. No part of a submission is executed as code.
"""
from __future__ import annotations

import math
from fractions import Fraction

import contract as K
import ots
import primitives as P


class DesignError(ValueError):
    """The sheet is malformed (unknown field, wrong type, unknown name)."""


# --- Votor's messages (WP Tables 5, 14, 18) ---------------------------------------------------

MESSAGES = {
    # role, carries a block hash, most instances per node per slot (WP Table 14), trigger event
    "NotarVote":             dict(role="vote", carries_hash=True, max_per_slot=1, trigger="block"),
    "NotarFallbackVote":     dict(role="vote", carries_hash=True, max_per_slot=3, trigger="safe-to-notar"),
    "SkipVote":              dict(role="vote", carries_hash=False, max_per_slot=1, trigger="timeout"),
    "SkipFallbackVote":      dict(role="vote", carries_hash=False, max_per_slot=1, trigger="safe-to-skip"),
    "FinalVote":             dict(role="vote", carries_hash=False, max_per_slot=1, trigger="notar-cert"),
    "NotarApproval":         dict(role="approval", carries_hash=True, max_per_slot=1, trigger="notar-cert"),
    "NotarFallbackApproval": dict(role="approval", carries_hash=True, max_per_slot=4,
                                  trigger="notar-fallback-cert"),
    "SkipApproval":          dict(role="approval", carries_hash=False, max_per_slot=1, trigger="skip-cert"),
}
VOTES = [m for m, d in MESSAGES.items() if d["role"] == "vote"]
APPROVALS = [m for m, d in MESSAGES.items() if d["role"] == "approval"]

# A message may be bound "by reference" to a signed message the same node sent earlier in the
# slot for the same block: case -> (referenced message, instances per slot).
REFERENCES = {
    "NotarApproval": {"own-notar-vote": ("NotarVote", 1)},
    "NotarFallbackApproval": {"own-notar-vote": ("NotarVote", 1),
                              "own-notar-fallback-vote": ("NotarFallbackVote", 3)},
}

# Certificate messages of the broadcast mode (WP Table 6): quorum, votes combined, per-slot max.
CERTS = {
    "NotarCert":         dict(carries_hash=True, pct=K.QUORUM_PCT, over=("NotarVote",), max_per_slot=1),
    "NotarFallbackCert": dict(carries_hash=True, pct=K.QUORUM_PCT,
                              over=("NotarVote", "NotarFallbackVote"), max_per_slot=4),
    "SkipCert":          dict(carries_hash=False, pct=K.QUORUM_PCT,
                              over=("SkipVote", "SkipFallbackVote"), max_per_slot=1),
    "FastFinalCert":     dict(carries_hash=True, pct=K.FAST_FINAL_PCT, over=("NotarVote",), max_per_slot=1),
    "FinalCert":         dict(carries_hash=False, pct=K.QUORUM_PCT, over=("FinalVote",), max_per_slot=1),
}

# What each node sends per slot, per scenario. An entry is (message, case, count); a list of
# entries inside "together" is sent at one instant and may share a datagram if the design
# bundles those messages. Case None means no earlier message can be referenced.
SCENARIOS = {
    "approvals": {
        # WP 6.4: notar vote, notar approval and final vote in the common case.
        "good": [[("NotarVote", None, 1)],
                 [("NotarApproval", "own-notar-vote", 1), ("FinalVote", None, 1)]],
        "skip": [[("SkipVote", None, 1)], [("SkipApproval", None, 1)]],
        # WP Table 14: every per-slot maximum at once.
        "worst": [[(m, None, d["max_per_slot"])] for m, d in MESSAGES.items()],
    },
    "broadcast": {
        # WP 6.4: notar vote, final vote, notar cert and the larger finalization cert.
        "good": [[("NotarVote", None, 1)], [("FinalVote", None, 1)],
                 [("NotarCert", None, 1)], [("FastFinalCert", None, 1)]],
        "skip": [[("SkipVote", None, 1)], [("SkipCert", None, 1)]],
        "worst": [[(m, None, MESSAGES[m]["max_per_slot"])] for m in VOTES]
                 + [[(c, None, d["max_per_slot"])] for c, d in CERTS.items()],
    },
}

PROPS = {"sig": {"authentic", "attributable", "transferable"},
         "ots": {"authentic", "attributable", "transferable"},
         "reveal": {"authentic", "attributable", "transferable"},
         "mac": {"authentic"}}
SECURITY_BITS = {0: 0, 1: 128, 2: 128, 3: 192, 4: 192, 5: 256}
EPOCH_LEVELS = math.ceil(math.log2(K.EPOCH_SLOTS))      # 15 (WP Figure 15)


def _only(obj, allowed, where):
    if not isinstance(obj, dict):
        raise DesignError(f"{where} must be an object")
    unknown = set(obj) - set(allowed)
    if unknown:
        raise DesignError(f"{where}: unknown fields {sorted(unknown)}")
    return obj


def _name(value, where) -> str:
    """A registry or message name: a short ASCII string, never a list or an object."""
    if not isinstance(value, str) or not value.isascii() or not (1 <= len(value) <= 40):
        raise DesignError(f"{where} must be a short ASCII name")
    return value


def _label(value, where) -> str:
    """A name the sheet itself defines (a one-time signature or a key group)."""
    _name(value, where)
    if len(value) > 32 or not all(c.isalnum() or c in "-_" for c in value):
        raise DesignError(f"{where}: use letters, digits, '-' and '_' (at most 32)")
    return value


def _ceil_log2(x: int) -> int:
    return 0 if x <= 1 else (x - 1).bit_length()


def approval_threshold_violations(weak: int, strong: int, byzantine: int = K.BYZANTINE_PCT,
                                  crash: int = K.CRASH_PCT) -> list[str]:
    """Why a (weak, strong) approval threshold pair fails, in percent of stake (empty = sound).

    weak >= f: the adversary's stake alone cannot create a weak cert (WP Lemma 66).
    strong - f - c >= weak: of the approvals behind a strong cert, the adversary's and the
    crashed nodes' may reach only some nodes; the rest must still give everyone a weak cert
    (WP Lemma 69; KSW26 states the strong threshold as more than 2f + c).
    strong <= 100 - f - c: the stake guaranteed to respond can form a strong cert (WP Lemma 68).
    With f = c = 20 the only pair is (20, 60), so the thresholds are constants of the contract.
    """
    out = []
    if weak < byzantine:
        out.append(f"weak threshold {weak}% lets the adversary's stake alone create a cert")
    if strong - byzantine - crash < weak:
        out.append(f"strong threshold {strong}% does not guarantee that {weak}% of approvals reach every node")
    if strong > 100 - byzantine - crash:
        out.append(f"strong threshold {strong}% exceeds the stake guaranteed to respond")
    return out


def node_compressions(hash_bytes: int) -> int:
    """Merkle node: H(tag 1 | group 2 | level 1 | index 4 | left n | right n)."""
    return ots.blocks(8 + 2 * hash_bytes)


class Design:
    """A parsed design sheet with everything derived from it."""

    def __init__(self, raw: dict, profile: dict | None = None, allow_classical: bool = False):
        self.profile = profile or K.PROFILES["paper"]
        self.allow_classical = allow_classical
        self.violations: list[str] = []
        _only(raw, {"name", "note", "hash_based", "votes", "certificates", "blocks", "transactions",
                    "channels", "finality_proof"}, "design")
        for key in ("votes", "certificates", "blocks", "transactions", "channels", "finality_proof"):
            if key not in raw:
                raise DesignError(f"design: '{key}' is required")
        self.name = raw.get("name", "")
        if not isinstance(self.name, str) or len(self.name) > 80:
            raise DesignError("name must be a string of at most 80 characters")
        if not isinstance(raw.get("note", ""), str):
            raise DesignError("note must be a string")
        self._parse_hash_based(raw.get("hash_based", {}))
        self._parse_votes(raw["votes"])
        self._parse_certificates(raw["certificates"])
        self._parse_blocks(raw["blocks"])
        self._parse_transactions(raw["transactions"])
        self._parse_channels(raw["channels"])
        self._parse_finality(raw["finality_proof"])
        self._layout_keys()
        self._check_rules()

    # --- parsing --------------------------------------------------------------------------

    def _parse_hash_based(self, hb):
        _only(hb, {"ots", "groups"}, "hash_based")
        self.ots, self.ots_metrics, self.groups = {}, {}, {}
        defs = hb.get("ots", {})
        groups = hb.get("groups", {})
        for what, table in (("one-time signature definitions", defs), ("key groups", groups)):
            if not isinstance(table, dict):
                raise DesignError(f"hash_based: {what} must be an object")
            if len(table) > K.MAX_NAMED_ITEMS:                    # before anything is computed
                raise DesignError(f"at most {K.MAX_NAMED_ITEMS} {what}")
        for name, raw in defs.items():
            _label(name, "hash_based.ots name")
            try:
                self.ots[name] = ots.parse(raw)
                self.ots_metrics[name] = ots.analyse(self.ots[name])
            except ots.ParamError as exc:
                raise DesignError(f"hash_based.ots.{name}: {exc}") from None
            except (OverflowError, ValueError, ZeroDivisionError):
                raise DesignError(f"hash_based.ots.{name}: parameters out of range") from None
        for name, raw in groups.items():
            _label(name, "hash_based.groups name")
            _only(raw, {"hash_bytes", "path_levels"}, f"hash_based.groups.{name}")
            n, p = raw.get("hash_bytes"), raw.get("path_levels", 0)
            if type(n) is not int or not (ots.MIN_HASH_BYTES <= n <= ots.MAX_HASH_BYTES):
                raise DesignError(f"group {name}: hash_bytes must be an integer in [16, 32]")
            if type(p) is not int or not (0 <= p <= K.MAX_PATH_LEVELS):
                raise DesignError(f"group {name}: path_levels must be an integer in [0, {K.MAX_PATH_LEVELS}]")
            self.groups[name] = dict(hash_bytes=n, path_levels=p, leaves=[])

    def _evidence(self, raw, where):
        _only(raw, {"kind", "scheme", "ots", "group"}, where)
        kind = raw.get("kind")
        if kind == "sig":
            _only(raw, {"kind", "scheme"}, where)
            if _name(raw.get("scheme"), f"{where}.scheme") not in P.SIGNATURES:
                raise DesignError(f"{where}: unknown signature scheme {raw['scheme']!r}")
            return dict(kind="sig", scheme=raw["scheme"])
        if kind == "ots":
            _only(raw, {"kind", "ots", "group"}, where)
            if _name(raw.get("ots"), f"{where}.ots") not in self.ots:
                raise DesignError(f"{where}: unknown one-time signature {raw['ots']!r}")
            if _name(raw.get("group"), f"{where}.group") not in self.groups:
                raise DesignError(f"{where}: unknown key group {raw['group']!r}")
            return dict(kind="ots", ots=raw["ots"], group=raw["group"])
        if kind == "reveal":
            _only(raw, {"kind", "group"}, where)
            if _name(raw.get("group"), f"{where}.group") not in self.groups:
                raise DesignError(f"{where}: unknown key group {raw['group']!r}")
            return dict(kind="reveal", group=raw["group"])
        if kind == "mac":
            _only(raw, {"kind"}, where)
            return dict(kind="mac")
        raise DesignError(f"{where}: kind must be 'sig', 'ots', 'reveal' or 'mac'")

    def _message(self, name, raw, where):
        """Variants of one message, most specific first; the last one covers every case."""
        _only(raw, {"evidence", "variants"}, where)
        if ("evidence" in raw) == ("variants" in raw):
            raise DesignError(f"{where}: give exactly one of 'evidence' or 'variants'")
        if "evidence" in raw:
            return [dict(when="any", evidence=self._evidence(raw["evidence"], where + ".evidence"))]
        variants = raw["variants"]
        if not isinstance(variants, list) or not (1 <= len(variants) <= 4):
            raise DesignError(f"{where}.variants must be a list of 1 to 4 entries")
        out, seen = [], set()
        for i, v in enumerate(variants):
            _only(v, {"when", "evidence"}, f"{where}.variants[{i}]")
            when = _name(v.get("when"), f"{where}.variants[{i}].when")
            if when != "any" and when not in REFERENCES.get(name, {}):
                raise DesignError(f"{where}.variants[{i}]: 'when' must be 'any' or one of "
                                  f"{sorted(REFERENCES.get(name, {}))}")
            if when in seen:
                raise DesignError(f"{where}: case {when!r} appears twice")
            seen.add(when)
            out.append(dict(when=when, evidence=self._evidence(v.get("evidence"), f"{where}.variants[{i}]")))
        if out[-1]["when"] != "any":
            raise DesignError(f"{where}: the last variant must be 'any'")
        return out

    def _parse_votes(self, raw):
        _only(raw, VOTES, "votes")
        self.messages = {}
        for name in VOTES:
            if name not in raw:
                raise DesignError(f"votes: '{name}' is required")
            self.messages[name] = self._message(name, raw[name], f"votes.{name}")

    def _parse_certificates(self, raw):
        _only(raw, {"mode", "approvals", "bundles", "aggregate"}, "certificates")
        self.mode = _name(raw.get("mode"), "certificates.mode")
        self.bundles, self.aggregate = [], None
        if self.mode == "approvals":
            _only(raw, {"mode", "approvals", "bundles"}, "certificates")
            approvals = _only(raw.get("approvals"), APPROVALS, "certificates.approvals")
            for name in APPROVALS:
                if name not in approvals:
                    raise DesignError(f"certificates.approvals: '{name}' is required")
                self.messages[name] = self._message(name, approvals[name], f"certificates.approvals.{name}")
            bundles = raw.get("bundles", [])
            if not isinstance(bundles, list):
                raise DesignError("certificates.bundles must be a list")
            if len(bundles) > 4:
                raise DesignError("certificates.bundles: at most 4 pairs")
            for b in bundles:
                if (not isinstance(b, list) or len(b) != 2 or any(not isinstance(m, str) for m in b)
                        or any(m not in MESSAGES for m in b) or b[0] == b[1]):
                    raise DesignError("each bundle is a pair of two different message names")
                self.bundles.append(frozenset(b))
        elif self.mode == "broadcast":
            _only(raw, {"mode", "aggregate"}, "certificates")
            self.aggregate = _name(raw.get("aggregate"), "certificates.aggregate")
            if self.aggregate != "naive" and self.aggregate not in P.AGGREGATES:
                raise DesignError(f"certificates.aggregate: unknown scheme {self.aggregate!r}")
        else:
            raise DesignError("certificates.mode must be 'approvals' or 'broadcast'")

    def _parse_blocks(self, raw):
        _only(raw, {"granularity", "evidence"}, "blocks")
        self.granularity = _name(raw.get("granularity"), "blocks.granularity")
        if self.granularity not in ("block", "slice", "shred"):
            raise DesignError("blocks.granularity must be 'block', 'slice' or 'shred'")
        ev = raw.get("evidence")
        if ev == "notar-vote":
            if self.granularity != "block":
                raise DesignError("blocks.evidence 'notar-vote' needs granularity 'block'")
            self.block_evidence = "notar-vote"
        else:
            self.block_evidence = self._evidence(ev, "blocks.evidence")
            if self.block_evidence["kind"] != "sig":
                raise DesignError("blocks.evidence must be 'notar-vote' or a 'sig' evidence")

    def _parse_transactions(self, raw):
        _only(raw, {"scheme", "public_key"}, "transactions")
        if _name(raw.get("scheme"), "transactions.scheme") not in P.SIGNATURES:
            raise DesignError(f"transactions.scheme: unknown scheme {raw.get('scheme')!r}")
        if _name(raw.get("public_key"), "transactions.public_key") not in ("inline", "registry"):
            raise DesignError("transactions.public_key must be 'inline' or 'registry'")
        self.tx_scheme, self.tx_public_key = raw["scheme"], raw["public_key"]

    def _parse_channels(self, raw):
        _only(raw, {"kem", "auth"}, "channels")
        if raw.get("kem") is None and raw.get("auth") is None and self.allow_classical:
            self.kem = self.channel_auth = None       # classical par: handshakes not priced
            return
        if _name(raw.get("kem"), "channels.kem") not in P.KEMS:
            raise DesignError(f"channels.kem: unknown scheme {raw.get('kem')!r}")
        if _name(raw.get("auth"), "channels.auth") not in P.SIGNATURES:
            raise DesignError(f"channels.auth: unknown scheme {raw.get('auth')!r}")
        self.kem, self.channel_auth = raw["kem"], raw["auth"]

    def _parse_finality(self, raw):
        _only(raw, {"mode", "aggregate"}, "finality_proof")
        self.finality_mode = _name(raw.get("mode"), "finality_proof.mode")
        self.finality_aggregate = raw.get("aggregate")
        if self.finality_mode == "bundle":
            _only(raw, {"mode"}, "finality_proof")
        elif self.finality_mode == "aggregate":
            if _name(self.finality_aggregate, "finality_proof.aggregate") not in P.AGGREGATES:
                raise DesignError(f"finality_proof.aggregate: unknown scheme {self.finality_aggregate!r}")
        else:
            raise DesignError("finality_proof.mode must be 'bundle' or 'aggregate'")

    # --- one-time key layout ----------------------------------------------------------------

    def _layout_keys(self):
        """Give every one-time evidence its leaves: one per instance a node may ever send."""
        for name, variants in self.messages.items():
            for i, v in enumerate(variants):
                ev = v["evidence"]
                if ev["kind"] not in ("ots", "reveal"):
                    continue
                count = (MESSAGES[name]["max_per_slot"] if v["when"] == "any"
                         else REFERENCES[name][v["when"]][1])
                leaves = self.groups[ev["group"]]["leaves"]
                ev["first_leaf"] = len(leaves)
                leaves.extend((name, i, j, ev["kind"], ev.get("ots")) for j in range(count))
        for name, g in self.groups.items():
            m = len(g["leaves"])
            g["slot_levels"] = _ceil_log2(m)
            g["depth"] = g["slot_levels"] + EPOCH_LEVELS
            p = g["path_levels"]
            if m == 0:
                g["cached_nodes"] = 0
            elif p == 0:
                g["cached_nodes"] = K.EPOCH_SLOTS * m
            elif p <= g["slot_levels"]:
                g["cached_nodes"] = K.EPOCH_SLOTS * -(-m // 2 ** p)
            else:
                g["cached_nodes"] = -(-K.EPOCH_SLOTS // 2 ** (p - g["slot_levels"]))

    # --- evidence accounting ----------------------------------------------------------------

    def ev_bytes(self, ev) -> int:
        """Bytes this evidence adds to a message, including any Merkle path it carries."""
        if ev["kind"] == "sig":
            return P.SIGNATURES[ev["scheme"]]["sig"]
        if ev["kind"] == "mac":
            return 0
        g = self.groups[ev["group"]]
        own = self.ots_metrics[ev["ots"]]["signatureBytes"] if ev["kind"] == "ots" else g["hash_bytes"]
        return own + g["path_levels"] * g["hash_bytes"]

    def ev_opening_bytes(self, ev) -> int:
        """Further bytes needed to tie this evidence to what is registered on chain."""
        if ev["kind"] in ("sig", "mac"):
            return 0
        g = self.groups[ev["group"]]
        return (g["depth"] - g["path_levels"]) * g["hash_bytes"]

    def ev_verify_ns(self, ev) -> float:
        if ev["kind"] == "sig":
            return (P.SIGNATURES[ev["scheme"]]["verify_us"] or 0) * 1000
        if ev["kind"] == "mac":
            return 0.0
        g = self.groups[ev["group"]]
        own = self.ots_metrics[ev["ots"]]["verifyCompressions"] if ev["kind"] == "ots" else 1
        return (own + g["path_levels"] * node_compressions(g["hash_bytes"])) * K.COMPRESSION_NS

    def variant(self, name, case):
        """The variant a node uses for this message when `case` holds."""
        for v in self.messages[name]:
            if v["when"] == case:
                return v
        return self.messages[name][-1]

    def props(self, name, v) -> set:
        props = set(PROPS[v["evidence"]["kind"]])
        if v["when"] != "any":
            ref = REFERENCES[name][v["when"]][0]
            props &= self.props(ref, self.messages[ref][-1])
        return props

    def part_bytes(self, name, v) -> int:
        """Bytes of one message inside a datagram, without the slot field."""
        hashed = MESSAGES[name]["carries_hash"] and v["when"] == "any"
        return (K.HASH_FIELD if hashed else 0) + self.ev_bytes(v["evidence"])

    def commitment_evidence(self):
        if self.block_evidence == "notar-vote":
            return self.messages["NotarVote"][-1]["evidence"]
        return self.block_evidence

    def cert_bytes(self, cert, n=K.VALIDATORS) -> int:
        """Payload of one certificate message in broadcast mode."""
        c = CERTS[cert]
        bitmap = (n + 7) // 8
        if self.aggregate == "naive":
            quorum = -(-c["pct"] * n // 100)
            agg = quorum * max(self.ev_bytes(self.messages[m][-1]["evidence"]) for m in c["over"])
        else:
            agg = P.AGGREGATES[self.aggregate]["bytes"]
        return K.SLOT_FIELD + (K.HASH_FIELD if c["carries_hash"] else 0) + bitmap + agg

    # --- rules ------------------------------------------------------------------------------

    def _floor(self, component, category, family, standard, pq, what):
        if not pq:
            if not self.allow_classical:
                self.violations.append(f"{what} is not post-quantum")
            return
        floor, families = self.profile["min_category"][component], self.profile["allowed_families"][component]
        if category < floor:
            self.violations.append(f"{what} is NIST category {category}; {component} needs at least {floor}")
        if family not in families:
            self.violations.append(f"{what} rests on a {family} assumption; {component} admits "
                                   f"{', '.join(families)}")
        if not standard and not self.profile["allow_research"]:
            self.violations.append(f"{what} is not a standardized scheme")

    def _check_evidence(self, ev, component, what):
        if ev["kind"] == "sig":
            s = P.SIGNATURES[ev["scheme"]]
            self._floor(component, s["category"], s["family"], s["standard"], s["pq"],
                        f"{what}: {ev['scheme']}")
        elif ev["kind"] in ("ots", "reveal"):
            g = self.groups[ev["group"]]
            self._floor(component, P.hash_category(g["hash_bytes"]), "hash", True, True,
                        f"{what}: {g['hash_bytes']}-byte hashes of group {ev['group']}")
            if ev["kind"] == "ots":
                m = self.ots_metrics[ev["ots"]]
                if m["hashBytes"] != g["hash_bytes"]:
                    self.violations.append(f"{what}: one-time signature {ev['ots']} uses {m['hashBytes']}-byte "
                                           f"hashes but group {ev['group']} uses {g['hash_bytes']}")
                need = SECURITY_BITS[self.profile["min_category"][component]]
                if m["securityBits"] < need:
                    self.violations.append(f"{what}: one-time signature {ev['ots']} has "
                                           f"{m['securityBits']} bits of security, below {need}")
                if m["chosenMessageBits"] < K.CHOSEN_MESSAGE_FLOOR_BITS:
                    self.violations.append(
                        f"{what}: one-time signature {ev['ots']} has {m['chosenMessageBits']:.1f} bits of "
                        f"security when the adversary chooses the message, below {K.CHOSEN_MESSAGE_FLOOR_BITS}; "
                        "add nonce bytes")

    def _check_rules(self):
        V = self.violations
        for name, m in self.ots_metrics.items():
            V.extend(f"one-time signature {name}: {x}" for x in m["violations"])
        for name, g in self.groups.items():
            if g["path_levels"] > g["depth"]:
                V.append(f"group {name}: path_levels {g['path_levels']} exceeds the tree depth {g['depth']}")
        # Every message: floor, what a hash reveal may sign, required properties, one packet.
        for name, variants in self.messages.items():
            meta = MESSAGES[name]
            for v in variants:
                what = f"{name} ({v['when']})"
                ev = v["evidence"]
                self._check_evidence(ev, "consensus", what)
                if ev["kind"] == "reveal" and meta["carries_hash"] and v["when"] == "any":
                    V.append(f"{what}: a hash reveal signs no payload, but this message names a block; "
                             "use a signature, or a by-reference variant")
                props = self.props(name, v)
                need = {"authentic"}
                if meta["role"] == "vote" and self.profile["attributable_votes"]:
                    need |= {"attributable"}
                if meta["role"] == "approval" and self.profile["transferable_certs"]:
                    need |= {"transferable"}
                if self.mode == "broadcast" and meta["role"] == "vote":
                    need |= {"transferable"}          # a certificate re-sends the votes it combines
                for prop in sorted(need - props):
                    V.append(f"{what}: evidence is not {prop}")
                size = K.SLOT_FIELD + self.part_bytes(name, v)
                if size > K.PAYLOAD_MAX:
                    V.append(f"{what}: {size} B does not fit one {K.PAYLOAD_MAX} B datagram")
        # Certificates.
        if self.mode == "approvals":
            V.extend(approval_threshold_violations(K.WEAK_APPROVAL_PCT, K.STRONG_APPROVAL_PCT))
            for b in self.bundles:
                triggers = {MESSAGES[m]["trigger"] for m in b}
                if len(triggers) != 1:
                    V.append(f"bundle {sorted(b)}: the two messages are not triggered by the same event")
        else:
            if self.aggregate != "naive":
                a = P.AGGREGATES[self.aggregate]
                self._floor("consensus", a["category"], a["family"], a["standard"], a["pq"],
                            f"certificate aggregate {self.aggregate}")
                for vote in VOTES:
                    ev = self.messages[vote][-1]["evidence"]
                    if ev["kind"] != "sig" or ev.get("scheme") != a["over"]:
                        V.append(f"aggregate {self.aggregate} combines {a['over'] or 'its own'} signatures, "
                                 f"but {vote} uses {ev.get('scheme', ev['kind'])}")
                if a["aggregate_ms"] > K.HOT_PATH_COMPUTE_MS:
                    V.append(f"aggregate {self.aggregate} takes {a['aggregate_ms']:g} ms to build, above the "
                             f"{K.HOT_PATH_COMPUTE_MS} ms allowed on the voting path")
            if not self.profile["certs_may_fragment"]:
                for cert in CERTS:
                    if self.cert_bytes(cert) > K.PAYLOAD_MAX:
                        V.append(f"{cert}: {self.cert_bytes(cert)} B does not fit one datagram")
        # Blocks.
        cev = self.commitment_evidence()
        if self.block_evidence != "notar-vote":
            self._check_evidence(cev, "consensus", "block commitment")
        if PROPS[cev["kind"]] != PROPS["sig"]:
            V.append("block commitment: relays forward it, so its evidence must be transferable and attributable")
        if self.profile["authenticated_execution"] and self.granularity == "block":
            V.append("blocks: shreds must be authenticated before execution (granularity 'slice' or 'shred')")
        if self.shred_data_bytes() < K.MIN_SHRED_DATA:
            V.append(f"blocks: a shred keeps only {self.shred_data_bytes()} B for data")
        commitment = (K.SLOT_FIELD + K.HASH_FIELD + self.ev_bytes(cev)
                      + (K.SLICE_INDEX_FIELD if self.granularity == "slice" else 0))
        if self.granularity != "shred" and commitment > K.PAYLOAD_MAX:
            V.append(f"block commitment: {commitment} B does not fit one datagram")
        # Transactions.
        s = P.SIGNATURES[self.tx_scheme]
        self._floor("transactions", s["category"], s["family"], s["standard"], s["pq"],
                    f"transactions: {self.tx_scheme}")
        if self.tx_bytes() > K.TX_MAX_BYTES:
            V.append(f"transactions: a reference transaction is {self.tx_bytes()} B, above {K.TX_MAX_BYTES}")
        # Channels.
        if self.kem is not None:
            k = P.KEMS[self.kem]
            self._floor("channels", k["category"], k["family"], k["standard"], True, f"channels: {self.kem}")
            a = P.SIGNATURES[self.channel_auth]
            self._floor("consensus", a["category"], a["family"], a["standard"], a["pq"],
                        f"channel authentication: {self.channel_auth}")
        # Finality proof.
        proof = self.finality_proof()
        cap = self.profile["max_finality_proof_bytes"]
        if self.profile["finality_proof"] and proof is None:
            V.append("finality_proof: no admissible way to prove finality to a third party")
        if proof and cap is not None and proof[0] > cap:
            V.append(f"finality_proof: {proof[0]} B exceeds {cap}")
        cpu = self.verify_core_ms()
        if not self.allow_classical:
            if cpu["votor"] + cpu["blocks"] > K.CONSENSUS_VERIFY_BUDGET_MS:
                V.append(f"consensus verification takes {cpu['votor'] + cpu['blocks']:.1f} ms of one core per "
                         f"slot, above {K.CONSENSUS_VERIFY_BUDGET_MS} ms")
            worst = self.verify_core_ms("worst")
            if worst["votor"] + worst["blocks"] > K.CONSENSUS_VERIFY_WORST_BUDGET_MS:
                V.append(f"consensus verification takes {worst['votor'] + worst['blocks']:.1f} ms of one core in "
                         f"the worst slot, above {K.CONSENSUS_VERIFY_WORST_BUDGET_MS} ms")
            if cpu["transactions"] > K.TX_VERIFY_BUDGET_MS:
                V.append(f"transaction verification takes {cpu['transactions']:.1f} ms of one core per slot, "
                         f"above {K.TX_VERIFY_BUDGET_MS} ms")
        if self.keygen_compressions_per_slot() > K.BUDGET_KEYGEN_PER_SLOT:
            V.append(f"one-time keys: {self.keygen_compressions_per_slot()} compressions per slot exceeds "
                     f"{K.BUDGET_KEYGEN_PER_SLOT}")

    # --- derived quantities -----------------------------------------------------------------

    def shred_data_bytes(self) -> int:
        inside = self.ev_bytes(self.block_evidence) if self.granularity == "shred" else 0
        return K.PAYLOAD_MAX - K.SHRED_INDEX_BYTES - K.SHRED_PATH_BYTES - inside

    def tx_auth_bytes(self) -> int:
        s = P.SIGNATURES[self.tx_scheme]
        if not s["pq"]:
            return s["sig"]                      # classical: the key is the account address
        return s["sig"] + (s["pk"] if self.tx_public_key == "inline" else 0)

    def tx_bytes(self) -> int:
        return K.TX_BASE_BYTES + self.tx_auth_bytes()

    def key_list_bytes(self) -> int:
        """One-time public values each validator sends to every other validator per epoch."""
        return sum(g["cached_nodes"] * g["hash_bytes"] for g in self.groups.values())

    def keygen_compressions_per_slot(self) -> int:
        """Work to make one slot's one-time keys and their share of the key trees."""
        total = 0
        for g in self.groups.values():
            if not g["leaves"]:
                continue
            total += sum(self.ots_metrics[leaf[4]]["keygenCompressions"] if leaf[3] == "ots" else 1
                         for leaf in g["leaves"])
            total += 2 * 2 ** g["slot_levels"] * node_compressions(g["hash_bytes"])   # bound on tree nodes
        return total

    def one_time_keys_per_slot(self) -> tuple[int, int]:
        full = sum(1 for g in self.groups.values() for leaf in g["leaves"] if leaf[3] == "ots")
        zero = sum(1 for g in self.groups.values() for leaf in g["leaves"] if leaf[3] == "reveal")
        return full, zero

    def external_bytes(self, name, v) -> int:
        """One vote or approval inside a proof for a third party that holds only on-chain keys."""
        size = self.ev_bytes(v["evidence"]) + self.ev_opening_bytes(v["evidence"])
        if v["when"] != "any":
            ref = REFERENCES[name][v["when"]][0]
            size += self.external_bytes(ref, self.messages[ref][-1])
        return size

    def finality_proof(self, n=K.VALIDATORS):
        """(bytes, option) of the smallest admissible proof that a block is final, or None."""
        head = lambda hashed: K.SLOT_FIELD + (K.HASH_FIELD if hashed else 0) + (n + 7) // 8
        q = lambda pct: -(-pct * n // 100)
        notar, final = self.messages["NotarVote"][-1], self.messages["FinalVote"][-1]
        if self.finality_mode == "aggregate":
            a = P.AGGREGATES[self.finality_aggregate]
            ok = (a["pq"] or self.allow_classical) and (a["standard"] or self.profile["allow_research"])
            ok = ok and (not a["pq"] or (a["family"] in self.profile["allowed_families"]["consensus"]
                                         and a["category"] >= self.profile["min_category"]["consensus"]))
            ev = notar["evidence"]
            if not ok or ev["kind"] != "sig" or ev["scheme"] != a["over"]:
                return None
            return head(True) + a["bytes"], "aggregate of 80% notar votes"
        options = []
        if "transferable" in self.props("NotarVote", notar):
            options.append((head(True) + q(K.FAST_FINAL_PCT) * self.external_bytes("NotarVote", notar),
                            "80% notar votes"))
            if "transferable" in self.props("FinalVote", final):
                options.append((head(True) + q(K.QUORUM_PCT) * self.external_bytes("NotarVote", notar)
                                + head(False) + q(K.QUORUM_PCT) * self.external_bytes("FinalVote", final),
                                "60% notar votes + 60% final votes"))
        if self.mode == "approvals":
            approval = self.variant("NotarApproval", "own-notar-vote")
            if ("transferable" in self.props("NotarApproval", approval)
                    and "transferable" in self.props("FinalVote", final)):
                options.append((head(True) + q(K.WEAK_APPROVAL_PCT)
                                * self.external_bytes("NotarApproval", approval)
                                + head(False) + q(K.QUORUM_PCT) * self.external_bytes("FinalVote", final),
                                "20% notar approvals + 60% final votes"))
        return min(options) if options else None

    # --- cost -------------------------------------------------------------------------------

    def datagrams(self, scenario):
        """[(payload bytes, fragments, verify ns)] one node sends in one slot of this scenario."""
        out = []
        for group in SCENARIOS[self.mode][scenario]:
            parts = []
            for name, case, count in group:
                if name in CERTS:
                    size = self.cert_bytes(name)
                    out.extend([(size, -(-size // K.PAYLOAD_MAX), 0.0)] * count)
                    continue
                v = self.variant(name, case)
                verify = self.ev_verify_ns(v["evidence"])
                parts.extend([(name, self.part_bytes(name, v), verify)] * count)
            names = frozenset(p[0] for p in parts)
            if len(parts) == 2 and names in self.bundles and scenario == "good":
                size = K.SLOT_FIELD + parts[0][1] + parts[1][1]
                if size <= K.PAYLOAD_MAX:
                    out.append((size, 1, parts[0][2] + parts[1][2]))
                    continue
            out.extend((K.SLOT_FIELD + size, 1, verify) for _, size, verify in parts)
        return out

    def cert_verify_ns(self, scenario) -> list[float]:
        if self.mode != "broadcast" or self.aggregate == "naive":
            return []                                   # naive certs repeat votes already verified
        each = P.AGGREGATES[self.aggregate]["verify_ms"] * 1e6
        return [each * count for group in SCENARIOS[self.mode][scenario]
                for name, _, count in group if name in CERTS]

    def votor_bytes(self, scenario, n=K.VALIDATORS, wire_overhead=K.WIRE_OVERHEAD) -> int:
        """Bytes one validator uploads for Votor in one slot: every datagram to every other node."""
        return (n - 1) * sum(size + frags * wire_overhead for size, frags, _ in self.datagrams(scenario))

    def rotor_bytes(self, block_bytes: Fraction) -> Fraction:
        """Average bytes a validator uploads to disseminate one block of `block_bytes`.

        Each shred travels leader -> relay -> every node, so the network sends it n times and the
        average validator sends it once. Fluid model: block bytes / data bytes per shred shreds.
        """
        kappa = Fraction(K.TOTAL_SHREDS, K.DATA_SHREDS)
        d = self.shred_data_bytes()
        shreds = kappa * block_bytes / d
        total = shreds * (K.PAYLOAD_MAX + K.WIRE_OVERHEAD)
        cev = self.commitment_evidence()
        if self.granularity == "block":
            total += K.TOTAL_SHREDS * (K.SLOT_FIELD + K.HASH_FIELD + self.ev_bytes(cev) + K.WIRE_OVERHEAD)
        elif self.granularity == "slice":
            slices = shreds / K.TOTAL_SHREDS
            total += slices * K.TOTAL_SHREDS * (K.SLOT_FIELD + K.SLICE_INDEX_FIELD + K.HASH_FIELD
                                                + self.ev_bytes(cev) + K.WIRE_OVERHEAD)
        return total

    def epoch_bytes(self, n=K.VALIDATORS) -> Fraction:
        """Bytes a validator uploads once per epoch: its key list and its channel handshakes."""
        total = Fraction((n - 1) * self.key_list_bytes())
        if self.kem is not None:
            k, a = P.KEMS[self.kem], P.SIGNATURES[self.channel_auth]
            total += Fraction((n - 1) * (k["pk"] + k["ct"] + 2 * a["sig"]), 2)
        return total

    def overhead_bytes_per_slot(self, scope: str) -> Fraction:
        """Average upload per validator per slot beyond the block's own erasure-coded content."""
        kappa = Fraction(K.TOTAL_SHREDS, K.DATA_SHREDS)
        txs = Fraction(K.REF_TPS * K.SLOT_MS, 1000)
        if scope == "consensus":      # the block is fixed: reference transactions, classical size
            block = txs * (K.TX_BASE_BYTES + K.TX_CLASSICAL_AUTH_BYTES)
            floor = kappa * block
        elif scope == "stack":        # the block carries this design's transactions
            block = txs * self.tx_bytes()
            floor = kappa * txs * K.TX_BASE_BYTES
        else:
            raise DesignError(f"unknown scope {scope}")
        total = Fraction(0)
        for scenario, permille in K.SCENARIO_PERMILLE.items():
            per_slot = Fraction(self.votor_bytes(scenario))
            if scenario != "skip":                      # a skipped slot disseminates no block
                per_slot += self.rotor_bytes(block) - floor
            total += Fraction(permille, 1000) * per_slot
        return total + self.epoch_bytes() / K.EPOCH_SLOTS

    def score(self, scope: str) -> int:
        """Bits per second, averaged over an epoch, rounded up."""
        return math.ceil(self.overhead_bytes_per_slot(scope) * 8 * 1000 / K.SLOT_MS)

    def verify_core_ms(self, scenario: str = "good") -> dict:
        """Verification work per validator in one slot of this scenario, on one reference core.

        A vote or approval is verified once per sender; a certificate once per slot.
        """
        n = K.VALIDATORS
        votor = (n - 1) * sum(v for _, _, v in self.datagrams(scenario)) + sum(self.cert_verify_ns(scenario))
        txs = Fraction(K.REF_TPS * K.SLOT_MS, 1000)
        d = self.shred_data_bytes()
        shreds = Fraction(K.TOTAL_SHREDS, K.DATA_SHREDS) * txs * self.tx_bytes() / d
        cev = self.commitment_evidence()
        per_shred = (6 + ots.blocks(d)) * K.COMPRESSION_NS         # leaf hash and a 6-level path
        if self.granularity == "shred":
            per_shred += self.ev_verify_ns(cev)
        block = float(shreds) * per_shred
        if self.granularity == "block":
            block += K.TOTAL_SHREDS * self.ev_verify_ns(cev)
        elif self.granularity == "slice":
            block += float(shreds) * self.ev_verify_ns(cev)        # one commitment copy per shred
        tx = float(txs) * (P.SIGNATURES[self.tx_scheme]["verify_us"] or 0) * 1000
        return {"votor": votor / 1e6, "blocks": block / 1e6, "transactions": tx / 1e6,
                "total": (votor + block + tx) / 1e6}
