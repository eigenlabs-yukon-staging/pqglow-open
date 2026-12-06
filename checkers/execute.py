"""Run the hash-based parts of a design for real and compare them with the analysis.

For every message variant that uses a one-time signature or a hash reveal, this module builds
real keys, a real key tree, a real wire message, and verifies it the way a receiving validator
would: recompute the one-time public value, walk the carried Merkle path, compare with the node
the validator has cached. It then checks that (1) the wire length equals the analysed length,
(2) verification uses exactly the analysed number of compressions, (3) the same evidence opens
to the on-chain root with exactly the analysed number of extra bytes, and (4) altered, misbound
or replayed messages are rejected.

It also checks that a message from another validator is refused, that a by-reference approval
counts only with the vote signed under the matching key, and that the number of tree nodes a
validator must cache equals a direct enumeration of the tree.

Three slots of the 18,000-slot epoch are exercised (first, second, last). The key tree has its
full depth; subtrees that contain none of the three slots are stood in for by synthetic digests.
Evidence of kind "sig" (lattice or stateless hash signatures) is not implemented here: its sizes
come from the registry, and such variants are reported as modelled, not executed.
"""
from __future__ import annotations

import hashlib

import contract as K
import model as M
import ots

TEST_SLOTS = (0, 1, K.EPOCH_SLOTS - 1)
TAG_NODE, TAG_COMMIT, TAG_SECRET, TAG_PAD, TAG_SYNTH = 0x05, 0x06, 0x07, 0x08, 0x09
VALIDATOR = 7


def _det(label: str, size: int) -> bytes:
    out, counter = b"", 0
    while len(out) < size:
        out += hashlib.sha256(f"pqglow/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def _kid(gid: int, slot: int, leaf: int, validator: int = VALIDATOR) -> bytes:
    """Public identity of one one-time key: epoch, validator, slot, key group, leaf."""
    return (b"\x00" * 4 + validator.to_bytes(2, "little") + slot.to_bytes(4, "little")
            + gid.to_bytes(2, "little") + leaf.to_bytes(2, "little") + b"\x00" * 2)


class Tree:
    """One key group's tree for an epoch, real along the test slots, synthetic elsewhere."""

    def __init__(self, design: M.Design, gid: int, name: str, validator: int = VALIDATOR):
        self.d, self.gid, self.name, self.validator = design, gid, name, validator
        self.g = design.groups[name]
        self.n = self.g["hash_bytes"]
        self.seed = _det(f"seed/{validator}/{name}", 32)
        self.schemes = {o: ots.Scheme(p) for o, p in design.ots.items()}
        self.keygen_compressions = 0
        self.memo: dict[tuple[int, int], bytes] = {}

    def secret(self, slot: int, leaf: int) -> bytes:
        return hashlib.sha256(bytes([TAG_SECRET]) + self.seed + _kid(self.gid, slot, leaf, self.validator)).digest()[: self.n]

    def commit(self, H, slot: int, leaf: int, secret: bytes) -> bytes:
        return H(bytes([TAG_COMMIT]) + _kid(self.gid, slot, leaf, self.validator) + secret)[: self.n]

    def leaf(self, slot: int, leaf: int) -> bytes:
        H = ots.Oracle()
        spec = self.g["leaves"][leaf]
        if spec[3] == "ots":
            value = self.schemes[spec[4]].keygen(H, self.seed, _kid(self.gid, slot, leaf, self.validator))
            expect = self.d.ots_metrics[spec[4]]["keygenCompressions"]
            if H.compressions != expect:
                raise AssertionError(f"keygen used {H.compressions} compressions, analysis says {expect}")
        else:
            value = self.commit(H, slot, leaf, self.secret(slot, leaf))
        self.keygen_compressions += H.compressions
        return value

    def join(self, H, level: int, index: int, left: bytes, right: bytes) -> bytes:
        return H(bytes([TAG_NODE]) + self.gid.to_bytes(2, "little") + bytes([level])
                 + index.to_bytes(4, "little") + left + right)[: self.n]

    def node(self, level: int, index: int) -> bytes:
        """Node `level` levels above the leaves; index counts nodes of that level from the left."""
        key = (level, index)
        if key in self.memo:
            return self.memo[key]
        sl = self.g["slot_levels"]
        if level <= sl:
            slot, local = index >> (sl - level), index & ((1 << (sl - level)) - 1)
            live = slot in TEST_SLOTS
        else:
            span = 1 << (level - sl)
            live = any(index * span <= s < (index + 1) * span for s in TEST_SLOTS)
        if not live:
            value = hashlib.sha256(bytes([TAG_SYNTH]) + self.gid.to_bytes(2, "little") + bytes([level])
                                   + index.to_bytes(4, "little")).digest()[: self.n]
        elif level == 0:
            if local < len(self.g["leaves"]):
                value = self.leaf(slot, local)
            else:
                value = hashlib.sha256(bytes([TAG_PAD]) + _kid(self.gid, slot, local, self.validator)).digest()[: self.n]
        else:
            value = self.join(ots.Oracle(), level, index, self.node(level - 1, 2 * index),
                              self.node(level - 1, 2 * index + 1))
        self.memo[key] = value
        return value

    def path(self, slot: int, leaf: int, start: int, stop: int) -> list[bytes]:
        """Siblings from level `start` up to (not including) level `stop`."""
        index = (slot << self.g["slot_levels"]) | leaf
        return [self.node(level, (index >> level) ^ 1) for level in range(start, stop)]

    def climb(self, H, slot: int, leaf: int, value: bytes, start: int, siblings: list[bytes]) -> bytes:
        index = ((slot << self.g["slot_levels"]) | leaf) >> start
        for offset, sibling in enumerate(siblings):
            level = start + offset
            pair = (sibling, value) if index & 1 else (value, sibling)
            index >>= 1
            value = self.join(H, level + 1, index, *pair)
        return value


def _digest(name: str, slot: int, block: bytes) -> bytes:
    return hashlib.sha256(name.encode() + slot.to_bytes(8, "little") + block).digest()


class Runner:
    def __init__(self, design: M.Design):
        self.d = design
        self.trees = {name: Tree(design, gid, name) for gid, name in enumerate(design.groups)}
        # A second validator: its keys must never verify the first one's messages.
        self.other = {name: Tree(design, gid, name, VALIDATOR + 1) for gid, name in enumerate(design.groups)}
        self.errors: list[str] = []
        self.executed = self.modelled = self.rejections = 0

    # A message on the wire: slot | block hash (if carried) | evidence | carried path.
    def build(self, name: str, v: dict, slot: int, instance: int, block: bytes) -> bytes:
        ev = v["evidence"]
        hashed = M.MESSAGES[name]["carries_hash"] and v["when"] == "any"
        head = slot.to_bytes(8, "little") + (block if hashed else b"")
        if ev["kind"] == "mac":
            return head
        if ev["kind"] == "sig":
            return head + _det(f"sig/{name}/{slot}/{instance}", self.d.ev_bytes(ev))
        tree = self.trees[ev["group"]]
        leaf = ev["first_leaf"] + instance
        kid = _kid(tree.gid, slot, leaf, tree.validator)
        if ev["kind"] == "ots":
            body = tree.schemes[ev["ots"]].sign(ots.Oracle(), tree.seed, kid, _digest(name, slot, block))
        else:
            body = tree.secret(slot, leaf)
        return head + body + b"".join(tree.path(slot, leaf, 0, tree.g["path_levels"]))

    def check(self, name: str, v: dict, instance: int, wire: bytes, block_claim: bytes | None = None,
              sender: dict | None = None):
        """Receiver side. Returns (accepted, compressions, leaf value or None).

        `sender` is the key material the receiver holds for the claimed sender (default: the
        validator that built the message).
        """
        ev = v["evidence"]
        hashed = M.MESSAGES[name]["carries_hash"] and v["when"] == "any"
        expect = K.SLOT_FIELD + self.d.part_bytes(name, v)
        if len(wire) != expect:
            return False, 0, None
        slot = int.from_bytes(wire[:8], "little")
        if slot >= K.EPOCH_SLOTS:
            return False, 0, None
        pos = 8
        block = wire[pos:pos + 32] if hashed else block_claim
        pos += 32 if hashed else 0
        if ev["kind"] in ("sig", "mac"):
            return True, 0, None
        tree = (sender or self.trees)[ev["group"]]
        n, p = tree.n, tree.g["path_levels"]
        leaf = ev["first_leaf"] + instance
        kid = _kid(tree.gid, slot, leaf, tree.validator)
        own = len(wire) - pos - p * n
        body, tail = wire[pos:pos + own], wire[pos + own:]
        H = ots.Oracle()
        if ev["kind"] == "ots":
            value = tree.schemes[ev["ots"]].recover(H, kid, _digest(name, slot, block), body)
            if value is None:
                return False, H.compressions, None
        else:
            value = tree.commit(H, slot, leaf, body)
        siblings = [tail[i * n:(i + 1) * n] for i in range(p)]
        top = tree.climb(H, slot, leaf, value, 0, siblings)
        cached = tree.node(p, ((slot << tree.g["slot_levels"]) | leaf) >> p)   # the validator's list
        return top == cached, H.compressions, value

    def run_variant(self, name: str, v: dict):
        ev = v["evidence"]
        label = f"{name} ({v['when']})"
        if ev["kind"] in ("sig", "mac"):
            self.modelled += 1
            return
        self.executed += 1
        tree = self.trees[ev["group"]]
        count = M.MESSAGES[name]["max_per_slot"] if v["when"] == "any" else M.REFERENCES[name][v["when"]][1]
        analysed = round(self.d.ev_verify_ns(ev) / K.COMPRESSION_NS)
        exact = ev["kind"] == "reveal" or self.d.ots[ev["ots"]].family == "target-sum"
        for slot in TEST_SLOTS:
            for instance in range(count):
                block = _det(f"block/{slot}/{instance}", 32)
                wire = self.build(name, v, slot, instance, block)
                size = K.SLOT_FIELD + self.d.part_bytes(name, v)
                if len(wire) != size:
                    self.errors.append(f"{label}: wire message is {len(wire)} B, analysis says {size}")
                    continue
                ok, used, value = self.check(name, v, instance, wire, block)
                if not ok:
                    self.errors.append(f"{label}: honest message rejected (slot {slot})")
                    continue
                if used > analysed or (exact and used != analysed):
                    self.errors.append(f"{label}: verification used {used} compressions, analysis says {analysed}")
                # Opening to the on-chain root for a third party.
                leaf = ev["first_leaf"] + instance
                p, depth = tree.g["path_levels"], tree.g["depth"]
                rest = tree.path(slot, leaf, p, depth)
                if len(rest) * tree.n != self.d.ev_opening_bytes(ev):
                    self.errors.append(f"{label}: opening is {len(rest) * tree.n} B, analysis says "
                                       f"{self.d.ev_opening_bytes(ev)}")
                carried = tree.path(slot, leaf, 0, p)
                if tree.climb(ots.Oracle(), slot, leaf, value, 0, carried + rest) != tree.node(depth, 0):
                    self.errors.append(f"{label}: opening does not reach the epoch root")
                self.tamper(name, v, slot, instance, wire, block, label)

    def tamper(self, name, v, slot, instance, wire, block, label):
        def must_reject(what, *args):
            self.rejections += 1
            if self.check(*args)[0]:
                self.errors.append(f"{label}: {what} was accepted (slot {slot})")

        ev = v["evidence"]
        hashed = M.MESSAGES[name]["carries_hash"] and v["when"] == "any"
        start = 8 + (32 if hashed else 0)
        for pos in sorted({start, (start + len(wire)) // 2, len(wire) - 1}):
            bad = bytearray(wire)
            bad[pos] ^= 0x20
            must_reject(f"a flipped bit at byte {pos}", name, v, instance, bytes(bad), block)
        other_slot = (slot + 1) % K.EPOCH_SLOTS
        must_reject("a replay in another slot", name, v, instance,
                    other_slot.to_bytes(8, "little") + wire[8:], block)
        must_reject("a truncated message", name, v, instance, wire[:-1], block)
        must_reject("a message from another validator", name, v, instance, wire, block, self.other)
        if hashed:
            bad = bytearray(wire)
            bad[8] ^= 1
            must_reject("another block hash", name, v, instance, bytes(bad), block)
        elif ev["kind"] == "ots":
            must_reject("another referenced block", name, v, instance, wire, _det("elsewhere", 32))
        # The same evidence presented under any other one-time key of its group.
        leaves = self.d.groups[ev["group"]]["leaves"]
        for other in range(len(leaves)):
            if other == ev["first_leaf"] + instance:
                continue
            o_name, o_var, o_inst = leaves[other][0], self.d.messages[leaves[other][0]][leaves[other][1]], leaves[other][2]
            o_hashed = M.MESSAGES[o_name]["carries_hash"] and o_var["when"] == "any"
            if o_hashed == hashed and o_var["evidence"]["kind"] == ev["kind"] and (
                    ev["kind"] == "reveal" or o_var["evidence"]["ots"] == ev["ots"]):
                must_reject(f"reuse as {o_name} #{o_inst}", o_name, o_var, o_inst, wire, block)

    def accept_reference(self, name: str, v: dict, own: bytes, ref_wire: bytes | None, instance: int = 0):
        """Count the by-reference message number `instance`: (accepted, block it stands for).

        Message j refers to the vote the sender signed with its j-th key for that vote type, and
        to no other: the reveal itself does not depend on the block.
        """
        ref_name = M.REFERENCES[name][v["when"]][0]
        ref = self.d.messages[ref_name][-1]
        if ref_wire is None or not self.check(ref_name, ref, instance, ref_wire)[0]:
            return False, None                      # no valid vote under the sender's matching key
        if own[:8] != ref_wire[:8]:
            return False, None                      # the vote is for another slot
        block = ref_wire[8:40]                      # the block is read from the vote, not the sender
        return self.check(name, v, instance, own, block)[0], block

    def run_reference(self, name: str, v: dict):
        """A by-reference variant counts only together with the signed message it points to."""
        label = f"{name} ({v['when']})"
        ref_name, count = M.REFERENCES[name][v["when"]]
        ref = self.d.messages[ref_name][-1]
        slot = TEST_SLOTS[1]
        blocks = [_det(f"ref-block/{j}", 32) for j in range(count)]
        owns = [self.build(name, v, slot, j, blocks[j]) for j in range(count)]
        votes = [self.build(ref_name, ref, slot, j, blocks[j]) for j in range(count)]
        checked = ref["evidence"]["kind"] in ("ots", "reveal")     # registry signatures are not run
        for j in range(count):
            ok, got = self.accept_reference(name, v, owns[j], votes[j], j)
            if not ok or got != blocks[j]:
                self.errors.append(f"{label}: honest reference pair {j} rejected")
            cases = {"no referenced vote": (owns[j], None),
                     "a vote from another slot": (owns[j], self.build(ref_name, ref, TEST_SLOTS[0], j, blocks[j]))}
            if checked:
                forged = bytearray(votes[j])
                forged[8] ^= 1
                cases["a vote with an altered block hash"] = (owns[j], bytes(forged))
                for other in range(count):
                    if other != j:               # a reveal must not move to another of the sender's votes
                        cases[f"vote {other} in place of vote {j}"] = (owns[j], votes[other])
                        cases[f"reveal {other} in place of reveal {j}"] = (owns[other], votes[j])
            for what, (own, ref_wire) in cases.items():
                self.rejections += 1
                if self.accept_reference(name, v, own, ref_wire, j)[0]:
                    self.errors.append(f"{label}: counted with {what}")

    def run_key_lists(self):
        """The cached node count and key generation work, against direct enumeration."""
        for name, tree in self.trees.items():
            g = tree.g
            if not g["leaves"]:
                continue
            p, sl, m = g["path_levels"], g["slot_levels"], len(g["leaves"])
            if p > g["depth"]:
                continue
            nodes = {((slot << sl) | leaf) >> p for slot in range(K.EPOCH_SLOTS) for leaf in range(m)}
            if len(nodes) != g["cached_nodes"]:
                self.errors.append(f"group {name}: the tree has {len(nodes)} nodes at level {p}, "
                                   f"analysis says {g['cached_nodes']}")
        measured = sum(t.keygen_compressions for t in self.trees.values()) / len(TEST_SLOTS)
        if measured > self.d.keygen_compressions_per_slot():
            self.errors.append(f"key generation used {measured:.0f} compressions per slot, analysis allows "
                               f"{self.d.keygen_compressions_per_slot()}")

    def run(self) -> dict:
        for name, variants in self.d.messages.items():
            for v in variants:
                try:
                    self.run_variant(name, v)
                    if v["when"] != "any":
                        self.run_reference(name, v)
                except AssertionError as exc:
                    self.errors.append(f"{name} ({v['when']}): {exc}")
        self.run_key_lists()
        return {"errors": self.errors, "executedVariants": self.executed, "modelledVariants": self.modelled,
                "rejectionTests": self.rejections}


def execute(design: M.Design) -> dict:
    return Runner(design).run()
