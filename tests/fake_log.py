import utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tlog_scales.signing import Ed25519CosignatureSigner, NoteSignature, PlainEd25519Signer, Vkey
from tlog_scales.tlog import Checkpoint, ConsistencyProof, InclusionProof, TreeHead

from sigmon.sigsum import (
    SigsumLogAPI,
    TreeLeaf,
)
from sigmon.utils import sha256


class FakeWitness:
    def __init__(self, name: str):
        self.name = name

        seed = sha256(("witness\x00" + name).encode())
        self.key = Ed25519PrivateKey.from_private_bytes(seed)
        self.vkey = Vkey(name, None, 4, self.key.public_key().public_bytes_raw())

        self.time = 0
        self.active = True

    def cosign(self, th: TreeHead) -> NoteSignature | None:
        if not self.active:
            return None

        sig_payload = f"cosignature/v1\ntime {self.time}\n{th.serialize()}".encode()
        data = self.time.to_bytes(8) + self.key.sign(sig_payload)
        return NoteSignature.from_vkey_signature(self.vkey, data)

    def policy_line(self) -> str:
        return f'witness {self.name} {self.vkey.pubkey.hex()}'


class FakeSigsumLog(SigsumLogAPI):
    def __init__(self, name: str):
        self.name = name

        seed = sha256(("log\x00" + name).encode())
        key = Ed25519PrivateKey.from_private_bytes(seed)
        pubkey = key.public_key().public_bytes_raw()

        self.origin = f'sigsum.org/v1/tree/{sha256(pubkey).hex()}'
        self.signer = PlainEd25519Signer(self.origin, key)
        self.pubkey = self.signer.vkey

        self.endpoint = f'http://{name}.example.com'
        self.leaves: list[TreeLeaf] = []
        self.witnesses: list[FakeWitness] = []

    def append(self, leaf: TreeLeaf) -> int:
        idx = len(self.leaves)
        self.leaves.append(leaf)
        return idx

    def add_witness(self, w: FakeWitness) -> None:
        self.witnesses.append(w)

    def policy_line(self) -> str:
        return f'log {self.signer.vkey.pubkey.hex()} {self.endpoint}'

    def _raw_leaves(self, n: int | None = None) -> list[bytes]:
        if n is None:
            n = len(self.leaves)

        return [l.serialize() for l in self.leaves[:n]]

    def get_tree_head(self) -> Checkpoint:
        th = TreeHead(
            origin = self.origin,
            size = len(self.leaves),
            root_hash = utils.mth(self._raw_leaves())
        )

        sigs = []

        sigs.append(self.signer.sign(th))

        for w in self.witnesses:
            cs = w.cosign(th)

            if cs is not None:
                sigs.append(cs)

        return Checkpoint(th, tuple(sigs))

    def get_leaves(self, start: int, end: int) -> list[TreeLeaf]:
        return list(self.leaves[start:end])

    def get_inclusion_proof(self, size: int, leaf: TreeLeaf) -> InclusionProof:
        if size <= 1:
            raise ValueError(f'size ({size}) must be larger than 1')

        index = self.leaves.index(leaf)
        if index >= size:
            raise ValueError(f'leaf index {index} is past specified tree size {size}')

        return InclusionProof(
            leaf_index=index,
            tree_size=size,
            node_hashes=utils.inclusion_path(index, self._raw_leaves(size)),
        )

    def get_consistency_proof(self, old_size: int, new_size: int) -> ConsistencyProof:
        if old_size == 0 or old_size == new_size:
            raise ValueError(f'invalid arguments old_size={old_size} new_size={new_size}')

        return ConsistencyProof(
            old_size,
            new_size,
            utils.consistency_proof(old_size, self._raw_leaves()),
        )
