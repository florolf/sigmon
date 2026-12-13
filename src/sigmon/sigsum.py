#!/usr/bin/env python3

import logging
import time
from dataclasses import dataclass
from collections import defaultdict

import requests
from tlog_scales.tlog import Checkpoint, ConsistencyProof, InclusionProof, TreeHead
from tlog_scales.signing import Vkey, NoteSignature

from .utils import sha256
from .__about__ import VERSION as SIGMON_VERSION

logger = logging.getLogger(__name__)

def parse_ascii(doc: str) -> dict[str, list[list[str]]]:
    out = defaultdict(list)

    for line in doc.splitlines():
        if not line:
            continue

        key, value = line.split('=', 1)
        out[key].append(value.split())

    return out


@dataclass(frozen=True)
class TreeLeaf:
    checksum: bytes
    signature: bytes
    key_hash: bytes

    def leaf_hash(self):
        return sha256(b'\x00' + self.serialize())

    def __str__(self):
        return f"TreeLeaf(checksum={self.checksum.hex()}, key_hash={self.key_hash.hex()}, signature={self.signature.hex()})"

    def serialize(self):
        return self.checksum + self.signature + self.key_hash


def parse_inclusion_proof(tree_size: int, ascii_: str) -> InclusionProof:
    proof = parse_ascii(ascii_)

    leaf_index = int(proof['leaf_index'][0][0])
    if leaf_index < 0:
        raise ValueError(f'negative leaf index: {leaf_index}')

    node_hashes = [bytes.fromhex(x[0]) for x in proof['node_hash']]

    return InclusionProof(leaf_index, tree_size, node_hashes)


def parse_consistency_proof(old_size: int, new_size: int, ascii_: str) -> ConsistencyProof:
    proof = parse_ascii(ascii_)

    return ConsistencyProof(
        old_size,
        new_size,
        [bytes.fromhex(x[0]) for x in proof['node_hash']]
    )


def parse_v1_tree_head(ascii_: str, log_key: Vkey, witness_hints: dict[bytes, Vkey], ignore_unknown: bool = False) -> Checkpoint:
    data = parse_ascii(ascii_)

    root_hash = bytes.fromhex(data['root_hash'][0][0])
    if len(root_hash) != 32:
        raise ValueError(f'unexpected root_hash length: {len(root_hash)} != 32')

    size = int(data['size'][0][0])
    if size < 0:
        raise ValueError(f'negative tree size: {size}')

    signatures = []

    signatures.append(NoteSignature(
        log_key.name,
        log_key.key_id,
        bytes.fromhex(data['signature'][0][0])
    ))

    for key_hash_str, timestamp, witness_signature in data['cosignature']:
        key_hash = bytes.fromhex(key_hash_str)

        sig_payload = int(timestamp).to_bytes(8) + bytes.fromhex(witness_signature)
        if key_hash in witness_hints:
            vkey = witness_hints[key_hash]
            signatures.append(NoteSignature(
                vkey.name,
                vkey.key_id,
                sig_payload
            ))
        elif not ignore_unknown:
            signatures.append(NoteSignature(
                f'sigsum.org/v1/witness/{key_hash.hex()}',
                0,
                sig_payload
            ))

    return Checkpoint(TreeHead(log_key.name, size, root_hash), tuple(signatures))


class SigsumLogAPI:
    def __init__(self, endpoint: str, pubkey: Vkey, *, api_version: str | None = None):
        if api_version is not None:
            self.api_version = api_version
        else:
            self.api_version = '1'

        self.endpoint = endpoint
        self.pubkey = pubkey
        self.witness_hints = {}

        self.session = requests.Session()
        self.session.headers['User-Agent'] = f'sigmon/{SIGMON_VERSION}'

    def set_witness_hints(self, hints: dict[bytes, Vkey]):
        self.witness_hints = hints

    def do_request(self, *args, timeout=60) -> str:
        url = '/'.join([self.endpoint, *[str(x) for x in args]])

        backoff = 1
        deadline = time.time() + timeout
        while True:
            remaining = max(0, deadline - time.time())

            resp = self.session.get(url, timeout=remaining)
            if resp.status_code == 429:
                if time.time() + backoff < deadline:
                    time.sleep(backoff)
                    backoff *= 2
                    continue

            resp.raise_for_status()

            # avoid charset detection issues, everything we deal with is (a
            # subset of) UTF-8
            return resp.content.decode('utf-8')

    def get_tree_head(self) -> Checkpoint:
        if self.api_version == '1':
            data = self.do_request('get-tree-head')
            cp = parse_v1_tree_head(data, self.pubkey, self.witness_hints)
        elif self.api_version == '1.1':
            data = self.do_request('checkpoint')
            cp = Checkpoint.from_text(data)

            if cp.origin != self.pubkey.name:
                raise ValueError(f'unexpected checkpoint origin {cp.origin}, wanted {self.pubkey.name}')
        else:
            raise NotImplementedError()

        cp.verify(self.pubkey)
        return cp

    def get_leaves(self, start: int, end: int) -> list[TreeLeaf]:
        ascii_ = self.do_request('get-leaves', start, end)
        data = parse_ascii(ascii_)

        result = []
        for checksum, signature, key_hash in data['leaf']:
            result.append(TreeLeaf(
                bytes.fromhex(checksum),
                bytes.fromhex(signature),
                bytes.fromhex(key_hash),
            ))

        return result

    def get_inclusion_proof(self, size: int, leaf: TreeLeaf) -> InclusionProof:
        ascii_ = self.do_request('get-inclusion-proof', size, leaf.leaf_hash().hex())
        return parse_inclusion_proof(size, ascii_)

    def get_consistency_proof(self, old_size: int, new_size: int) -> ConsistencyProof:
        ascii_ = self.do_request('get-consistency-proof', old_size, new_size)
        return parse_consistency_proof(old_size, new_size, ascii_)
