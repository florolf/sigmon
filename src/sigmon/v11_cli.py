from requests.compat import bytes
import argparse
import logging
import sys
import base64

from typing import Self
from dataclasses import dataclass
from pathlib import Path

from tlog_scales.signing import Vkey
from tlog_scales.tlog import TreeHead, Checkpoint, InclusionProof
from tlog_scales.policy import Policy

from . import sigsum
from .utils import sha256

logger = logging.getLogger(__name__)

def build_parser():
    parser = argparse.ArgumentParser(prog="sigsum-v1.1", description="Tools for migrating to Sigsum v1.1")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")

    subparsers = parser.add_subparsers(title="subcommands", dest="command", required=True)

    subparsers.add_parser("convert-policy", help="Convert a legacy policy to tlog-policy (stdin to stdout)")

    subparser = subparsers.add_parser("convert-proof", help="Convert a legacy proof to tlog-proof")
    subparser.add_argument('policy', type=Path, help='policy path')
    subparser.add_argument('proof', type=str, help='path to proof or - for stdin')
    subparser.add_argument('-i', '--ignore-unknown', action='store_true', help='ignore cosignatures without matching policy entries')
    subparser.add_argument('-r', '--refresh', action='store_true', help='refresh proof against log')

    return parser


def do_convert_policy():
    def parse_key(key: str, witness: str | None = None) -> Vkey:
        pubkey = bytes.fromhex(key)
        if len(pubkey) != 32:
            raise ValueError(f'{key} is the wrong length for an Ed25519 pubkey')

        if witness is not None:
            name = witness
            key_type = 4
        else:
            key_hash = sha256(pubkey).hex()
            name = f'sigsum.org/v1/tree/{key_hash}'
            key_type = 1

        return Vkey(name, None, key_type, pubkey)

    for line in sys.stdin:
        match line.split():
            case ['log', pubkey, *url]:
                vkey = parse_key(pubkey)
                print(' '.join(['log', vkey.serialize(), *url]))

            case ['witness', name, pubkey, *url]:
                vkey = parse_key(pubkey, name)
                print(' '.join(['witness', name, vkey.serialize(), *url]))

            case _:
                sys.stdout.write(line)


@dataclass(frozen=True)
class SigsumProof:
    cp: Checkpoint
    ip: InclusionProof
    key_hash: bytes
    signature: bytes

    @classmethod
    def from_text(cls, text: str, key_hints: dict[bytes, Vkey], ignore_unknown: bool = False) -> Self:
        segments = text.split('\n\n')

        header = sigsum.parse_ascii(segments[0])
        version = int(header['version'][0][0])
        if version != 2:
            raise ValueError(f'unsupported proof version (is {version}, wanted 2)')

        log_key_hash = bytes.fromhex(header['log'][0][0])
        if not log_key_hash in key_hints:
            raise RuntimeError(f'no log matching key_hash {log_key_hash.hex()} found in key hints')

        cp = sigsum.parse_v1_tree_head(segments[1], key_hints[log_key_hash], key_hints, ignore_unknown=ignore_unknown)
        ip = sigsum.parse_inclusion_proof(cp.size, segments[2])

        key_hash = bytes.fromhex(header['leaf'][0][0])
        signature = bytes.fromhex(header['leaf'][0][1])

        return cls(cp, ip, key_hash, signature)

    def serialize_tlog_proof(self) -> str:
        def b64enc(data: bytes) -> str:
            return base64.b64encode(data).decode('ascii')

        lines = ['c2sp.org/tlog-proof@v1']

        extra = bytearray()
        extra += b'sigsum.org/v1/proof-leaf\x00'
        extra += self.key_hash
        extra += self.signature

        lines.append(f'extra {b64enc(bytes(extra))}')
        lines.append(f'index {self.ip.leaf_index}')
        for h in self.ip.node_hashes:
            lines.append(b64enc(h))

        return '\n'.join(lines) + '\n\n' + self.cp.serialize()


def do_convert_proof(args):
    with open(args.policy, 'r') as f:
        policy = Policy.from_text(f.read())

    proof_text = None
    if args.proof == '-':
        proof_text = sys.stdin.read()
    else:
        with open(args.proof, 'r') as f:
            proof_text = f.read()

    key_hints = {}
    for log_key, _ in policy.logs:
        key_hash = sha256(log_key.pubkey)
        key_hints[key_hash] = log_key

    for entity in policy.entities.values():
        if isinstance(entity, Vkey) and entity.sig_type == 4:
            key_hash = sha256(entity.pubkey)
            key_hints[key_hash] = entity

    proof = SigsumProof.from_text(proof_text, key_hints, ignore_unknown=args.ignore_unknown)
    if not args.refresh:
        sys.stdout.write(proof.serialize_tlog_proof())
        sys.exit(0)

    log = None
    for vkey, url in policy.logs:
        if vkey.name != proof.cp.origin:
            continue

        if url is None:
            logging.error('no url for log %s', vkey.name)
            sys.exit(1)

        log = sigsum.SigsumLogAPI(url, vkey, api_version='1.1')

    if log is None:
        logging.error('no log found in policy for origin %s', vkey.name)
        sys.exit(1)

    cp = log.get_tree_head()
    policy.check(cp)

    # we need the checksum to construct the get-inclusion-proof request (which
    # uses the leaf hash), but this isn't part of the proof, so we have to
    # re-fetch the leaf first.
    leaf = log.get_leaves(proof.ip.leaf_index, proof.ip.leaf_index+1)[0]

    if leaf.key_hash != proof.key_hash:
        logging.error('fetched leaf key hash (%s) != proof leaf key hash (%s)', leaf.key_hash.hex(), proof.key_hash.hex())
        sys.exit(1)

    if leaf.signature != proof.signature:
        logging.error('fetched leaf signature (%s) != proof leaf signature (%s)', leaf.signature.hex(), proof.signature.hex())
        sys.exit(1)

    ip = log.get_inclusion_proof(cp.size, leaf)

    new_proof = SigsumProof(cp, ip, proof.key_hash, proof.signature)
    sys.stdout.write(new_proof.serialize_tlog_proof())


def main():
    args = build_parser().parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    match args.command:
        case 'convert-policy':
            do_convert_policy()
        case 'convert-proof':
            do_convert_proof(args)


if __name__ == "__main__":
    main()
