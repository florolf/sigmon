import argparse
import logging
import sys

from tlog_scales.signing import Vkey

from .utils import sha256

logger = logging.getLogger(__name__)

def build_parser():
    parser = argparse.ArgumentParser(prog="sigsum-v1.1", description="Tools for migrating to Sigsum v1.1")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")

    subparsers = parser.add_subparsers(title="subcommands", dest="command", required=True)

    subparsers.add_parser("convert-policy", help="Convert a legacy policy to tlog-policy (stdin to stdout)")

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
            keyhash = sha256(pubkey).hex()
            name = f'sigsum.org/v1/tree/{keyhash}'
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


def main():
    args = build_parser().parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    match args.command:
        case 'convert-policy':
            do_convert_policy()


if __name__ == "__main__":
    main()
