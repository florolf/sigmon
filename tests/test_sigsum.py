from textwrap import dedent

from sigmon.sigsum import parse_consistency_proof, parse_inclusion_proof

def test_parse_inclusion_proof():
    ascii_ = dedent("""
    leaf_index=2062
    node_hash=46476e59a8ce1aa665a415c5e069e828e56e9c15f9f02b7da82cb059bf3c1ae8
    node_hash=594cf74511d1aeafc981160f7226cc67893246722a1d820c7e1245c684f658b6
    node_hash=0439ce916cf13455c1dec507ce8e6ae44e7443ffd611044424d9cc080591387d
    node_hash=c83420a707810b251a145f460d4cb6191fd68910d68190a8685b7ce9bf4d5c5a
    """)

    ip = parse_inclusion_proof(4096, ascii_)
    assert ip.leaf_index == 2062
    assert ip.tree_size == 4096
    assert len(ip.node_hashes) == 4

def test_parse_consistency_proof():
    proof = dedent("""
    node_hash=afad6ae234a601d44861f59da736e67b2a55c00a93b77b346f00721b57f18df7
    node_hash=e3e006db2ec949ed6fa18de8487d347ee6293dd22326649e46cdab3ba673e25f
    node_hash=21fbcfceada959fc837ec8eb0de186801baa9b8cfd5431469fe25d4e8d74b5b0
    node_hash=9739d644cd2a42be41866419fcfe65056efe6a2afdaeb616314217fc7f4d1006
    node_hash=b1ef9fed4f1b8e86c5d13e61c7d6bb259a8958139b1ad59086dba6dd46aafb7a
    node_hash=72545f8c68cd4e33e0ab8012be2a9054fba08fb8dd379e20d79b18207db9cc30
    node_hash=6ed6bab8c0d1440aa99f3ee8101aeb380ed7de12946335cf9dc6d96d93bc92c8
    node_hash=26807016f4669efb5600d29c45a141d8227a7e8dc3c206e82131aec08c14259e
    """)

    cp = parse_consistency_proof(12849, 12851, proof)
    cp.check(
        bytes.fromhex("6ea77db6c6dbf3e5a026ba10d5ccf8ee68d2f385cc592e4e6c75f1c2b7f62969"),
        bytes.fromhex("4ccedda0c3e6afc83cfcddfad7df3d95cbd1e857ecf3cf0569b8f69ce32727f8")
    )
