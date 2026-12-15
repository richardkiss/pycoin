"""Triangles mainnet address and key formats.

See triangles_v5 v6.2.6.8 src/base58.h and src/main.h. Extended keys use
the standard xpub/xprv encoding, as in the TRI coininfo integration.
"""

from pycoin.coins.bitcoin.Tx import Tx
from pycoin.networks.bitcoinish import create_bitcoinish_network


class TrianglesTx(Tx):
    """Prevent Bitcoin serialization of TRI transactions, which include nTime."""

    def __init__(self, *args, **kwargs):
        raise NotImplementedError("TRI transaction construction is not supported")

    @classmethod
    def parse(cls, f, allow_segwit=None):
        raise NotImplementedError("TRI transaction parsing is not supported")


network = create_bitcoinish_network(
    symbol="TRI",
    network_name="Triangles",
    subnet_name="mainnet",
    wif_prefix_hex="c1",
    address_prefix_hex="41",
    pay_to_script_prefix_hex="1c",
    bip32_prv_prefix_hex="0488ade4",
    bip32_pub_prefix_hex="0488b21e",
    tx=TrianglesTx,
)
