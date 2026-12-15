import hashlib
import io
import unittest

from pycoin.encoding.b58 import a2b_hashed_base58
from pycoin.networks.registry import network_for_netcode


class TrianglesTest(unittest.TestCase):
    def setUp(self):
        self.tri = network_for_netcode("TRI")

    def test_addresses(self):
        payload = bytes(range(20))
        public = "T9yED5xMV5ARV98BexN97aLZ1UUq7eKSxm"
        script = "CGTun4vhDQ21E6xykS3MAwGSiowvr8QjBH"
        self.assertEqual(self.tri.address.for_p2pkh(payload), public)
        self.assertEqual(self.tri.address.for_p2sh(payload), script)
        self.assertEqual(self.tri.parse.address(public).address(), public)
        self.assertEqual(self.tri.parse.address(script).address(), script)
        self.assertIsNone(self.tri.parse.address(public[:-1] + "n"))
        self.assertIsNone(self.tri.parse.address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"))
        btc = network_for_netcode("BTC")
        self.assertIsNone(self.tri.parse.address(btc.address.for_p2pkh_wit(payload)))

    def test_key_formats(self):
        for compressed in (False, True):
            key = self.tri.keys.private(1, is_compressed=compressed)
            expected = (
                b"\xc1" + (1).to_bytes(32, "big") + (b"\x01" if compressed else b"")
            )
            self.assertEqual(a2b_hashed_base58(key.wif()), expected)
            self.assertEqual(self.tri.parse.wif(key.wif()).address(), key.address())
        root = self.tri.keys.bip32_seed(bytes(range(16)))
        for private, prefix in [(False, "0488b21e"), (True, "0488ade4")]:
            text = root.hwif(as_private=private)
            self.assertEqual(a2b_hashed_base58(text)[:4], bytes.fromhex(prefix))
            self.assertEqual(self.tri.parse.bip32(text).address(), root.address())

    def test_signed_message_header(self):
        data = b"\x1aTriangles Signed Message:\n\x03TRI"
        digest = hashlib.sha256(hashlib.sha256(data).digest()).digest()
        self.assertEqual(
            self.tri.msg.hash_for_signing("TRI"), int.from_bytes(digest, "big")
        )

    def test_no_bitcoin_transactions(self):
        with self.assertRaises(NotImplementedError):
            self.tri.tx.parse(io.BytesIO())
        with self.assertRaises(NotImplementedError):
            self.tri.tx(1, [], [])


if __name__ == "__main__":
    unittest.main()
