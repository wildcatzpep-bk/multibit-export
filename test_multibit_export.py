"""Run: python3 test_multibit_export.py   (all keys here are made up; never send coins to them)"""
import hashlib, unittest
import multibit_export as m

PRIV, PW = bytes(range(1, 33)), "pass wörd 1"
WALLET = bytes.fromhex("0a166f72672e626974636f696e2e70726f64756374696f6e1a6b08021a210284bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b032440a10000102030405060708090a0b0c0d0e0f123006732c74f1ab622b255c3afe3d67edfe9771da5590d307e157aac488e7014e63f620aca5f9cec659a6a1523911fecca4224708011220000000000000000000000000000000000000000000000000000000000000000018043a1f08f09309121976a914587c9bfc87a837a056f716c2f9de891adbc46c9088ac2802320a0a0873616c7473616c74")
PLAIN = bytes.fromhex("0a166f72672e626974636f696e2e70726f64756374696f6e1a67080112200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f201a410484bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b08cc43d63b2859d469fee15f31c9edb5324266e6fd0407e87382d60fc4511acd8")
CIPHER = bytes.fromhex("6d656e646f7a610073616c7473616c74000102030405060708090a0b0c0d0e0fd6f3d3671cc0f2ae729938c4c5644b081eba0ab202dea725b798d8e86271a56b7f52ffbcc9e093c92316f8ca2b66f2c0805bfe437002c11a25cd4f1592d987e01517d8e9b40f377c0b544232567358d71984713ac224680d3baf17f0115997e692228dd8aa5ffa6a862b56c4a7986a8fdad453c87b028cd5525d4c73e2065852849a7eba2dd61dfdf208ee5f4429eb96")
KEYFILE = b'U2FsdGVkX19zYWx0c2FsdBjU46ynt5rsYoS/vwOmRWhqJcmPcjRRP3pr9yLcWJRYVz6Zb9HzO8LVumqJoLafZTIuWR4aUrNatz+PNJiQMFDPZAAyA4Gsnvz2MQR+wistKtRX/7OxWSELwChyQzuyGg=='

class T(unittest.TestCase):
    def test_primitives(self):
        self.assertEqual(m.aes_cbc(bytes(range(32)), bytes(16), bytes.fromhex("8ea2b7ca516745bfeafc49904b496089"), False),
                         bytes.fromhex("00112233445566778899aabbccddeeff"))            # FIPS-197 C.3
        self.assertEqual(m._ripemd160_py(b"").hex(), "9c1185a5c5e9fc54612808977ee8f548b2258d31")
        self.assertEqual(m._ripemd160_py(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        self.assertEqual(m._ripemd160_py(b"1234567890" * 8).hex(), "9b752e45573d4b39f4dbd3323cab82bf63326bfb")
        one = (1).to_bytes(32, "big")
        self.assertEqual(m.address(m.pubkey(one, True)), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
        self.assertEqual(m.address(m.pubkey(one, False)), "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm")
        self.assertEqual(m.wif(one, True), "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")
    def test_files(self):
        for b, name, comp in ((WALLET, "a.wallet", True), (CIPHER, "a.wallet.cipher", False), (KEYFILE, "a.key", True)):
            with self.subTest(name):
                self.assertTrue(m.needs_password(b, name))
                self.assertEqual(m.open_file(b, name, PW), [(PRIV, comp)])
                for i in range(3 if name != "a.key" else 1000):       # chance-valid padding must still be rejected
                    with self.assertRaises(m.BadPassword): m.open_file(b, name, f"wrong{i}")
    def test_unencrypted(self):
        self.assertFalse(m.needs_password(PLAIN, "a.wallet"))
        self.assertEqual(m.open_file(PLAIN, "a.wallet"), [(PRIV, False)])
    def test_balance(self): self.assertEqual(m.parse_wallet(WALLET)[2], 150000)
    def test_garbage(self):
        with self.assertRaises(m.MALFORMED): m.parse_wallet(b"\xac\xed\0\5junk")

if __name__ == "__main__": unittest.main()
