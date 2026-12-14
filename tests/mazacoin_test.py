from pycoin.symbols.mzc import network


def test_p2pkh_uses_version_byte_50():
    address = network.address.for_p2pkh(b'\x11' * 20)
    assert address.startswith('M')
    assert len(address) == 34


def test_p2sh_uses_version_byte_9():
    # MazaCoin's pay to script hash version byte is 9, which gives addresses starting with 4.
    # A two byte prefix produced 38 character addresses that are not valid base58check.
    address = network.address.for_p2s(b'\x51')
    assert address.startswith('4')
    assert len(address) == 34


def test_bech32_hrp():
    address = network.address.for_p2pkh_wit(b'\x11' * 20)
    assert address.startswith('maza1')
