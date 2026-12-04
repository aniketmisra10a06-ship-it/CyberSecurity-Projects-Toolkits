from lanmapper.vendor import is_locally_administered, lookup_vendor


def test_is_locally_administered_true_for_02_prefix():
    assert is_locally_administered("02:fc:00:00:00:05") is True


def test_is_locally_administered_false_for_real_oui():
    assert is_locally_administered("B8:27:EB:11:22:33") is False


def test_lookup_vendor_locally_administered_returns_placeholder():
    vendor = lookup_vendor("02:aa:bb:cc:dd:ee")
    assert "ocally administered" in vendor or "randomized" in vendor.lower()


def test_lookup_vendor_known_fallback_oui():
    vendor = lookup_vendor("B8:27:EB:11:22:33")
    assert vendor != "Unknown vendor"
