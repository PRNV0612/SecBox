from secbox.dynamic.differential import _outcome_from_listing, _malicious_score


def test_outcome_detects_encryption():
    before = {"a.txt": "100", "b.csv": "200"}
    after = {"a.txt.locked": "110", "b.csv.locked": "210"}  # both encrypted, originals gone
    o = _outcome_from_listing(before, after)
    assert o["created"] == 2 and o["deleted"] == 2 and o["encrypted_like"] == 2


def test_outcome_no_change():
    files = {"a.txt": "100", "b.csv": "200"}
    o = _outcome_from_listing(files, dict(files))
    assert o["created"] == 0 and o["deleted"] == 0 and o["encrypted_like"] == 0


def test_malicious_score_ordering():
    quiet = _malicious_score({"created": 0, "deleted": 0, "modified": 0, "encrypted_like": 0}, 0)
    ransom = _malicious_score({"created": 40, "deleted": 40, "modified": 0, "encrypted_like": 40}, 0)
    beacon = _malicious_score({"created": 0, "deleted": 0, "modified": 0, "encrypted_like": 0}, 10)
    assert quiet == 0.0 and ransom > 0.6 and beacon > 0.0
