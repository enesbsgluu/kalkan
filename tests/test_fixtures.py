"""Every labelled case must produce exactly its expected set of checks."""
import pytest

from cases import CASES, build
from kalkan.engine import scan


@pytest.mark.parametrize("name", sorted(CASES))
def test_case(tmp_path, name):
    got = {f.check for f in scan(build(tmp_path, name)).active}
    assert got == set(CASES[name]["expect"]), name


def test_cases_cover_every_check_both_ways():
    from kalkan.checks import catalog
    for cid in catalog():
        assert any(cid in c["expect"] for c in CASES.values()), f"{cid} has no vulnerable case"
        assert any(cid not in c["expect"] and cid.lower() in n for n, c in CASES.items()), f"{cid} has no clean case"
