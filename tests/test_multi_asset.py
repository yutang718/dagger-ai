"""Multi-asset engagement: a campaign covers several in-scope assets under one
run. Unit-tests the asset-list building, the shared step budget, scope widening
across assets, and the API's asset sanitiser. The per-asset engagement loop
itself is exercised by the engine's integration behaviour, not here."""
from core import engine, scope
from core.api.campaigns import _clean_assets


# ------------------------------------------------- _engagement_assets
def test_assets_primary_first_and_deduped():
    out = engine._engagement_assets(
        "http://primary", ["http://extra1", "http://primary/", "http://extra2"], 6)
    assert out == ["http://primary", "http://extra1", "http://extra2"]


def test_assets_drops_non_http_extras_but_keeps_primary_asis():
    # a bare-host primary is kept (already an authorized target); extras must be URLs
    out = engine._engagement_assets("primary-host", ["ftp://x", "javascript:1", "http://ok"], 6)
    assert out == ["primary-host", "http://ok"]


def test_assets_capped():
    extras = [f"http://h{i}" for i in range(20)]
    out = engine._engagement_assets("http://p", extras, 3)
    assert out == ["http://p", "http://h0", "http://h1"]


def test_assets_empty_extras_is_just_primary():
    assert engine._engagement_assets("http://p", [], 6) == ["http://p"]
    assert engine._engagement_assets("http://p", None, 6) == ["http://p"]


# ------------------------------------------------------- _split_budget
def test_budget_single_asset_is_unchanged():
    assert engine._split_budget(12, 1) == 12
    assert engine._split_budget(12, 0) == 12


def test_budget_is_split_across_assets():
    assert engine._split_budget(12, 3) == 4
    assert engine._split_budget(12, 4) == 3


def test_budget_floor_is_two():
    assert engine._split_budget(12, 10) == 2  # 12//10 == 1 → floored to 2


# ------------------------------------- scope spans every asset's host
def test_scope_includes_all_asset_hosts():
    sc = scope.from_campaign("http://a.com", out_of_scope="",
                             in_scope="b.com\nc.com")
    assert sc.in_scope("http://a.com/x")      # primary
    assert sc.in_scope("http://b.com/y")      # extra asset host
    assert sc.in_scope("http://c.com")        # extra asset host
    assert not sc.in_scope("http://evil.com")  # anything else stays out


def test_scope_exclude_still_wins_over_asset_host():
    sc = scope.from_campaign("http://a.com", out_of_scope="b.com",
                             in_scope="b.com")
    # an asset host that is also carved out must still be refused (exclude wins)
    assert not sc.in_scope("http://b.com/x")
    assert sc.why_blocked("http://b.com/x") != ""


# ------------------------------------------------- API _clean_assets
def test_clean_assets_strips_dedups_and_drops_empty():
    assert _clean_assets(["  http://a ", "", "http://a", "http://b\n"]) == \
        ["http://a", "http://b"]


def test_clean_assets_none_is_empty():
    assert _clean_assets(None) == []
