from __future__ import annotations

from pathlib import Path

from antivirus360.paths import SitePathResolver, site_webroots


def test_shadow_path_maps_to_fst_and_logical(tmp_path: Path) -> None:
    resolver = SitePathResolver(tmp_path)
    physical = tmp_path / "site12" / "shadow" / "var" / "www" / "html" / "wp-config.php"

    resolved = resolver.resolve(physical)

    assert resolved.site == "site12"
    assert resolved.layer == "shadow"
    assert resolved.physical == physical
    assert resolved.view == tmp_path / "site12" / "fst" / "var" / "www" / "html" / "wp-config.php"
    assert resolved.logical == "/var/www/html/wp-config.php"


def test_fst_path_maps_to_shadow(tmp_path: Path) -> None:
    resolver = SitePathResolver(tmp_path)
    view = tmp_path / "site3" / "fst" / "var" / "www" / "html" / "index.php"
    view.parent.mkdir(parents=True)
    view.write_text("<?php echo 1;", encoding="utf-8")

    assert resolver.resolve(view).layer == "fst"
    assert resolver.view_to_shadow(view) == tmp_path / "site3" / "shadow" / "var" / "www" / "html" / "index.php"


def test_path_outside_virtual_root_is_other(tmp_path: Path) -> None:
    resolver = SitePathResolver(tmp_path / "virtual")
    resolved = resolver.resolve(tmp_path / "elsewhere" / "file.php")

    assert resolved.site == ""
    assert resolved.layer == "other"


def test_is_within_rejects_sibling_site(tmp_path: Path) -> None:
    site1 = tmp_path / "site1"
    site2 = tmp_path / "site2"
    site1.mkdir()
    site2.mkdir()

    assert SitePathResolver.is_within(site1 / "file.php", site1)
    assert not SitePathResolver.is_within(site2 / "file.php", site1)
    assert not SitePathResolver.is_within(site1 / ".." / "site2" / "x.php", site1)

def test_site_webroots_prefers_fst(tmp_path: Path) -> None:
    (tmp_path / "site1" / "fst" / "var" / "www").mkdir(parents=True)
    (tmp_path / "site1" / "shadow" / "var" / "www").mkdir(parents=True)
    (tmp_path / "site2" / "shadow" / "var" / "www").mkdir(parents=True)

    roots = dict(site_webroots(tmp_path))

    assert roots["site1"] == tmp_path / "site1" / "fst" / "var" / "www"
    assert roots["site2"] == tmp_path / "site2" / "shadow" / "var" / "www"
