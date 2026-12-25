"""Regression tests for i18n completeness across all supported languages."""

from __future__ import annotations

import unittest

from i18n import PACKS, SUPPORTED_LANGUAGES
from locked_file_manager.dialog_i18n import _LF_PACKS, tr_lf

_REQUIRED_UI_KEYS = (
    "btn_locked_file",
    "btn_pc_base",
    "lbl_target",
    "btn_browse",
    "btn_ws_copy",
    "card_fmt",
    "card_packer",
    "card_risk",
    "lbl_search",
    "btn_prev",
    "btn_next",
    "btn_web_view",
    "tab_ai",
    "tab_static",
    "tab_rea",
    "tab_folder",
    "tab_pc",
    "tab_json",
)


class I18nCompletenessTests(unittest.TestCase):
    def test_all_supported_languages_define_required_ui_keys(self) -> None:
        for code, _label in SUPPORTED_LANGUAGES:
            pack = PACKS.get(code)
            self.assertIsNotNone(pack, f"Missing language pack: {code}")
            for key in _REQUIRED_UI_KEYS:
                self.assertIn(key, pack, f"Missing {key!r} in {code}")
                self.assertTrue(
                    str(pack[key]).strip(),
                    f"Empty {key!r} in {code}",
                )

    def test_non_english_packs_do_not_leave_english_fallbacks(self) -> None:
        en_pack = PACKS["en"]
        for code, _label in SUPPORTED_LANGUAGES:
            if code in {"ko", "en"}:
                continue
            pack = PACKS[code]
            for key in (
                "btn_locked_file",
                "btn_pc_base",
                "lbl_target",
                "btn_browse",
                "btn_ws_copy",
                "card_fmt",
                "card_packer",
                "card_risk",
                "btn_web_view",
                "tab_ai",
                "tab_static",
                "tab_rea",
                "tab_folder",
                "tab_pc",
                "btn_hash",
            ):
                self.assertNotEqual(
                    pack[key],
                    en_pack[key],
                    f"{code}.{key} still matches English fallback",
                )

    def test_locked_file_dialog_i18n_covers_all_languages(self) -> None:
        ko_keys = set(_LF_PACKS["ko"].keys())
        for code, _label in SUPPORTED_LANGUAGES:
            self.assertIn(code, _LF_PACKS)
            self.assertEqual(set(_LF_PACKS[code].keys()), ko_keys)
            self.assertTrue(tr_lf(code, "title"))
            for key, val in _LF_PACKS[code].items():
                self.assertNotIn("?", val, f"Corrupted '?' in {code}.{key}: {val!r}")
            if code not in {"ko", "en"}:
                self.assertNotEqual(
                    tr_lf(code, "title"), tr_lf("en", "title")
                )


if __name__ == "__main__":
    unittest.main()
