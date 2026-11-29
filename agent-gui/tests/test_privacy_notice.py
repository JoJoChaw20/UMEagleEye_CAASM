"""The data-collection notice: in Bahasa Melayu and English (PDPA s.7(3)), saying the same things."""
import re

from eagleeye import privacy


def _headings(html):
    return re.findall(r"<h3>(.*?)</h3>", html)


def test_notice_is_in_both_languages_with_the_english_prevails_clause():
    assert privacy.CONSENT_VERSION >= 8
    assert "Bahasa Melayu" in privacy.NOTICE_HTML and "English" in privacy.NOTICE_HTML
    assert privacy.NOTICE_HTML.index(privacy.NOTICE_HTML_MS) < privacy.NOTICE_HTML.index(privacy.NOTICE_HTML_EN)
    assert "versi bahasa Inggeris hendaklah diguna pakai" in privacy.NOTICE_HTML
    assert "the English version prevails" in privacy.NOTICE_HTML
    assert " / " in privacy.NOTICE_TITLE


def test_both_versions_have_the_same_sections_and_say_the_same_things():
    assert len(_headings(privacy.NOTICE_HTML_MS)) == len(_headings(privacy.NOTICE_HTML_EN)) == 7
    flat = lambda s: re.sub(r"\s+", " ", s)  # noqa: E731
    ms_text, en_text = flat(privacy.NOTICE_HTML_MS), flat(privacy.NOTICE_HTML_EN)
    for ms, en in [("USB", "USB"), ("cap jari", "fingerprints"), ("bilangan", "number"), ("HTTPS", "HTTPS"),
                   ("Clear inventory", "Clear inventory"), ("Tidak sekali-kali dikumpulkan", "Never collected")]:
        assert ms in ms_text and en in en_text, (ms, en)
