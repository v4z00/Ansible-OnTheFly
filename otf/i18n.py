"""German and English messages for Ansible OnTheFly."""

LANGUAGES = ("de", "en")
_active = "de"


def language() -> str:
    return _active


def set_language(lang: str) -> None:
    global _active
    if lang not in LANGUAGES:
        raise ValueError("Expected de or en")
    _active = lang


def tr(de: str, en: str, **values) -> str:
    """Render the selected static template with the supplied values."""
    template = en if language() == "en" else de
    return template.format(**values) if values else template
