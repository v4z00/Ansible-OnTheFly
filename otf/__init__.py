"""Prepare and run Ansible OnTheFly."""


class IntegrityError(RuntimeError):
    """Source or runtime integrity failed; callers must not fall back."""
