"""Hardware epistemic kill-switch (Anúbis Veto) domain package."""

from .anubis_veto import AnubisVeto, _q, build_module, main, smoke_test

__all__ = ["AnubisVeto", "_q", "build_module", "smoke_test", "main"]
