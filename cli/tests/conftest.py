"""No test reads this machine's own commontraces settings, its caches, or the network.
Without this a test's answer depended on which privacy model the machine was set to use."""
import os, sys
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import commontraces as ct


@pytest.fixture(autouse=True)
def _a_machine_of_its_own(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("machine")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.setenv("APPDATA", str(home / "config"))  # what Windows has in place of those two
    monkeypatch.setenv("LOCALAPPDATA", str(home / "cache"))
    for name in ("COMMONTRACES_PII_MODEL", "COMMONTRACES_PII_CUTOFF"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COMMONTRACES_NO_UPDATE", "1")  # no test starts the daily check for a newer cli
    monkeypatch.setenv("COMMONTRACES_GITLEAKS", "off")  # and none fetches gitleaks: the tests for it name a stand-in

    def nowhere(name):
        raise RuntimeError(f"couldn't look up {name} on Hugging Face (tests don't use the network)")
    monkeypatch.setattr(ct, "_hub_files", nowhere)
    ct._PLANS.clear()
    ct._GITLEAKS_TRIED.clear()
