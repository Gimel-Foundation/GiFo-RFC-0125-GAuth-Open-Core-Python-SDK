"""Tests for SDK version and optional runtime dependency metadata."""

from pathlib import Path
import importlib
import re


SDK_ROOT = Path(__file__).resolve().parents[1]


def test_package_version_uses_sdk_module_as_single_source():
    pyproject = (SDK_ROOT / "pyproject.toml").read_text()
    readme = (SDK_ROOT / "README.md").read_text()

    assert re.search(r'dynamic\s*=\s*\[\s*"version"\s*\]', pyproject)
    assert re.search(r'\[tool\.hatch\.version\]\s*path\s*=\s*"gauth_core/__init__\.py"', pyproject)
    assert not re.search(r"(?m)^version\s*=", pyproject)
    assert "Version 0.91" not in readme
    assert "Version 0.92" not in readme


def test_optional_extras_declare_runtime_crypto_dependencies():
    pyproject = (SDK_ROOT / "pyproject.toml").read_text()
    optional_dependencies = pyproject.split("[project.optional-dependencies]", 1)[1]

    assert '"cryptography>=41.0"' in optional_dependencies
    assert '"joserfc>=1.7.0,<2.0"' in optional_dependencies
    assert '"PyNaCl>=1.5.0"' in optional_dependencies


def test_http_app_uses_the_sdk_version(monkeypatch):
    app_module = importlib.import_module("gauth_core.http.app")

    class FakeFastAPI:
        def __init__(self, **kwargs):
            self.version = kwargs["version"]
            self.state = type("FakeAppState", (), {})()

        def exception_handler(self, *_args, **_kwargs):
            return lambda handler: handler

        def get(self, *_args, **_kwargs):
            return lambda handler: handler

        def post(self, *_args, **_kwargs):
            return lambda handler: handler

        def delete(self, *_args, **_kwargs):
            return lambda handler: handler

        def middleware(self, *_args, **_kwargs):
            return lambda handler: handler

        def add_middleware(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(app_module, "HAS_FASTAPI", True)
    monkeypatch.setattr(app_module, "FastAPI", FakeFastAPI, raising=False)

    from gauth_core import __version__

    assert app_module.create_app(production_mode=False).version == __version__
