import subprocess
from tempfile import TemporaryDirectory

import pretend
import pytest
from packaging.version import Version

import pip_audit._virtual_env as _virtual_env
from pip_audit import _subprocess
from pip_audit._virtual_env import VirtualEnv, VirtualEnvError


@pytest.mark.online
def test_virtual_env():
    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        ve.create(ve_dir)
        packages = list(ve.installed_packages)
    assert packages[0][0] == "Flask"
    assert packages[0][1] == Version("2.0.1")


def test_virtual_env_report_provenance(monkeypatch):
    report = {
        "install": [
            {
                "metadata": {"name": "Flask", "version": "2.0.1"},
                "download_info": {
                    "url": "https://files.pythonhosted.org/packages/flask-2.0.1-py3-none-any.whl"
                },
            }
        ]
    }

    class FakeTempFile:
        name = "report.json"

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(_virtual_env.json, "load", lambda _file: report)
    monkeypatch.setattr(_virtual_env, "NamedTemporaryFile", lambda **_kwargs: FakeTempFile())
    monkeypatch.setattr(_virtual_env, "TemporaryDirectory", lambda: _FakeContext())
    monkeypatch.setattr(_virtual_env, "run", lambda *_args, **_kwargs: "")

    ve = VirtualEnv(["flask==2.0.1"])
    ve.post_setup(
        type(
            "Context",
            (),
            {"env_exe": "python"},
        )()
    )

    name, version, provenance = list(ve.installed_packages)[0]
    assert name == "Flask"
    assert version == Version("2.0.1")
    assert provenance.locations == (
        "https://files.pythonhosted.org/packages/flask-2.0.1-py3-none-any.whl",
    )
    assert provenance.sources[0].public is True


class _FakeContext:
    def __enter__(self):
        return "tmp"

    def __exit__(self, *_args):
        return False


def test_virtual_env_incorrect_usage():
    ve = VirtualEnv(["flask==2.0.1"])

    with pytest.raises(VirtualEnvError):
        list(ve.installed_packages)


def test_virtual_env_failed_package_installation(monkeypatch):
    original_run = _subprocess.run

    def run_mock(args, **kwargs):
        if "flask==2.0.1" in args:
            raise _subprocess.CalledProcessError("barf", stderr="")
        # If it's not the package installation command, then call the original run
        return original_run(args, **kwargs)

    monkeypatch.setattr(_virtual_env, "run", run_mock)

    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError):
            ve.create(ve_dir)


def test_virtual_env_failed_pip_upgrade(monkeypatch):
    original_run = _subprocess.run

    def run_mock(args, **kwargs):
        # We have to be a bit more specific than usual here because the `EnvBuilder` invokes
        # `ensurepip` with similar looking arguments and we DON'T want to mock that call.
        if {"install", "--upgrade", "pip"}.issubset(set(args)):
            raise _subprocess.CalledProcessError("barf", stderr="")
        # If it's not a call to upgrade pip, then call the original run
        return original_run(args, **kwargs)

    monkeypatch.setattr(_virtual_env, "run", run_mock)

    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError):
            ve.create(ve_dir)


def test_virtual_env_failed_permission_error(monkeypatch):
    """
    This is a mocked test for GH#732, which is really caused by a user's
    default `$TMPDIR` having the `noexec` flag set. We have no easy way
    to unit test this, so we hopefully replicate its effect with a monkeypatch.
    """

    monkeypatch.setattr(subprocess, "run", pretend.raiser(PermissionError))
    with TemporaryDirectory() as ve_dir:
        ve = VirtualEnv(["flask==2.0.1"])
        with pytest.raises(VirtualEnvError, match=r"^Couldn't execute in a temporary directory .+"):
            ve.create(ve_dir)
