from pathlib import Path

import pytest

from pyvpn.cli import main
from pyvpn.cli.install import (
    InstallError,
    InstallFile,
    desktop_file_path,
    render_desktop_file,
    render_systemd_unit,
    systemd_unit_path,
    write_install_file,
)


def test_render_systemd_unit() -> None:
    unit = render_systemd_unit("/opt/pyvpn/bin/pyvpn-daemon")
    assert "ExecStart=/opt/pyvpn/bin/pyvpn-daemon" in unit
    assert "Restart=on-failure" in unit
    assert "WantedBy=multi-user.target" in unit


def test_render_systemd_unit_rejects_multiline_executable() -> None:
    with pytest.raises(InstallError, match="control characters"):
        render_systemd_unit("/usr/bin/pyvpn\nrm")


@pytest.mark.parametrize("control", ["\x00", "\t", "\x1f", "\x7f"])
def test_render_systemd_unit_rejects_control_characters(control: str) -> None:
    with pytest.raises(InstallError, match="control characters"):
        render_systemd_unit(f"/usr/bin/pyvpn{control}")


def test_render_desktop_file() -> None:
    entry = render_desktop_file("Japan browsing")
    assert "Name=pyvpn Japan browsing" in entry
    assert 'Exec="/usr/bin/pyvpn" run -p "name:Japan browsing" -- /bin/sh' in entry
    assert "Terminal=true" in entry


def test_render_desktop_file_preserves_numeric_policy_name() -> None:
    entry = render_desktop_file("2")
    assert 'run -p "name:2" -- /bin/sh' in entry


def test_render_desktop_file_quotes_executable_with_spaces() -> None:
    entry = render_desktop_file("Japan", "/opt/My App/bin/pyvpn")
    assert 'Exec="/opt/My App/bin/pyvpn" run -p "name:Japan" -- /bin/sh' in entry


def test_render_desktop_file_escapes_shell_characters() -> None:
    entry = render_desktop_file("$Japan`test", "/opt/$Bin`/pyvpn")
    assert 'Exec="/opt/\\$Bin\\`/pyvpn" run -p "name:\\$Japan\\`test" -- /bin/sh' in entry


def test_render_desktop_file_escapes_percent_field_codes() -> None:
    entry = render_desktop_file("Japan%F", "/opt/MyApp/pyvpn%U")
    assert 'run -p "name:Japan%%F" -- /bin/sh' in entry
    assert 'Exec="/opt/MyApp/pyvpn%%U"' in entry


def test_render_systemd_unit_quotes_executable_with_spaces() -> None:
    unit = render_systemd_unit("/opt/My App/bin/pyvpn-daemon")
    assert 'ExecStart="/opt/My App/bin/pyvpn-daemon"' in unit


def test_render_desktop_file_rejects_empty_policy() -> None:
    with pytest.raises(InstallError, match="policy name"):
        render_desktop_file(" ")


@pytest.mark.parametrize("control", ["\x00", "\t", "\x1f", "\x7f"])
def test_render_desktop_file_rejects_control_characters(control: str) -> None:
    with pytest.raises(InstallError, match="control characters"):
        render_desktop_file(f"Japan{control}")


def test_default_install_paths() -> None:
    assert systemd_unit_path("system") == Path("/etc/systemd/system/pyvpn.service")
    assert desktop_file_path("Japan browsing", "system") == Path(
        "/usr/share/applications/pyvpn-japan-browsing.desktop"
    )


def test_write_install_file(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "pyvpn.service"
    write_install_file(InstallFile(path, "[Unit]\n"))
    assert path.read_text(encoding="utf-8") == "[Unit]\n"


def test_write_install_file_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "pyvpn.service"
    other = tmp_path / "other"
    other.write_text("keep", encoding="utf-8")
    target.symlink_to(other)

    with pytest.raises(InstallError, match="symlink"):
        write_install_file(InstallFile(target, "[Unit]\n"))
    assert other.read_text(encoding="utf-8") == "keep"


@pytest.fixture
def no_daemon_on_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pyvpn.cli.shutil.which", lambda name: None)


@pytest.mark.usefixtures("no_daemon_on_path")
def test_install_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["install", "--scope", "system", "--root", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "ExecStart=/usr/bin/pyvpn-daemon" in output
    assert not (tmp_path / "etc/systemd/system/pyvpn.service").exists()


@pytest.mark.usefixtures("no_daemon_on_path")
def test_install_write(tmp_path: Path) -> None:
    assert (
        main(
            [
                "install",
                "--scope",
                "system",
                "--root",
                str(tmp_path),
                "--write",
            ]
        )
        == 0
    )
    path = tmp_path / "etc/systemd/system/pyvpn.service"
    assert "ExecStart=/usr/bin/pyvpn-daemon" in path.read_text(encoding="utf-8")


def test_install_defaults_to_the_installed_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    daemon = tmp_path / "venv" / "bin" / "pyvpn-daemon"
    monkeypatch.setattr(
        "pyvpn.cli.shutil.which", lambda name: str(daemon) if name == "pyvpn-daemon" else None
    )
    assert main(["install", "--root", str(tmp_path)]) == 0
    assert f"ExecStart={daemon}" in capsys.readouterr().out


def test_desktop_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(
            [
                "--json",
                "desktop",
                "--policy",
                "Japan",
                "--root",
                str(tmp_path),
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert '"written": false' in output
    assert "pyvpn-Japan" not in output


def _config_with_policies(tmp_path: Path, *names: str) -> Path:
    import json

    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "targets": [{"name": "jp", "interface": "wg-jp"}],
                "policies": [
                    # A policy needs 'apps' to place anything; the loader
                    # rejects one without a binding.
                    {"name": name, "targets": ["jp"], "on_down": "block", "apps": [{"name": "x"}]}
                    for name in names
                ],
            }
        )
    )
    return path


def test_desktop_warns_when_the_policy_is_not_in_the_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config_with_policies(tmp_path, "Japan")
    code = main(
        [
            "--json",
            "desktop",
            "--policy",
            "Jappan",
            "--config",
            str(config),
            "--root",
            str(tmp_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0  # a typo is worth a warning, not a refused launcher
    assert '"warning"' in captured.out
    assert "not defined in the configuration" in captured.out
    assert "not defined in the configuration" in captured.err


def test_desktop_stays_quiet_when_the_policy_exists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config_with_policies(tmp_path, "Japan")
    code = main(
        [
            "--json",
            "desktop",
            "--policy",
            "Japan",
            "--config",
            str(config),
            "--root",
            str(tmp_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert '"warning"' not in captured.out
    assert "not defined" not in captured.err


def test_desktop_ignores_a_missing_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Rendering before the config exists is legitimate: no config, no warning.
    missing = tmp_path / "absent.json"
    code = main(
        [
            "--json",
            "desktop",
            "--policy",
            "Japan",
            "--config",
            str(missing),
            "--root",
            str(tmp_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert '"warning"' not in captured.out
    assert "not defined" not in captured.err
