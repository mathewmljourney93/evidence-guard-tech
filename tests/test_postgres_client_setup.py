"""CI client setup isolates signed sources and fails closed on installation errors."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(os.name == "nt", reason="Ubuntu CI shell setup")
@pytest.mark.parametrize("fail_update", [False, True])
def test_scoped_client_setup(tmp_path: Path, fail_update: bool) -> None:
    commands = tmp_path / "commands"
    commands.mkdir()
    log = tmp_path / "calls"
    ubuntu = tmp_path / "ubuntu.sources"
    ubuntu.write_text("Types: deb\nURIs: https://ubuntu.example.invalid\n")
    dump = tmp_path / "pg_dump"
    environment_file = tmp_path / "github-env"
    sudo = commands / "sudo"
    sudo.write_text('#!/bin/bash\nexec "$@"\n')
    curl = commands / "curl"
    curl.write_text(
        '#!/bin/bash\nwhile [ "$1" != "-o" ]; do shift; done\nprintf "synthetic-key" > "$2"\n'
    )
    apt = commands / "apt-get"
    apt.write_text(
        '#!/bin/bash\nprintf "%s\\n" "$*" >> "$CALL_LOG"\n'
        'scope="${4#Dir::Etc::sourceparts=}"\n'
        '[ "$2" = "Dir::Etc::sourcelist=/dev/null" ] || exit 20\n'
        '[ "$(ls "$scope" | wc -l)" = 2 ] || exit 21\n'
        'grep -q "Signed-By:" "$scope/pgdg.sources" || exit 22\n'
        'grep -q "https://apt.postgresql.org" "$scope/pgdg.sources" || exit 23\n'
        'if [ "$5" = update ] && [ "$FAIL_UPDATE" = 1 ]; then exit 42; fi\n'
        'if [ "$5" = install ]; then\n'
        '  printf "#!/bin/bash\\necho PostgreSQL-17\\n" > "$DUMP"\n'
        '  chmod +x "$DUMP"\nfi\n'
    )
    for command in commands.iterdir():
        command.chmod(0o755)
    script = (ROOT / "infra/ci/postgres_client.sh").read_text()
    script = script.replace("/etc/apt/sources.list.d/ubuntu.sources", str(ubuntu))
    script = script.replace("/usr/lib/postgresql/17/bin/pg_dump", str(dump))
    result = subprocess.run(
        ["bash", "-c", script],
        env={
            **os.environ,
            "PATH": str(commands) + os.pathsep + os.environ["PATH"],
            "CALL_LOG": str(log),
            "FAIL_UPDATE": "1" if fail_update else "0",
            "DUMP": str(dump),
            "GITHUB_ENV": str(environment_file),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )
    if fail_update:
        assert result.returncode == 42
        assert "install" not in log.read_text()
        assert not environment_file.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert "install -y postgresql-client-17" in log.read_text()
        assert "EG_POSTGRES_BIN=/usr/lib/postgresql/17/bin" in environment_file.read_text()
    assert ubuntu.read_text() == "Types: deb\nURIs: https://ubuntu.example.invalid\n"
