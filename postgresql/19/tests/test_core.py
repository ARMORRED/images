"""Function of the postgresql image, seen by a client and by an operator."""

import gzip
import json
import lzma
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import (
    PASSWORD,
    Secret,
    Start,
    container_logs,
    exec_text,
    host_port,
    wait_until_exited,
    wait_until_listening,
)

# A container of podman-py, which has no type information.
Container = Any

LINE = json.loads((Path(__file__).parent.parent / "version.json").read_text())

# Extensions of the upstream image.
EXTENSIONS = set(
    """
    amcheck autoinc bloom btree_gin btree_gist citext cube dblink dict_int dict_xsyn earthdistance
    file_fdw fuzzystrmatch hstore insert_username intagg intarray isn lo ltree moddatetime pageinspect
    pg_buffercache pg_freespacemap pg_logicalinspect pg_prewarm pg_stash_advice pg_stat_statements pg_surgery pg_trgm
    pg_visibility pg_walinspect pgcrypto pgrowlocks pgstattuple plpgsql postgres_fdw refint seg sslinfo
    tablefunc tcn tsm_system_rows tsm_system_time unaccent uuid-ossp xml2
    """.split()
)

# Extensions the locked tier drops: xml2 needs libxslt, the others reach other servers or
# files, or build SQL from their arguments.
LOCKED_DROPS = {"xml2", "dblink", "file_fdw", "postgres_fdw", "refint"}

# configure options of the upstream image that only the hardened tier has.
HARDENED_ONLY = ["llvm", "gssapi", "ldap", "pam", "systemd", "libnuma", "liburing", "libxml", "libxslt"]


def host_tool(
    command: list[str], stdin: bytes = b"", environment: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Run a program of the devShell. The arguments are constants and paths of this suite."""
    return subprocess.run(  # noqa: S603
        command, input=stdin, env=os.environ | (environment or {}), capture_output=True, check=False
    )


def psql(container: Container, *statements: str, **settings: str) -> tuple[int, str, str]:
    """Run statements in one session of psql on the host; return exit code, stdout and stderr.

    settings are connection variables of libpq in lower case, such as pguser.
    """
    connection = {"pguser": "postgres", "pgdatabase": "postgres", "pgpassword": PASSWORD} | settings
    connection |= {"pghost": "127.0.0.1", "pgport": str(host_port(container, 5432)), "pgconnect_timeout": "10"}
    command = ["psql", "-X", "-w", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
    for statement in statements:
        command += ["-c", statement]
    result = host_tool(command, environment={name.upper(): setting for name, setting in connection.items()})
    return result.returncode, result.stdout.decode(errors="replace").rstrip("\n"), result.stderr.decode()


# The options of a server that serves TLS with the certificate in /run/secrets.
TLS_OPTIONS = ["postgres", "-c", "ssl=on"] + [
    "-c",
    "ssl_cert_file=/run/secrets/server.crt",
    "-c",
    "ssl_key_file=/run/secrets/server.key",
]


def client_environment(tier: str) -> dict[str, str]:
    """Return what a client in the container needs: the locked tier asks for the password."""
    return {"PGPASSWORD": PASSWORD} if tier == "locked" else {}


def query(container: Container, *statements: str, **settings: str) -> str:
    """Run statements that must succeed; return their unaligned output."""
    exit_code, stdout, stderr = psql(container, *statements, **settings)
    assert exit_code == 0, f"{statements}: {stderr}"
    return stdout


class TestServer:
    """A server started with only POSTGRES_PASSWORD."""

    def test_version(self, container: Container) -> None:
        """The server is the version that version.json names."""
        assert query(container, "SHOW server_version") == LINE["version"]

    def test_password_is_scram(self, container: Container) -> None:
        """Clients authenticate with SCRAM-SHA-256, and the server keeps only its verifier."""
        assert query(container, "SELECT auth_method FROM pg_hba_file_rules WHERE address = 'all'") == "scram-sha-256"
        verifier = query(container, "SELECT rolpassword FROM pg_authid WHERE rolname = 'postgres'")
        assert verifier.startswith("SCRAM-SHA-256$")

    def test_wrong_password_is_refused(self, container: Container) -> None:
        """A client with another password does not log in."""
        exit_code, _, stderr = psql(container, "SELECT 1", pgpassword="wrong")
        assert exit_code != 0 and "password authentication failed" in stderr

    def test_defaults_of_the_upstream_image(self, container: Container) -> None:
        """Data directory, socket directory, encoding, locale and checksums are those of upstream."""
        assert query(container, "SHOW data_directory") == f"/var/lib/postgresql/{LINE['line']}/docker"
        assert query(container, "SHOW unix_socket_directories") == "/var/run/postgresql"
        assert query(container, "SHOW server_encoding") == "UTF8"
        assert query(container, "SELECT datcollate FROM pg_database WHERE datname = 'postgres'") == "en_US.utf8"
        assert query(container, "SHOW data_checksums") == "on"

    def test_collations_and_time_zones(self, container: Container) -> None:
        """libc and ICU collations sort, and the time zone database is present."""
        assert query(container, """SELECT 'a' < 'B' COLLATE "en_US.utf8" """) == "t"
        assert query(container, """SELECT 'ä' < 'z' COLLATE "de-x-icu" """) == "t"
        local_time = query(container, "SELECT timestamptz '2025-07-01 12:00Z' AT TIME ZONE 'Europe/Warsaw'")
        assert local_time == "2025-07-01 14:00:00"

    def test_socket_client(self, container: Container, tier: str) -> None:
        """psql and pg_isready in the container reach the server through the default socket."""
        assert exec_text(container, ["pg_isready"])[0] == 0
        command = ["psql", "-U", "postgres", "-Atc", "SELECT 6 * 7"]
        exit_code, output = exec_text(container, command, client_environment(tier))
        assert exit_code == 0 and output.strip() == "42", output

    @pytest.mark.parametrize("method", ["gzip", "lz4", "zstd"])
    def test_dump(self, container: Container, method: str, tier: str) -> None:
        """pg_dump writes each compression format."""
        dump = f"/var/lib/postgresql/{method}.dump"
        exit_code, output = exec_text(
            container,
            ["pg_dump", "-U", "postgres", "-Fc", f"--compress={method}", "-f", dump],
            client_environment(tier),
        )
        assert exit_code == 0, output

    def test_deep_recursion_is_an_error(self, container: Container) -> None:
        """Endless recursion reaches max_stack_depth and leaves the server running."""
        body = "BEGIN RETURN endless($1 + 1); END"
        query(container, f"CREATE FUNCTION endless(int) RETURNS int LANGUAGE plpgsql AS '{body}'")
        _, _, stderr = psql(container, "SELECT endless(1)")
        assert "54001: stack depth limit exceeded" in stderr
        assert "terminated by signal" not in container_logs(container)

    def test_documented_sample_configuration(self, container: Container) -> None:
        """The sample configuration is at the path the upstream documentation names."""
        exit_code, output = exec_text(container, ["cat", "/usr/share/postgresql/postgresql.conf.sample"])
        assert exit_code == 0 and "\nlisten_addresses = '*'" in output


class TestFeatures:
    """What each tier can do."""

    def test_extensions(self, container: Container, tier: str) -> None:
        """The hardened tier has the extensions of upstream, the locked tier all it keeps; all install."""
        names = set(query(container, "SELECT name FROM pg_available_extensions").splitlines())
        assert names == (EXTENSIONS if tier == "hardened" else EXTENSIONS - LOCKED_DROPS)
        query(container, *(f'CREATE EXTENSION IF NOT EXISTS "{name}" CASCADE' for name in sorted(names)))

    @pytest.mark.parametrize("option", HARDENED_ONLY)
    def test_optional_feature(self, container: Container, tier: str, option: str) -> None:
        """The hardened tier is built with the optional features of upstream; the locked tier is not."""
        configure = query(container, "SELECT setting FROM pg_config WHERE name = 'CONFIGURE'")
        assert (f"--with-{option}'" in configure) == (tier == "hardened"), configure
        assert (f"--without-{option}'" in configure) == (tier == "locked"), configure

    def test_sepgsql(self, container: Container, start: Start, tier: str) -> None:
        """Both tiers have sepgsql: off by default, and it refuses to work without a SELinux policy.

        Enforcement of a policy needs a host with SELinux and is not tested here.
        """
        assert query(container, "SHOW shared_preload_libraries").count("sepgsql") == 0
        # The server starts only when the module and the libselinux it links load.
        command = ["postgres", "-c", "shared_preload_libraries=sepgsql"]
        server = start(command, environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(server)
        script = query(server, "SELECT setting FROM pg_config WHERE name = 'SHAREDIR'") + "/contrib/sepgsql.sql"
        # The module answers the installation script that upstream documents for it.
        command = ["psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-f", script]
        exit_code, output = exec_text(server, command, client_environment(tier))
        assert exit_code != 0 and "sepgsql is not currently enabled" in output, output

    def test_jit(self, container: Container, tier: str) -> None:
        """The hardened tier compiles an expensive query, with inlining; the locked tier interprets it."""
        plan = query(
            container,
            "SET jit = on",
            "SET jit_above_cost = 0",
            "SET jit_inline_above_cost = 0",
            "SET jit_optimize_above_cost = 0",
            "EXPLAIN ANALYZE SELECT sum(i * 2 + length(i::text)) FROM generate_series(1, 9999) i",
        )
        assert ("Inlining true" in plan) == (tier == "hardened"), plan

    def test_xml(self, container: Container, tier: str) -> None:
        """The hardened tier parses XML; the locked tier refuses to."""
        _, stdout, stderr = psql(container, "SELECT (xpath('/a/b/text()', '<a><b>x</b></a>'))[1]")
        if tier == "hardened":
            assert stdout == "x", stderr
        else:
            assert "0A000: unsupported XML feature" in stderr


class TestConfiguration:
    """The environment variables, files and options of the upstream image."""

    def test_no_password_is_refused(self, start: Start) -> None:
        """Without a password the container exits and says which variable is missing."""
        container = start()
        assert wait_until_exited(container) == 1
        assert "You must specify POSTGRES_PASSWORD" in container_logs(container)

    def test_root_is_refused(self, start: Start) -> None:
        """The container does not run as root, and says so."""
        container = start(user="0:0", environment={"POSTGRES_PASSWORD": PASSWORD})
        assert wait_until_exited(container) == 1
        assert "does not run as root" in container_logs(container)

    def test_plain_run(self, start: Start) -> None:
        """Without any restriction or tmpfs the entrypoint logs no error, and shared memory is POSIX."""
        container = start(
            environment={"POSTGRES_PASSWORD": PASSWORD},
            read_only=False,
            mounts=[],
            cap_drop=[],
            no_new_privileges=False,
        )
        wait_until_listening(container)
        assert query(container, "SHOW dynamic_shared_memory_type") == "posix"
        logs = container_logs(container)
        assert "not found" not in logs and "Permission denied" not in logs and "not permitted" not in logs, logs

    def test_another_uid(self, start: Start) -> None:
        """The container runs with a uid that has no account."""
        container = start(user="12345:12345", environment={"POSTGRES_PASSWORD": PASSWORD})
        wait_until_listening(container)
        assert query(container, "SELECT 1") == "1"

    def test_trust(self, start: Start, tier: str) -> None:
        """POSTGRES_HOST_AUTH_METHOD=trust needs no password and logs a warning; locked refuses it."""
        container = start(environment={"POSTGRES_HOST_AUTH_METHOD": "trust"})
        if tier == "locked":
            assert wait_until_exited(container) == 1
            assert "scram-sha-256 only" in container_logs(container)
            return
        wait_until_listening(container)
        assert query(container, "SELECT 1", pgpassword="") == "1"
        assert "WARNING: POSTGRES_HOST_AUTH_METHOD" in container_logs(container)

    def test_environment(self, start: Start) -> None:
        """POSTGRES_USER, POSTGRES_DB, POSTGRES_INITDB_ARGS and server options apply."""
        environment = {
            "POSTGRES_PASSWORD": PASSWORD,
            "POSTGRES_USER": "app user",
            "POSTGRES_DB": 'app"db',
            "POSTGRES_INITDB_ARGS": "--no-data-checksums",
        }
        container = start(["-c", "max_connections=17"], environment=environment)
        wait_until_listening(container)
        output = query(
            container,
            "SELECT string_agg(rolname, ',') FROM pg_roles WHERE rolsuper",
            "SHOW data_checksums",
            "SHOW max_connections",
            pguser="app user",
            pgdatabase='app"db',
        )
        assert output.splitlines() == ["app user", "off", "17"]

    def test_file_variables(self, start: Start, secret: Secret) -> None:
        """Each *_FILE variable names a file that holds the value."""
        values = {
            "POSTGRES_PASSWORD": PASSWORD,
            "POSTGRES_USER": "fileuser",
            "POSTGRES_DB": "filedb",
            "POSTGRES_INITDB_ARGS": "--no-data-checksums",
        }
        container = start(
            environment={f"{name}_FILE": f"/run/secrets/{name}" for name in values},
            secrets=[secret(name, content.encode()) for name, content in values.items()],
        )
        wait_until_listening(container)
        assert query(container, "SHOW data_checksums", pguser="fileuser", pgdatabase="filedb") == "off"

    def test_initialization_scripts(self, start: Start, tmp_path: Path) -> None:
        """Every kind of script runs once, in order, and no command line shows the password."""
        (tmp_path / "1.sql").write_text("CREATE TABLE log (id serial, line text);")
        (tmp_path / "2.sh").write_text(
            "#!/usr/bin/env bash\nset -e\n"
            'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<-EOSQL\n'
            "\tINSERT INTO log (line) VALUES ('executed');\nEOSQL\n"
            # A process may end while it is read.
            "cat /proc/[0-9]*/cmdline > /var/lib/postgresql/command-lines || true\n"
        )
        (tmp_path / "2.sh").chmod(0o755)
        (tmp_path / "3.sh").write_text("""docker_process_sql <<< "INSERT INTO log (line) VALUES ('sourced')"\n""")
        (tmp_path / "4.sql.gz").write_bytes(gzip.compress(b"INSERT INTO log (line) VALUES ('gzip');"))
        (tmp_path / "5.sql.xz").write_bytes(lzma.compress(b"INSERT INTO log (line) VALUES ('xz');"))
        compressed = host_tool(["zstd", "-c"], stdin=b"INSERT INTO log (line) VALUES ('zstd');")
        assert compressed.returncode == 0, compressed.stderr
        (tmp_path / "6.sql.zst").write_bytes(compressed.stdout)
        tmp_path.chmod(0o755)

        container = start(
            environment={"POSTGRES_PASSWORD": PASSWORD, "POSTGRES_DB": "app"},
            volumes={str(tmp_path): {"bind": "/docker-entrypoint-initdb.d", "mode": "ro"}},
        )
        wait_until_listening(container)
        lines = query(container, "SELECT line FROM log ORDER BY id", pgdatabase="app").splitlines()
        assert lines == ["executed", "sourced", "gzip", "xz", "zstd"]
        exit_code, output = exec_text(container, ["cat", "/var/lib/postgresql/command-lines"])
        assert exit_code == 0 and "postgres" in output and PASSWORD not in output

    def test_data_survives(self, start: Start, volume: str) -> None:
        """A new named volume keeps the data over a restart, and in a new container without a password."""
        volumes = {volume: {"bind": "/var/lib/postgresql", "mode": "rw"}}
        first = start(environment={"POSTGRES_PASSWORD": PASSWORD}, volumes=volumes)
        wait_until_listening(first)
        query(first, "CREATE TABLE kept AS SELECT 42 AS answer")
        first.stop(timeout=30)
        first.start()
        wait_until_listening(first)
        assert query(first, "SELECT answer FROM kept") == "42"
        first.stop(timeout=30)

        second = start(volumes=volumes)
        wait_until_listening(second)
        assert query(second, "SELECT answer FROM kept") == "42"
        assert "Skipping initialization" in container_logs(second)

    def test_tls(self, start: Start, secret: Secret, tmp_path: Path) -> None:
        """The server serves TLS with a mounted certificate and key, which the client verifies."""
        certificate, key = tmp_path / "server.crt", tmp_path / "server.key"
        command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        command += ["-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"]
        result = host_tool([*command, "-keyout", str(key), "-out", str(certificate)])
        assert result.returncode == 0, result.stderr
        container = start(
            ["postgres", "-c", "ssl=on"]
            + ["-c", "ssl_cert_file=/run/secrets/server.crt", "-c", "ssl_key_file=/run/secrets/server.key"],
            environment={"POSTGRES_PASSWORD": PASSWORD},
            secrets=[secret("server.crt", certificate.read_bytes()), secret("server.key", key.read_bytes())],
        )
        wait_until_listening(container)
        protocol = "SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
        assert query(container, protocol, pgsslmode="verify-full", pgsslrootcert=str(certificate)) == "TLSv1.3"


def test_stops_cleanly(container: Container) -> None:
    """The stop signal of the image shuts the server down with its data flushed. Runs last."""
    container.stop(timeout=30)
    container.reload()
    assert container.attrs["State"]["ExitCode"] == 0
    assert "database system is shut down" in container_logs(container).splitlines()[-1]
