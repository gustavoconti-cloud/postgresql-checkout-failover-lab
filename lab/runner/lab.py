"""Run and reconcile the checkout probe from a private AL2023 runner."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4

from evidence import (
    EvidenceError, HEALTHY_GAP_NS, SECOND, STABLE_SPAN_NS, WINDOW_SECONDS,
    as_utc, load_log, reconcile_report, seconds, stable_tail, summarize, utc_now,
)


HOME = Path(__file__).resolve().parent
RUNTIME = Path("/run/failover-lab")
DATABASE = "checkout"
BOOTSTRAP_USER = "labadmin"
CLIENT = "failover_probe_client"
TARGETS = ("rds", "aurora")
MIN_TRIGGER_REMAINING_NS = 120 * SECOND
PROBE_PROFILE = {
    "connect_timeout": 3,
    "keepalives": 1,
    "keepalives_idle": 2,
    "keepalives_interval": 1,
    "keepalives_count": 2,
    "tcp_user_timeout": 5000,
    "statement_timeout_ms": 3000,
    "lock_timeout_ms": 2000,
}


class Interrupted(Exception):
    """The observation was stopped by a process signal."""


class SimulatedResponseTimeout(Exception):
    """The demonstration suppressed a successful response to the caller."""


def driver():
    try:
        import psycopg
    except ImportError as exc:
        raise EvidenceError("Run setup.sh and use .venv/bin/python") from exc
    return psycopg


def json_line(payload):
    return json.dumps(payload, sort_keys=True, allow_nan=False)


def public_error(exc):
    details = {"error": type(exc).__name__}
    if isinstance(exc, EvidenceError):
        details["reason"] = str(exc)
    state = getattr(exc, "sqlstate", None)
    if isinstance(state, str) and re.fullmatch(r"[A-Z0-9]{5}", state):
        details["sqlstate"] = state
    return details


@contextmanager
def runner_lock():
    import fcntl

    with (RUNTIME / "runner.lock").open("a", encoding="utf-8") as stream:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise EvidenceError("Another database operation is active on this runner") from exc
        yield


def private_replace(path, contents):
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(contents)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def runtime_path(target, suffix):
    return RUNTIME / f"{target}.{suffix}"


def load_config(target):
    try:
        return json.loads(runtime_path(target, "json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvidenceError("Target runtime configuration is unavailable. Run init first.") from exc


def validated_config(args):
    try:
        marker = str(UUID(args.marker))
    except (ValueError, AttributeError) as exc:
        raise EvidenceError("The database sentinel must be a UUID") from exc
    endpoint = args.endpoint.lower().rstrip(".")
    if (not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", endpoint)
            or not endpoint.endswith(".rds.amazonaws.com")
            or not endpoint.endswith(f".{args.region}.rds.amazonaws.com")):
        raise EvidenceError("Provide the regional RDS writer DNS name")
    endpoint_parts = endpoint.split(".")
    cluster_name = endpoint_parts[1]
    if args.target == "aurora" and (not cluster_name.startswith("cluster-") or cluster_name.startswith("cluster-ro-")):
        raise EvidenceError("The Aurora target must be its cluster writer endpoint")
    if args.target == "rds" and (cluster_name.startswith("cluster-") or cluster_name.startswith("proxy-")):
        raise EvidenceError("The RDS target must be its instance endpoint")
    if not re.fullmatch(rf"arn:aws:secretsmanager:{re.escape(args.region)}:[0-9]{{12}}:secret:[A-Za-z0-9!/_+=.@-]+",
                        args.secret_arn):
        raise EvidenceError("Provide the matching regional RDS-managed Secrets Manager ARN")
    ca_file = HOME / f"rds-ca-{args.region}.pem"
    if not ca_file.is_file():
        raise EvidenceError("The AWS regional RDS trust bundle is unavailable. Run setup.sh first.")
    return {"target": args.target, "endpoint": endpoint, "region": args.region, "marker": marker}


def binding(config, scope, value):
    key = UUID(config["marker"]).bytes
    data = f"{scope}:{value}".encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def runtime_binding(config):
    return binding(config, "database", f'{config["target"]}:{config["endpoint"]}:{DATABASE}')


def connect(config, *, probe=False, password=None):
    settings = {
        "host": config["endpoint"],
        "port": 5432,
        "dbname": DATABASE,
        "sslmode": "verify-full",
        "sslrootcert": str(HOME / f'rds-ca-{config["region"]}.pem'),
        "gssencmode": "disable",
        "target_session_attrs": "read-write",
        "application_name": "checkout-failover-lab",
        "connect_timeout": 3,
        "options": "-c statement_timeout=5000",
    }
    if password is not None:
        settings.update(user=BOOTSTRAP_USER, password=password)
    else:
        settings.update(user=CLIENT, passfile=str(runtime_path(config["target"], "pgpass")))
    if probe:
        settings.update({key: value for key, value in PROBE_PROFILE.items() if not key.endswith("_ms")})
        settings["options"] = (
            f'-c statement_timeout={PROBE_PROFILE["statement_timeout_ms"]} '
            f'-c lock_timeout={PROBE_PROFILE["lock_timeout_ms"]}'
        )
    return driver().connect(**settings)


def check_server(conn):
    state = conn.execute("""
        SELECT current_database(), pg_is_in_recovery(), current_setting('transaction_read_only'),
               current_setting('synchronous_commit'), version(), current_setting('server_version_num'),
               inet_server_addr()::text, ssl, pg_stat_ssl.version, cipher, bits
        FROM pg_stat_ssl WHERE pid = pg_backend_pid()
    """).fetchone()
    if (state is None or state[0] != DATABASE or state[1] or state[2] != "off"
            or state[3] == "off" or state[7] is not True):
        raise EvidenceError("Session is not a TLS-protected, synchronous-commit checkout writer")
    return state


def check_writer(conn, config):
    state = conn.execute("""
        SELECT current_database(), pg_is_in_recovery(), current_setting('transaction_read_only'),
               current_setting('synchronous_commit'),
               (SELECT marker FROM failover_probe.identity WHERE singleton),
               (SELECT relpersistence FROM pg_class WHERE oid = 'failover_probe.orders'::regclass)
    """).fetchone()
    if (state is None or state[0] != DATABASE or state[1] or state[2] != "off" or state[3] == "off"
            or str(state[4]) != config["marker"] or state[5] != "p"):
        raise EvidenceError("Writer verification failed for the checkout sentinel or durable table")


def clock_metadata():
    try:
        tracking = subprocess.run(["chronyc", "-n", "tracking"], capture_output=True, text=True,
                                  timeout=4, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return {"synchronized": False}
    accepted = {"System time", "Last offset", "RMS offset", "Root dispersion", "Leap status", "Stratum"}
    fields = {}
    for line in tracking.splitlines():
        key, _, value = line.partition(":")
        if key.strip() in accepted:
            fields[key.strip()] = value.strip()
    fields["synchronized"] = fields.get("Leap status") == "Normal" and fields.get("Stratum") not in (None, "0")
    return fields


def clock_epoch():
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    return hashlib.sha256(boot_id).hexdigest()


def dns_metadata(config):
    start = time.monotonic_ns()
    try:
        raw = subprocess.run(["getent", "ahosts", config["endpoint"]], capture_output=True, text=True,
                             timeout=5, check=True).stdout
        addresses = {ipaddress.ip_address(line.split()[0]) for line in raw.splitlines() if line.strip()}
    except (OSError, subprocess.SubprocessError, ValueError):
        addresses = set()
    return {
        "resolver": "system getent ahosts",
        "duration_s": seconds(time.monotonic_ns() - start),
        "address_count": len(addresses),
        "families": sorted({f"IPv{address.version}" for address in addresses}),
        "address_set_fingerprint": binding(config, "dns", ",".join(sorted(map(str, addresses)))) if addresses else None,
    }


def describe(conn, config):
    check_writer(conn, config)
    state = check_server(conn)
    pg = driver()
    return {
        "observed_utc": utc_now(),
        "database": state[0],
        "pg_is_in_recovery": state[1],
        "transaction_read_only": state[2],
        "synchronous_commit": state[3],
        "version": state[4],
        "server_version_num": state[5],
        "server_address_fingerprint": binding(config, "server", state[6]) if state[6] else None,
        "tls": {"sslmode": "verify-full", "active": state[7], "version": state[8],
                "cipher": state[9], "bits": state[10]},
        "dns": dns_metadata(config),
        "clock": clock_metadata(),
        "python_version": platform.python_version(),
        "psycopg_version": pg.__version__,
        "libpq_version": pg.pq.version(),
        "ca_sha256": hashlib.sha256((HOME / f'rds-ca-{config["region"]}.pem').read_bytes()).hexdigest(),
        "binding": runtime_binding(config),
    }


def bootstrap_password(args):
    try:
        result = subprocess.run(
            ["aws", "secretsmanager", "get-secret-value", "--region", args.region,
             "--secret-id", args.secret_arn, "--query", "SecretString", "--output", "text", "--no-cli-pager"],
            capture_output=True, text=True, timeout=45, check=True,
        )
        secret = json.loads(result.stdout)
        if secret.get("username") != BOOTSTRAP_USER or not isinstance(secret.get("password"), str) or not secret["password"]:
            raise ValueError
        return secret["password"]
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError) as exc:
        raise EvidenceError("Could not retrieve the expected RDS-managed labadmin secret") from exc


def scram_verifier(password):
    # The generated password is ASCII. Send only the verifier in the DDL statement.
    salt = secrets.token_bytes(16)
    iterations = 4096
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, iterations)
    client_key = hmac.digest(derived, b"Client Key", "sha256")
    stored = hashlib.sha256(client_key).digest()
    server = hmac.digest(derived, b"Server Key", "sha256")
    salt64, stored64, server64 = (base64.b64encode(value).decode("ascii") for value in (salt, stored, server))
    return f"SCRAM-SHA-256${iterations}:{salt64}${stored64}:{server64}"


def configure_database(conn, config, password):
    from psycopg import sql

    check_server(conn)
    exists = conn.execute("SELECT to_regnamespace('failover_probe') IS NOT NULL").fetchone()[0]
    role_exists = conn.execute("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)", (CLIENT,)).fetchone()[0]
    if exists:
        check_writer(conn, config)
    elif role_exists:
        raise EvidenceError("The dedicated bootstrap role already exists without the lab sentinel")
    else:
        conn.execute("CREATE SCHEMA failover_probe")
        conn.execute("""
            CREATE TABLE failover_probe.identity (
                singleton boolean PRIMARY KEY CHECK (singleton), marker uuid NOT NULL
            )
        """)
        conn.execute("INSERT INTO failover_probe.identity VALUES (true, %s)", (UUID(config["marker"]),))
        conn.execute("""
            CREATE TABLE failover_probe.orders (
                order_id uuid PRIMARY KEY, run_id uuid NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp()
            )
        """)
        conn.execute("CREATE INDEX ON failover_probe.orders (run_id)")
    if not role_exists:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(CLIENT)))
    conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
        sql.Identifier(CLIENT), sql.Literal(scram_verifier(password))
    ))
    conn.execute(sql.SQL("GRANT CONNECT ON DATABASE checkout TO {}").format(sql.Identifier(CLIENT)))
    conn.execute(sql.SQL("GRANT USAGE ON SCHEMA failover_probe TO {}").format(sql.Identifier(CLIENT)))
    conn.execute(sql.SQL("GRANT SELECT ON failover_probe.identity TO {}").format(sql.Identifier(CLIENT)))
    conn.execute(sql.SQL("GRANT INSERT, SELECT ON failover_probe.orders TO {}").format(sql.Identifier(CLIENT)))


def initialize(args):
    config = validated_config(args)
    config_path = runtime_path(args.target, "json")
    if config_path.exists():
        if load_config(args.target) != config:
            raise EvidenceError("Runtime target already exists with a different endpoint or sentinel")
        return doctor(config)
    for other in TARGETS:
        if other != args.target and runtime_path(other, "json").exists():
            if load_config(other)["marker"] == config["marker"]:
                raise EvidenceError("Use a distinct database sentinel for each target")
    password = secrets.token_urlsafe(32)
    with connect(config, password=bootstrap_password(args)) as conn:
        configure_database(conn, config, password)
    pgpass = f'{config["endpoint"]}:5432:{DATABASE}:{CLIENT}:{password}\n'
    private_replace(runtime_path(args.target, "pgpass"), pgpass)
    with connect(config) as conn:
        metadata = describe(conn, config)
    private_replace(config_path, json_line(config) + "\n")
    print(json_line(metadata))
    return 0 if metadata["clock"]["synchronized"] else 3


def doctor(config):
    with connect(config) as conn:
        metadata = describe(conn, config)
    print(json_line(metadata))
    return 0 if metadata["clock"]["synchronized"] else 3


def log_path(args):
    return args.out / f"{args.label}.jsonl"


def emit(stream, run_id, event, stamp_ns=None, **fields):
    if stamp_ns is None:
        stamp_ns = time.monotonic_ns()
    record = dict(event=event, run_id=str(run_id), utc=utc_now(), mono_ns=stamp_ns, **fields)
    stream.write(json_line(record) + "\n")


def measured_commit(conn, simulated):
    conn.commit()
    if simulated:
        raise SimulatedResponseTimeout


def interrupt(*_):
    raise Interrupted


def run_probe(args, config):
    with connect(config) as conn:
        metadata = describe(conn, config)
    if not metadata["clock"]["synchronized"]:
        raise EvidenceError("Chrony has not synchronized the runner clock")
    args.out.mkdir(parents=True, exist_ok=True)
    demo = args.kind == "demo"
    duration = WINDOW_SECONDS[args.kind]
    run_id = uuid4()
    pg = driver()
    epoch = clock_epoch()
    conn = None
    previous_signal = signal.signal(signal.SIGTERM, interrupt)
    try:
        with log_path(args).open("x", encoding="utf-8", buffering=1, newline="\n") as stream:
            start = time.monotonic_ns()
            emit(stream, run_id, "start", start, label=args.label, target=args.target, kind=args.kind,
                 seconds=duration, cadence_s=1, profile=PROBE_PROFILE, metadata=metadata,
                 binding=runtime_binding(config), simulation=demo, clock_epoch=epoch)
            next_attempt = start
            stop = start + duration * SECOND
            complete, reason = False, "unexpected_failure"
            try:
                while True:
                    if not demo:
                        wait_ns = min(next_attempt, stop) - time.monotonic_ns()
                        if wait_ns > 0:
                            time.sleep(wait_ns / SECOND)
                    order_id = uuid4()
                    stamp = time.monotonic_ns()
                    if not demo and stamp >= stop:
                        break
                    next_attempt = stamp + SECOND
                    emit(stream, run_id, "attempt", stamp, order_id=str(order_id))
                    stage = "connect"
                    try:
                        if conn is None or conn.closed:
                            conn = connect(config, probe=True)
                            stage = "verify_writer"
                            check_writer(conn, config)
                        stage = "insert"
                        conn.execute("INSERT INTO failover_probe.orders (order_id, run_id) VALUES (%s, %s)",
                                     (order_id, run_id))
                        stage = "commit"
                        measured_commit(conn, demo)
                    except (pg.Error, OSError, EvidenceError, SimulatedResponseTimeout) as exc:
                        emit(stream, run_id, "result", order_id=str(order_id), stage=stage,
                             outcome="unknown" if stage == "commit" else "blocked", **public_error(exc))
                        if conn is not None:
                            conn.close()
                        conn = None
                    else:
                        emit(stream, run_id, "result", order_id=str(order_id), stage=stage, outcome="ack")
                    if demo:
                        break
                complete, reason = True, "window_elapsed"
            except (KeyboardInterrupt, Interrupted):
                reason = "interrupted"
            finally:
                try:
                    if conn is not None:
                        conn.close()
                finally:
                    end = time.monotonic_ns()
                    emit(stream, run_id, "end", end, complete=complete, reason=reason,
                         elapsed_s=seconds(end - start))
    finally:
        signal.signal(signal.SIGTERM, previous_signal)
    return 0 if complete else 3


def require_binding(log, args, config=None):
    if log.start.get("target") != args.target or log.start.get("label") != args.label:
        raise EvidenceError("Requested target or label conflicts with the log header")
    if config is not None and log.start.get("binding") != runtime_binding(config):
        raise EvidenceError("Requested writer conflicts with the run's database binding")


def status(args):
    log = load_log(log_path(args))
    require_binding(log, args)
    now = time.monotonic_ns()
    observed_utc = utc_now()
    same_boot = log.start.get("clock_epoch") == clock_epoch()
    stable = stable_tail(log.timeline, now) if same_boot else 0
    remaining = max(0, log.start["mono_ns"] + log.start["seconds"] * SECOND - now) if same_boot else None
    latest_ack = next((record for record in reversed(log.timeline) if record["outcome"] == "ack"), None)
    ready = (
        log.start["kind"] == "failover" and log.end is None and not log.truncated_tail
        and stable >= STABLE_SPAN_NS and remaining is not None and remaining >= MIN_TRIGGER_REMAINING_NS
    )
    print(json_line({
        "run_id": log.start["run_id"], "latest_utc": log.last["utc"],
        "observed_utc": observed_utc,
        "last_ack_utc": latest_ack["utc"] if latest_ack else None, "complete": log.complete,
        "stable_ack_span_s": seconds(stable), "ready_for_trigger": ready,
        "remaining_window_s": seconds(remaining) if remaining is not None else None,
    }))
    return 0


def reconcile(args, config):
    log = load_log(log_path(args))
    require_binding(log, args, config)
    trigger = as_utc(args.trigger_utc) if args.trigger_utc else None
    transition = as_utc(args.transition_utc) if args.transition_utc else None
    if ((trigger is not None and log.start["kind"] != "failover")
            or ((args.trigger_confirmed or transition is not None) and trigger is None)):
        raise EvidenceError("Trigger confirmation requires a timestamp for a failover run")
    report = summarize(log, trigger, args.trigger_confirmed, transition)
    pg = driver()
    try:
        with connect(config) as conn:
            metadata = describe(conn, config)
            rows = conn.execute("SELECT order_id FROM failover_probe.orders WHERE run_id = %s",
                                (UUID(log.start["run_id"]),)).fetchall()
        actual = {str(row[0]) for row in rows}
        report.update(verification="read_from_writer", writer_metadata=metadata, verification_utc=utc_now())
        if not metadata["clock"]["synchronized"] and "clock_sync_unverified" not in report["protocol_issues"]:
            report["protocol_issues"].append("clock_sync_unverified")
    except (pg.Error, OSError, EvidenceError) as exc:
        actual = None
        report.update(verification="unavailable", verification_error=public_error(exc))
    reconcile_report(report, log, actual)
    # Refresh only the report for the same immutable log after a verification retry.
    report_path = args.out / f"{args.label}-report.json"
    private_replace(report_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json_line({"run_id": report["run_id"], "verification": report["verification"],
                     "protocol_eligible": report["protocol_eligible"], "protocol_issues": report["protocol_issues"]}))
    if actual is None:
        return 2
    return 3 if report["protocol_issues"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "doctor", "run", "status", "reconcile"):
        command = commands.add_parser(name)
        command.add_argument("--target", choices=TARGETS, required=True)
        if name in {"run", "status", "reconcile"}:
            command.add_argument("--label", required=True)
            command.add_argument("--out", type=Path, required=True)
        if name == "init":
            for prop in ("region", "endpoint", "secret-arn", "marker"):
                command.add_argument(f"--{prop}", required=True)
        elif name == "run":
            command.add_argument("--kind", choices=WINDOW_SECONDS, required=True)
        elif name == "reconcile":
            command.add_argument("--trigger-utc")
            command.add_argument("--trigger-confirmed", action="store_true")
            command.add_argument("--transition-utc")
        if name in {"doctor", "run", "reconcile"}:
            command.add_argument("--expected-endpoint")
    args = parser.parse_args()
    if hasattr(args, "label") and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", args.label):
        parser.error("--label must be a lowercase slug with up to 64 characters")
    os.umask(0o077)
    # Keep libpq service, password, and fixed-address defaults out of the probe profile.
    for variable in list(os.environ):
        if variable.startswith("PG"):
            del os.environ[variable]
    try:
        if args.command == "status":
            return status(args)
        with runner_lock():
            if args.command == "init":
                return initialize(args)
            config = load_config(args.target)
            if (args.expected_endpoint is not None
                    and args.expected_endpoint.lower().rstrip(".") != config["endpoint"]):
                raise EvidenceError("Configured endpoint conflicts with the operator's intended target")
            if args.command == "doctor":
                return doctor(config)
            if args.command == "run":
                return run_probe(args, config)
            return reconcile(args, config)
    except Exception as exc:
        # Exception messages from the driver and CLI can contain endpoint or secret material.
        print(json_line(public_error(exc)), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
