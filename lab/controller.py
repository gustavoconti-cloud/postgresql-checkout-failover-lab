"""Run one isolated PostgreSQL failover-lab observation from Windows."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from scope import REGION, Scope, bound_outputs

REMOTE = "/opt/failover-lab"
KINDS = {"baseline": "baseline", "trial": "failover", "demo": "demo"}
DURATIONS = {"baseline": 60, "failover": 420, "demo": 60}
ACTIVE_SSM = {"Pending", "InProgress", "Delayed", "Cancelling"}
ROUND_RESERVED = "failover-lab: round reserved"
OUTPUTS = {
    "Runner", "Bucket", "RdsId", "ClusterId", "RdsEndpoint",
    "AuroraWriterEndpoint", "RdsSecretArn", "AuroraSecretArn",
    "AuroraWriterId", "AuroraReaderId", "AvailabilityZoneA", "AvailabilityZoneB",
}
LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,47}\Z")
START_EVENTS = {"RDS-EVENT-0013", "RDS-EVENT-0072", "RDS-EVENT-0073"}
CUSTOMER_AURORA_COMPLETE = "aurora_customer_failover_completed"
COMPLETE_EVENTS = {"RDS-EVENT-0015", "RDS-EVENT-0049", "RDS-EVENT-0071", CUSTOMER_AURORA_COMPLETE}
EVENT_MESSAGES = {
    "multi-az instance failover started": "RDS-EVENT-0013",
    "multi-az failover to standby complete": "RDS-EVENT-0015",
    "abandoning user requested failover": "RDS-EVENT-0034",
    "multi-az instance failover completed": "RDS-EVENT-0049",
    "multi-az instance activation started": "RDS-EVENT-0050",
    "multi-az instance activation completed": "RDS-EVENT-0051",
    "recovered from partial failover": "RDS-EVENT-0065",
    "cluster failover failed": "RDS-EVENT-0069",
    "promoting previous primary again": "RDS-EVENT-0070",
    "completed failover to db instance": "RDS-EVENT-0071",
    # DescribeEvents did not supply an AWS event ID for this observed wording.
    "completed customer initiated failover to db instance:": CUSTOMER_AURORA_COMPLETE,
    "started same az failover": "RDS-EVENT-0072",
    "started cross az failover": "RDS-EVENT-0073",
}
FAILED_EVENTS = {"RDS-EVENT-0034", "RDS-EVENT-0065", "RDS-EVENT-0069", "RDS-EVENT-0070"}


class LabError(RuntimeError):
    pass


class AwsError(LabError):
    def __init__(self, operation: str, output: str = "", code: int | None = None):
        super().__init__(f"{operation}: AWS CLI failed (exit {code})" if code is not None
                         else f"{operation}: AWS CLI result unavailable")
        self.invocation_missing = "(InvocationDoesNotExist)" in output


def now() -> datetime:
    return datetime.now(UTC)


def utc(value: datetime | None = None) -> str:
    return (value or now()).isoformat(timespec="microseconds").replace("+00:00", "Z")


def instant(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must include a UTC offset")
    return timestamp.astimezone(UTC)


def write_json(path: Path, data: dict | list) -> None:
    pending = path.with_name(path.name + ".tmp")
    with pending.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2, ensure_ascii=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)


def one(body: dict, key: str) -> dict:
    rows = body.get(key, [])
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise LabError(f"{key}: expected one bound resource")
    return rows[0]


class Aws:
    def __init__(self, evidence: Path, scope: Scope):
        self.executable = shutil.which("aws")
        if not self.executable:
            raise LabError("AWS CLI executable not found")
        self.evidence = evidence
        self.scope = scope
        self.count = 0
        self.environment = os.environ.copy()
        self.environment.update(AWS_MAX_ATTEMPTS="1", AWS_RETRY_MODE="standard",
                                AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                                AWS_PAGER="", PYTHONIOENCODING="utf-8")

    def call(self, *arguments: str, timeout: float = 20) -> dict:
        command = [self.executable, *arguments, "--profile", self.scope.profile, "--region", REGION,
                   "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt",
                   "--cli-connect-timeout", "5", "--cli-read-timeout", "12"]
        operation = "-".join(arguments[:2])
        self.count += 1
        path = self.evidence / f"{self.count:04d}-{operation}.json"
        started = utc()
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                    encoding="utf-8", errors="replace", env=self.environment,
                                    timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            write_json(path, {"start_utc": started, "end_utc": utc(), "error": type(exc).__name__})
            if isinstance(exc, KeyboardInterrupt):
                raise
            raise AwsError(operation) from exc
        write_json(path, {"start_utc": started, "end_utc": utc(), "exit_code": result.returncode,
                          "stdout": result.stdout, "stderr": result.stderr})
        if result.returncode:
            raise AwsError(operation, result.stderr, result.returncode)
        try:
            body = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise LabError(f"{operation}: invalid JSON result") from exc
        if not isinstance(body, dict):
            raise LabError(f"{operation}: unexpected JSON result")
        return body


def public_events(events: list[dict], expected_reader: str | None = None) -> list[dict]:
    result = set()
    for entry in events:
        message = entry["Message"].strip().lower()
        code = next((value for prefix, value in EVENT_MESSAGES.items() if message.startswith(prefix)), None)
        if not code:
            continue
        if code in {"RDS-EVENT-0071", CUSTOMER_AURORA_COMPLETE}:
            member = message.partition(":")[2].strip().removesuffix(".")
            if entry.get("SourceType") != "db-cluster" or not member:
                continue
            if expected_reader is not None and member != expected_reader.lower():
                continue
        phase = "start" if code in START_EVENTS else "complete" if code in COMPLETE_EVENTS else "other"
        result.add((utc(instant(entry["Date"])), code, phase))
    return [{"utc": at, "code": code, "phase": phase} for at, code, phase in sorted(result)]


class Round:
    def __init__(self, scope: Scope, target: str, kind: str, label: str, path: Path):
        self.scope = scope
        self.account = scope.account
        self.target = target
        self.kind = kind
        self.label = label
        self.path = path
        self.raw = path / "raw"
        self.raw.mkdir()
        (self.raw / "aws").mkdir()
        self.aws = Aws(self.raw / "aws", scope)
        self.remote_out = f"{REMOTE}/runs/{target}/{label}"
        self.s3_prefix = f"trials/{target}/{label}"
        self.identity = None
        self.outputs = {}
        self.before = None
        self.after = None
        self.launch_utc = None
        self.command_id = None
        self.trigger_monotonic = None
        self.trigger_utc = None
        self.transition_utc = None
        self.request_status = "not_sent" if kind == "failover" else "not_applicable"
        self.transition_confirmed = False
        self.baseline_coverage_s = None
        self.report = {}
        self.events = []
        self.artifacts = {}
        self.issues = []
        self.clock = {}

    def issue(self, code: str, exc: BaseException | None = None) -> None:
        self.issues.append(code)
        if exc is not None:
            self.journal("issue", code=code, error_type=type(exc).__name__, details=str(exc))

    def journal(self, phase: str, **fields) -> None:
        with (self.raw / "journal.jsonl").open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps({"phase": phase, "utc": utc(), **fields}, ensure_ascii=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def check_identity(self) -> None:
        body = self.aws.call("sts", "get-caller-identity")
        self.scope.verify_identity(body)
        if self.identity is not None and body != self.identity:
            raise LabError("STS identity changed during the observation")
        self.identity = body

    def bind_stack(self) -> None:
        stack = one(self.aws.call("cloudformation", "describe-stacks", "--stack-name", self.scope.stack_id), "Stacks")
        self.scope.verify_stack(stack, ready=True)
        resources = self.aws.call("cloudformation", "list-stack-resources", "--stack-name", self.scope.stack_id)
        self.outputs = bound_outputs(stack, resources["StackResourceSummaries"])
        if not OUTPUTS <= self.outputs.keys() or not all(self.outputs[key] for key in OUTPUTS):
            raise LabError("stack outputs incomplete")
        outputs = self.outputs
        zones = {outputs["AvailabilityZoneA"], outputs["AvailabilityZoneB"]}
        if len(zones) != 2 or not all(re.fullmatch(rf"{REGION}[a-z]", zone) for zone in zones):
            raise LabError("stack does not bind two distinct AZs in the expected region")
        if not re.fullmatch(r"i-[0-9a-f]{8,17}", outputs["Runner"]):
            raise LabError("invalid runner ID")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", outputs["Bucket"]):
            raise LabError("invalid evidence bucket name")
        for key in ("RdsId", "ClusterId", "AuroraWriterId", "AuroraReaderId"):
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", outputs[key]):
                raise LabError(f"invalid physical ID for {key}")
        for key in ("RdsSecretArn", "AuroraSecretArn"):
            if not outputs[key].startswith(f"arn:aws:secretsmanager:{REGION}:{self.account}:secret:"):
                raise LabError(f"wrong regional/account binding for {key}")
        for key in ("RdsEndpoint", "AuroraWriterEndpoint"):
            if not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+\.us-east-1\.rds\.amazonaws\.com", outputs[key]):
                raise LabError(f"invalid regional writer endpoint for {key}")
        if outputs["AuroraWriterId"] == outputs["AuroraReaderId"]:
            raise LabError("Aurora member IDs collide")

    def instance(self, identifier: str, engine: str) -> dict:
        row = one(self.aws.call("rds", "describe-db-instances", "--db-instance-identifier", identifier),
                  "DBInstances")
        if (row.get("DBInstanceIdentifier") != identifier or
                row.get("DBInstanceArn") != f"arn:aws:rds:{REGION}:{self.account}:db:{identifier}" or
                row.get("Engine") != engine):
            raise LabError("wrong physical DB instance, region, or engine")
        return row

    def snapshot(self, name: str) -> dict:
        output = self.outputs
        zones = {output["AvailabilityZoneA"], output["AvailabilityZoneB"]}
        if self.target == "rds":
            row = self.instance(output["RdsId"], "postgres")
            if (row.get("MultiAZ") is not True or row.get("DBClusterIdentifier") or
                    row.get("Endpoint", {}).get("Address") != output["RdsEndpoint"]):
                raise LabError("RDS does not match the bound Multi-AZ database instance")
            primary = row["AvailabilityZone"]
            secondary = row.get("SecondaryAvailabilityZone")
            summary = {"writer_id": row["DBInstanceIdentifier"], "reader_id": None,
                       "primary_az": primary, "secondary_az": secondary,
                       "engine_version": row["EngineVersion"], "db_class": row["DBInstanceClass"],
                       "healthy": row["DBInstanceStatus"] == "available" and {primary, secondary} == zones}
        else:
            cluster_id = output["ClusterId"]
            cluster = one(self.aws.call("rds", "describe-db-clusters", "--db-cluster-identifier", cluster_id),
                          "DBClusters")
            if (cluster.get("DBClusterIdentifier") != cluster_id or
                    cluster.get("DBClusterArn") != f"arn:aws:rds:{REGION}:{self.account}:cluster:{cluster_id}" or
                    cluster.get("Engine") != "aurora-postgresql" or
                    cluster.get("Endpoint") != output["AuroraWriterEndpoint"]):
                raise LabError("Aurora cluster does not match the bound writer endpoint")
            members = cluster["DBClusterMembers"]
            if (len(members) != 2 or {member.get("DBInstanceIdentifier") for member in members} !=
                    {output["AuroraWriterId"], output["AuroraReaderId"]}):
                raise LabError("Aurora membership diverged from the stack")
            writer = one({"members": [member for member in members if member.get("IsClusterWriter") is True]},
                         "members")
            reader = one({"members": [member for member in members if member.get("IsClusterWriter") is False]},
                         "members")
            writer_row = self.instance(writer["DBInstanceIdentifier"], "aurora-postgresql")
            reader_row = self.instance(reader["DBInstanceIdentifier"], "aurora-postgresql")
            if not all(row.get("DBClusterIdentifier") == cluster_id for row in (writer_row, reader_row)):
                raise LabError("Aurora member reports a different cluster")
            primary = writer_row["AvailabilityZone"]
            secondary = reader_row["AvailabilityZone"]
            healthy = (cluster["Status"] == "available" and {primary, secondary} == zones and
                       writer_row["DBInstanceClass"] == reader_row["DBInstanceClass"] and
                       all(row["EngineVersion"] == cluster["EngineVersion"] and
                           row["DBInstanceStatus"] == "available" for row in (writer_row, reader_row)))
            summary = {"writer_id": writer_row["DBInstanceIdentifier"],
                       "reader_id": reader_row["DBInstanceIdentifier"], "primary_az": primary,
                       "secondary_az": secondary, "engine_version": cluster["EngineVersion"],
                       "db_class": writer_row["DBInstanceClass"], "healthy": healthy}
        summary["observed_utc"] = utc()
        if (not re.fullmatch(r"db\.[a-z0-9]+\.[a-z0-9]+", summary["db_class"]) or
                not re.fullmatch(r"16(?:\.[0-9]+){1,3}", summary["engine_version"])):
            raise LabError("unexpected database class or PostgreSQL engine version")
        write_json(self.raw / f"topology-{name}.json", summary)
        return summary

    def command(self, script: str, phase: str, runtime: int) -> str:
        response = self.aws.call("ssm", "send-command", "--document-name", "AWS-RunShellScript",
                                 "--instance-ids", self.outputs["Runner"], "--timeout-seconds", "45",
                                 "--comment", f"failover-lab {self.label} {phase}", "--parameters",
                                 json.dumps({"commands": [script], "executionTimeout": [str(runtime)]}))
        command_id = response["Command"]["CommandId"]
        if not re.fullmatch(r"[0-9a-f-]{36}", command_id):
            raise LabError("SSM response lacks a valid command ID")
        self.journal("ssm_command", step=phase, command_id=command_id)
        return command_id

    def invocation(self, command_id: str) -> dict:
        try:
            response = self.aws.call("ssm", "get-command-invocation", "--command-id", command_id,
                                     "--instance-id", self.outputs["Runner"])
        except AwsError as exc:
            if exc.invocation_missing:
                return {"Status": "Pending"}
            raise
        if response.get("CommandId") != command_id or response.get("InstanceId") != self.outputs["Runner"]:
            raise LabError("SSM invocation does not match the bound runner and command")
        return response

    def wait(self, command_id: str, timeout: int) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            invocation = self.invocation(command_id)
            if invocation["Status"] not in ACTIVE_SSM:
                return invocation
            time.sleep(2)
        raise LabError("SSM invocation terminal status not established before deadline")

    def remote(self, script: str, phase: str, runtime: int, timeout: int) -> dict:
        return self.wait(self.command(script, phase, runtime), timeout)

    def lab(self, operation: str, *extra: str) -> str:
        return shlex.join([f"{REMOTE}/.venv/bin/python", f"{REMOTE}/lab.py", operation,
                           "--target", self.target, "--label", self.label, "--out", self.remote_out, *extra])

    def endpoint_option(self) -> tuple[str, str]:
        output_key = "RdsEndpoint" if self.target == "rds" else "AuroraWriterEndpoint"
        return "--expected-endpoint", self.outputs[output_key]

    def remote_status(self) -> tuple[dict, dict]:
        earlier = now()
        result = self.remote("set -eu\ndate -u +%Y-%m-%dT%H:%M:%S.%NZ\n" + self.lab("status"),
                             "status", 15, 35)
        later = now()
        if result["Status"] != "Success" or result.get("ResponseCode") != 0:
            raise LabError("runner status command failed")
        stamp, payload = result["StandardOutputContent"].split("\n", 1)
        runner_stamp = instant(stamp)
        if not 0 <= (later - earlier).total_seconds() <= 15:
            raise LabError("runner clock sample exceeded the freshness window")
        return json.loads(payload), {"host_request_start_utc": utc(earlier), "host_response_end_utc": utc(later),
                                     "runner_utc": utc(runner_stamp),
                                     "offset_min_s": (runner_stamp - later).total_seconds(),
                                     "offset_max_s": (runner_stamp - earlier).total_seconds()}

    def preflight(self) -> None:
        self.check_identity()
        self.bind_stack()
        runner = one(self.aws.call("ssm", "describe-instance-information", "--filters",
                                   f"Key=InstanceIds,Values={self.outputs['Runner']}"), "InstanceInformationList")
        if (runner.get("InstanceId") != self.outputs["Runner"] or runner.get("PingStatus") != "Online" or
                runner.get("PlatformType") != "Linux"):
            raise LabError("bound Linux runner is unavailable to SSM")
        doctor = shlex.join([f"{REMOTE}/.venv/bin/python", f"{REMOTE}/lab.py", "doctor",
                             "--target", self.target, *self.endpoint_option()])
        result = self.remote("set -eu\numask 077\n" + doctor, "doctor", 45, 60)
        if result["Status"] != "Success" or result.get("ResponseCode") != 0:
            raise LabError("runner doctor failed")
        diagnostic = json.loads(result["StandardOutputContent"])
        if diagnostic.get("clock", {}).get("synchronized") is not True:
            raise LabError("runner clock synchronization was not established")
        self.before = self.snapshot("before-launch")
        if not self.before["healthy"]:
            raise LabError("database must be healthy in both expected AZs before launch")

    def launch(self) -> None:
        parent = self.remote_out.rsplit("/", 1)[0]
        run_script = (f"set -eu\numask 077\nmkdir -m 700 -- {shlex.quote(self.remote_out)}\n"
                      f"printf '%s\\n' {shlex.quote(ROUND_RESERVED)}\n"
                      f"exec {self.lab('run', '--kind', self.kind, *self.endpoint_option())}")
        script = (f"set -eu\numask 077\ninstall -d -m 700 -- {shlex.quote(parent)}\n"
                  f"exec flock -n {REMOTE}/runs/.active.lock bash -c {shlex.quote(run_script)}")
        self.launch_utc = utc()
        self.journal("launch_requested", remote_path=self.remote_out, kind=self.kind)
        self.command_id = self.command(script, "run", DURATIONS[self.kind] + 45)

    def wait_for_readiness(self) -> tuple[dict, dict]:
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            phase = self.invocation(self.command_id)["Status"]
            if phase == "InProgress":
                try:
                    status, clock = self.remote_status()
                except LabError:
                    # SSM can report InProgress while the run creates the log.
                    if (now() - instant(self.launch_utc)).total_seconds() > 30:
                        raise
                else:
                    if status.get("ready_for_trigger") is True:
                        return status, clock
            elif phase not in ACTIVE_SSM:
                raise LabError("runner completed before the trigger gate")
            time.sleep(4)
        raise LabError("runner did not report a stable 60-second ACK interval")

    def trigger(self) -> None:
        initial_status, _ = self.wait_for_readiness()
        before = self.snapshot("before-trigger")
        if not before["healthy"] or self.changed_topology(self.before, before):
            raise LabError("database topology or health changed before the trigger")
        self.before = before
        status, clock = self.remote_status()
        if (status.get("ready_for_trigger") is not True or status.get("complete") is not False or
                status.get("run_id") != initial_status.get("run_id") or not status.get("run_id") or
                status.get("remaining_window_s", 0) < 120 or status.get("stable_ack_span_s", 0) < 60 or
                self.invocation(self.command_id)["Status"] != "InProgress"):
            raise LabError("runner observation is not live and ready")
        latest = instant(status["last_ack_utc"])
        runner_clock = instant(clock["runner_utc"])
        if not -1 <= (runner_clock - latest).total_seconds() <= 5:
            raise LabError("runner ACK evidence is stale or ahead of runner clock")
        if clock["offset_min_s"] > 2 or clock["offset_max_s"] < -2:
            raise LabError("host clock does not align with synchronized runner clock")
        self.check_identity()
        before_launch = now()
        if not 0 <= (before_launch - instant(before["observed_utc"])).total_seconds() <= 30:
            raise LabError("database role snapshot expired before trigger")
        if (not 0 <= (before_launch - instant(clock["host_response_end_utc"])).total_seconds() <= 12 or
                not -2 <= (before_launch - latest).total_seconds() <= 15):
            raise LabError("runner readiness snapshot expired before trigger")
        self.clock = clock
        self.clock["last_runner_ack_utc"] = utc(latest)
        self.baseline_coverage_s = status["stable_ack_span_s"]
        if self.target == "rds":
            operation = ["rds", "reboot-db-instance", "--db-instance-identifier",
                         self.outputs["RdsId"], "--force-failover"]
            response_key, id_key, identifier = "DBInstance", "DBInstanceIdentifier", self.outputs["RdsId"]
        else:
            operation = ["rds", "failover-db-cluster", "--db-cluster-identifier", self.outputs["ClusterId"],
                         "--target-db-instance-identifier", before["reader_id"]]
            response_key, id_key, identifier = "DBCluster", "DBClusterIdentifier", self.outputs["ClusterId"]
        self.request_status = "in_flight"
        self.trigger_monotonic = time.monotonic()
        self.trigger_utc = utc()
        self.journal("trigger_in_flight", operation=operation, trigger_utc=self.trigger_utc, clock=self.clock,
                     stable_ack_span_s=self.baseline_coverage_s, run_id=status["run_id"],
                     prior_topology=before, host_monotonic_ns=time.monotonic_ns())
        try:
            body = self.aws.call(*operation)
            if body.get(response_key, {}).get(id_key) != identifier:
                raise LabError("failover API response did not bind to the expected target")
        except (LabError, OSError, ValueError, TypeError, AttributeError, KeyboardInterrupt) as exc:
            self.request_status = "uncertain"
            self.journal("trigger_uncertain", error_type=type(exc).__name__)
            raise
        self.request_status = "accepted"
        self.journal("trigger_accepted", duration_s=time.monotonic() - self.trigger_monotonic)

    @staticmethod
    def changed_topology(before: dict, after: dict) -> bool:
        return any(before[key] != after[key] for key in (
            "writer_id", "reader_id", "primary_az", "secondary_az", "engine_version", "db_class"))

    def observe_after(self) -> None:
        deadline = time.monotonic() + (75 if self.trigger_utc else 1)
        while True:
            self.after = self.snapshot("after-run")
            if self.after["healthy"] or time.monotonic() >= deadline:
                break
            time.sleep(8)
        if not self.after["healthy"]:
            self.issue("post_run_topology_unhealthy")
        if not self.trigger_utc:
            if self.changed_topology(self.before, self.after):
                self.issue("unexpected_topology_change")
            return
        expected_writer = self.before["reader_id"] if self.target == "aurora" else self.before["writer_id"]
        expected_reader = self.before["writer_id"] if self.target == "aurora" else None
        self.transition_confirmed = (self.after["primary_az"] == self.before["secondary_az"] and
                                     self.after["writer_id"] == expected_writer and
                                     self.after["reader_id"] == expected_reader)
        if not self.transition_confirmed:
            self.issue("expected_writer_transition_unverified")
        if any(self.before[key] != self.after[key] for key in ("engine_version", "db_class")):
            self.issue("engine_version_or_class_changed")

    def collect_events(self) -> None:
        sources = [("db-instance", self.outputs["RdsId"])] if self.target == "rds" else [
            ("db-cluster", self.outputs["ClusterId"]), ("db-instance", self.outputs["AuroraWriterId"]),
            ("db-instance", self.outputs["AuroraReaderId"])]
        start = utc(instant(self.launch_utc) - timedelta(seconds=5))
        deadline = time.monotonic() + (60 if self.transition_confirmed else 0)
        while True:
            end = utc()
            events = []
            for source, identifier in sources:
                body = self.aws.call("rds", "describe-events", "--source-type", source,
                                     "--source-identifier", identifier, "--start-time", start, "--end-time", end)
                if any(event.get("SourceIdentifier") != identifier or event.get("SourceType") != source
                       for event in body["Events"]):
                    raise LabError("RDS events contain an unbound source")
                events.extend(body["Events"])
            write_json(self.raw / "events.json", {"start_utc": start, "end_utc": end, "events": events})
            control_source = "db-cluster" if self.target == "aurora" else "db-instance"
            control_events = [event for event in events if event["SourceType"] == control_source]
            expected_reader = self.before["reader_id"] if self.target == "aurora" and self.trigger_utc else None
            self.events = public_events(control_events, expected_reader)
            in_window = [event for event in self.events if self.trigger_utc and
                         instant(event["utc"]) >= instant(self.trigger_utc) - timedelta(seconds=2)]
            phases = {event["phase"] for event in in_window}
            if {"start", "complete"} <= phases or time.monotonic() >= deadline:
                break
            time.sleep(12)
        completed = [event["utc"] for event in in_window if event["phase"] == "complete"]
        if completed:
            self.transition_utc = completed[-1]
        if self.trigger_utc and not {"start", "complete"} <= phases:
            self.issue("aws_failover_event_window_incomplete")
        if not self.trigger_utc and self.events:
            self.issue("unexpected_failover_events")
        if any(event["code"] in FAILED_EVENTS for event in in_window):
            self.issue("aws_failover_failure_event")

    def reconcile(self) -> None:
        args = list(self.endpoint_option())
        if self.trigger_utc:
            args.extend(["--trigger-utc", self.trigger_utc])
            if self.transition_utc:
                args.extend(["--transition-utc", self.transition_utc])
            if self.request_status == "accepted" and self.transition_confirmed and self.transition_utc:
                args.append("--trigger-confirmed")
        result = self.remote("set -eu\numask 077\n" + self.lab("reconcile", *args), "reconcile", 45, 65)
        if result["Status"] != "Success" or result.get("ResponseCode") != 0:
            self.issue("runner_reconcile_failed")

    def collect_artifacts(self) -> None:
        names = [f"{self.label}.jsonl", f"{self.label}-report.json"]
        command = ['set -eu', 'umask 077', f'cd -- {shlex.quote(self.remote_out)}']
        for filename in names:
            destination = f"{self.s3_prefix}/{filename}"
            upload = shlex.join(["aws", "s3api", "put-object", "--bucket", self.outputs["Bucket"],
                                 "--key", destination, "--body", filename, "--expected-bucket-owner",
                                 self.account, "--region", REGION, "--no-cli-pager"])
            command.extend([f"if test -f {shlex.quote(filename)}; then",
                            f"  if AWS_MAX_ATTEMPTS=1 {upload} >/dev/null; then sha256sum -- {filename}; fi", "fi"])
        response = self.remote("\n".join(command), "archive", 60, 85)
        if response["Status"] != "Success" or response.get("ResponseCode") != 0:
            self.issue("runner_archive_failed")
        for line in response.get("StandardOutputContent", "").splitlines():
            expected, filename = line.split(maxsplit=1)
            if filename not in names or not re.fullmatch(r"[a-f0-9]{64}", expected):
                raise LabError("unexpected evidence archive manifest")
            local = self.raw / filename
            pending = local.with_name(local.name + ".partial")
            try:
                self.aws.call("s3api", "get-object", "--bucket", self.outputs["Bucket"], "--key",
                              f"{self.s3_prefix}/{filename}", "--expected-bucket-owner", self.account,
                              str(pending), timeout=35)
                with pending.open("rb") as stream:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                if actual != expected:
                    raise LabError("remote and downloaded evidence digests differ")
                pending.replace(local)
                self.artifacts[filename] = {"path": f"raw/{filename}", "sha256": actual}
            except (LabError, OSError) as exc:
                self.issue("artifact_download_failed", exc)
        if len(self.artifacts) != len(names):
            self.issue("round_artifacts_incomplete")
        if names[1] in self.artifacts:
            with (self.raw / names[1]).open(encoding="utf-8") as stream:
                report = json.load(stream)
            if not isinstance(report, dict):
                raise LabError("round report is not a JSON object")
            if any(report.get(key) != value for key, value in (
                ("label", self.label), ("target", self.target), ("kind", self.kind)
            )) or not self.timestamp_matches(report.get("trigger_utc"), self.trigger_utc):
                raise LabError("round report binding mismatch")
            UUID(report["run_id"])
            instant(report["observation_start_utc"])
            instant(report["observation_end_utc"])
            if names[0] in self.artifacts:
                with (self.raw / names[0]).open(encoding="utf-8") as stream:
                    header = json.loads(stream.readline())
                if header.get("event") != "start" or any(header.get(key) != report.get(key)
                        for key in ("label", "target", "kind", "run_id")):
                    raise LabError("report and log header bindings differ")
            self.report = report
            if self.report.get("complete") is not True or self.report.get("verification") != "read_from_writer":
                self.issue("round_report_incomplete")
            if self.kind == "failover" and not self.timestamp_matches(
                    self.report.get("transition_utc"), self.transition_utc):
                self.issue("report_transition_timestamp_mismatch")
            if self.kind != "demo" and self.report.get("protocol_eligible") is not True:
                self.issue("report_ineligible_for_protocol")

    @staticmethod
    def timestamp_matches(actual: str | None, expected: str | None) -> bool:
        if actual is None or expected is None:
            return actual is expected
        return instant(actual) == instant(expected)

    def attempt(self, code: str, action):
        try:
            return action()
        except (LabError, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
            self.issue(code, exc)
            return None

    def execute(self) -> bool:
        self.journal("begin", target=self.target, label=self.label, kind=self.kind)
        try:
            self.preflight()
        except (LabError, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
            self.issue("preflight_failed", exc)
            return False
        self.attempt("runner_launch_unverified", self.launch)
        if not self.command_id:
            return False
        if self.kind == "failover":
            self.attempt("failover_trigger_unverified", self.trigger)
        result = self.attempt("runner_terminal_status_unverified",
                              lambda: self.wait(self.command_id, DURATIONS[self.kind] + 110))
        if result and (result["Status"] != "Success" or result.get("ResponseCode") != 0):
            self.issue("runner_observation_failed")
        self.attempt("post_run_topology_unverified", self.observe_after)
        self.attempt("aws_event_collection_failed", self.collect_events)
        if result:
            if ROUND_RESERVED not in result.get("StandardOutputContent", "").splitlines():
                self.issue("runner_round_reservation_unverified")
            else:
                self.attempt("reconciliation_unverified", self.reconcile)
                self.attempt("evidence_archive_unverified", self.collect_artifacts)
        return not self.issues

    def publish_sidecar(self) -> None:
        before, after = self.before or {}, self.after or {}
        report = self.report
        coverage = self.baseline_coverage_s
        if self.kind == "baseline":
            coverage = report.get("observed_window_s")
        elif self.kind == "failover":
            coverage = report.get("pre_trigger_stable_ack_s", coverage)
        data = {"schema_version": 1, "label": self.label, "target": self.target, "kind": self.kind,
                "run_id": report.get("run_id"), "trigger_utc": self.trigger_utc,
                "transition_utc": self.transition_utc,
                "request_status": self.request_status, "transition_confirmed": self.transition_confirmed,
                "primary_az_before": before.get("primary_az"), "primary_az_after": after.get("primary_az"),
                "db_class": before.get("db_class"), "engine_version": before.get("engine_version"),
                "observation_start_utc": report.get("observation_start_utc"),
                "observation_end_utc": report.get("observation_end_utc"),
                "baseline_coverage_s": coverage, "events": self.events,
                "clock": self.clock or None, "evidence_files": self.artifacts, "validation_issues": self.issues}
        write_json(self.path / "sidecar.json", data)
        self.journal("end", request_status=self.request_status,
                     transition_confirmed=self.transition_confirmed, issues=self.issues)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=KINDS)
    parser.add_argument("--target", choices=("rds", "aurora"), required=True)
    parser.add_argument("--label", required=True, help="unique lowercase letters, digits and hyphens")
    parser.add_argument("--state-dir", type=Path, required=True, help="private local evidence directory")
    args = parser.parse_args()
    try:
        scope = Scope.from_env()
    except ValueError as exc:
        parser.error(str(exc))
    if not LABEL.fullmatch(args.label):
        parser.error("label must contain up to 48 lowercase letters, digits and hyphens")
    reserved = {"con", "prn", "aux", "nul"} | {f"{prefix}{number}" for prefix in ("com", "lpt")
                                               for number in range(1, 10)}
    if args.label in reserved:
        parser.error("label is reserved by Windows")
    state = args.state_dir.resolve()
    lock = state / ".active-round"
    try:
        state.mkdir(parents=True, exist_ok=True)
        lock.mkdir()
    except OSError:
        print("Unable to reserve the private evidence root. Check for an active or interrupted round.",
              file=sys.stderr)
        return 2
    try:
        target_dir = state / args.target
        if target_dir.resolve().parent != state:
            raise LabError("target evidence directory leaves the private root")
        path = target_dir / args.label
        path.mkdir(parents=True, exist_ok=False)
        round_ = Round(scope, args.target, KINDS[args.operation], args.label, path)
        try:
            success = round_.execute()
        finally:
            round_.publish_sidecar()
        print(json.dumps({"target": args.target, "label": args.label, "validated": success,
                          "request_status": round_.request_status,
                          "transition_confirmed": round_.transition_confirmed, "issues": round_.issues}))
        return 0 if success else 1
    except FileExistsError:
        print("Round label already exists. Evidence preserved and no request sent.", file=sys.stderr)
        return 2
    except (LabError, OSError, ValueError, KeyboardInterrupt) as exc:
        print(f"Controller interrupted or failed locally ({type(exc).__name__}). Inspect private evidence.",
              file=sys.stderr)
        return 2
    finally:
        lock.rmdir()


if __name__ == "__main__":
    sys.exit(main())
