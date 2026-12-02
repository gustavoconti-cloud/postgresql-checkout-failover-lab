"""Stage the locked runner, recover partial evidence, and close the exact lab stack."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from uuid import uuid4

from scope import REGION, Scope, bound_outputs


REMOTE = "/opt/failover-lab"
PACKAGE = ("lab.py", "evidence.py", "setup.sh", "requirements.txt", "constraints.txt")
ACTIVE = {"Pending", "InProgress", "Delayed", "Cancelling"}
CLEANABLE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_ROLLBACK_FAILED", "DELETE_FAILED",
}
LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,47}\Z")


class CliError(RuntimeError):
    def __init__(self, operation, stderr):
        self.code = (re.search(r"\(([A-Za-z0-9]+)\) when calling", stderr) or [None, None])[1]
        super().__init__(f"{operation}: AWS CLI failed ({self.code or 'unclassified error'})")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def archive_name(key, etag, size):
    identity = json.dumps([key, etag, size], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(identity.encode("ascii")).hexdigest() + ".blob"


def save(path, value):
    pending = path.with_name(path.name + ".new")
    with pending.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def single(data, key):
    rows = data.get(key, [])
    if len(rows) != 1:
        raise ValueError(f"Expected one {key} result.")
    return rows[0]


@contextmanager
def exclusive(state):
    state.mkdir(parents=True, exist_ok=True)
    lock = state / ".active-round"
    lock.mkdir()
    try:
        yield
    finally:
        lock.rmdir()


def prepare(state):
    if (state / "bootstrap.json").exists():
        raise ValueError("A bootstrap dispatch journal already exists.")
    runner = Path(__file__).resolve().parent / "runner"
    archive = state / "runner.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for name in PACKAGE:
            bundle.add(runner / name, arcname=name, recursive=False)
    print(f"Prepared runner archive SHA-256 {digest(archive)}")


def verify_topology(api, stack, out):
    params = {row["ParameterKey"]: row["ParameterValue"] for row in stack["Parameters"]}
    zones = {out["AvailabilityZoneA"], out["AvailabilityZoneB"]}
    if len(zones) != 2 or not all(re.fullmatch(rf"{REGION}[a-z]", az) for az in zones):
        raise ValueError("The topology is outside the two expected Availability Zones.")
    cls = params.get("DatabaseInstanceClass", "db.r6g.large")

    def db(identifier):
        row = single(api("rds", "describe-db-instances", "--db-instance-identifier", identifier), "DBInstances")
        if (row.get("DBInstanceIdentifier") != identifier or
                row.get("DBInstanceArn") != f"arn:aws:rds:{REGION}:{api.scope.account}:db:{identifier}" or
                row.get("DBInstanceStatus") != "available" or row.get("PubliclyAccessible") is not False or
                row.get("DBInstanceClass") != cls):
            raise ValueError("DB instance identity, health, class or private access does not match.")
        return row

    rds = db(out["RdsId"])
    if (rds.get("Engine") != "postgres" or rds.get("EngineVersion") != params["RdsEngineVersion"] or
            rds.get("DBClusterIdentifier") or rds.get("MultiAZ") is not True or
            rds.get("StorageEncrypted") is not True or rds.get("StorageType") != "gp3" or
            rds.get("AllocatedStorage") != 30 or rds["Endpoint"]["Address"] != out["RdsEndpoint"] or
            rds["MasterUserSecret"]["SecretArn"] != out["RdsSecretArn"] or
            {rds["AvailabilityZone"], rds["SecondaryAvailabilityZone"]} != zones):
        raise ValueError("RDS Multi-AZ topology, endpoint or managed secret does not match.")

    cluster = single(api("rds", "describe-db-clusters", "--db-cluster-identifier", out["ClusterId"]), "DBClusters")
    members = cluster["DBClusterMembers"]
    if (cluster.get("DBClusterIdentifier") != out["ClusterId"] or
            cluster.get("DBClusterArn") != f"arn:aws:rds:{REGION}:{api.scope.account}:cluster:{out['ClusterId']}" or
            cluster.get("Status") != "available" or cluster.get("Engine") != "aurora-postgresql" or
            cluster.get("EngineVersion") != params["AuroraEngineVersion"] or
            cluster.get("EngineMode") != "provisioned" or cluster.get("StorageType", "aurora") != "aurora" or
            cluster.get("StorageEncrypted") is not True or cluster.get("Endpoint") != out["AuroraWriterEndpoint"] or
            cluster["MasterUserSecret"]["SecretArn"] != out["AuroraSecretArn"] or len(members) != 2 or
            {row["DBInstanceIdentifier"] for row in members} != {out["AuroraWriterId"], out["AuroraReaderId"]} or
            sum(row["IsClusterWriter"] is True for row in members) != 1):
        raise ValueError("Aurora topology, endpoint or managed secret does not match.")
    instances = [db(row["DBInstanceIdentifier"]) for row in members]
    if ({row["AvailabilityZone"] for row in instances} != zones or any(
            row.get("EngineVersion") != params["AuroraEngineVersion"] or row.get("DBClusterIdentifier") != out["ClusterId"]
            for row in instances)):
        raise ValueError("Aurora members do not match the bound AZs, versions and cluster.")
    save(api.state / "bootstrap-topology.json", {"rds": rds, "aurora": cluster, "members": instances})


class Operator:
    def __init__(self, scope, state):
        self.scope = scope
        self.state = state
        self.executable = shutil.which("aws")
        if not self.executable:
            raise ValueError("AWS CLI v2 is required.")

    def __call__(self, *args, timeout=120):
        call = [self.executable, *args, "--profile", self.scope.profile, "--region", REGION,
                "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt", "--cli-connect-timeout", "5"]
        if args[0] == "s3api":
            call.extend(["--expected-bucket-owner", self.scope.account])
        env = os.environ.copy()
        env.update(AWS_MAX_ATTEMPTS="1", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                   AWS_PAGER="", AWS_CLI_FILE_ENCODING="UTF-8", PYTHONIOENCODING="utf-8")
        result = subprocess.run(call, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout, env=env, check=False)
        if result.returncode:
            raise CliError(" ".join(args[:2]), result.stderr)
        return json.loads(result.stdout) if result.stdout.strip() else {}

    def bind(self, ready=False):
        self.scope.verify_identity(self("sts", "get-caller-identity"))
        stack = single(self("cloudformation", "describe-stacks", "--stack-name", self.scope.stack_id), "Stacks")
        self.scope.verify_stack(stack, ready=ready)
        inventory = self("cloudformation", "list-stack-resources", "--stack-name",
                         self.scope.stack_id)["StackResourceSummaries"]
        save(self.state / "stack-inventory.json", {"stack": stack, "resources": inventory})
        return stack, inventory

    def quiet(self, runner):
        if not runner:
            return
        records = self("ssm", "list-command-invocations", "--instance-id", runner).get("CommandInvocations", [])
        save(self.state / "runner-commands.json", records)
        if any(entry["Status"] in ACTIVE or entry.get("StatusDetails") in ACTIVE for entry in records):
            raise ValueError("A runner command is active. Establish its terminal state before continuing.")

    def send(self, runner, commands, label, execution_timeout):
        payload = self.state / "ssm-parameters.json"
        save(payload, {"commands": commands, "executionTimeout": [str(execution_timeout)]})
        reply = self("ssm", "send-command", "--instance-ids", runner, "--document-name", "AWS-RunShellScript",
                     "--comment", label, "--parameters", "file://" + str(payload))
        command = reply["Command"]["CommandId"]
        if not re.fullmatch(r"[a-f0-9-]{36}", command):
            raise ValueError("SSM response did not provide a valid command ID.")
        return command

    def bootstrap(self, action, stack, out):
        bucket, runner = out["Bucket"], out["Runner"]
        archive = self.state / "runner.tar.gz"
        journal = self.state / "bootstrap.json"
        if action == "status":
            recorded = read(journal)
            if recorded["stack"] != self.scope.stack_id or recorded["runner"] != runner:
                raise ValueError("The bootstrap journal belongs to another runner.")
            if "command" not in recorded:
                raise ValueError("Dispatch outcome is unknown. Inspect runner commands before any retry.")
            response = self("ssm", "get-command-invocation", "--instance-id", runner,
                            "--command-id", recorded["command"])
            if response["CommandId"] != recorded["command"] or response["InstanceId"] != runner:
                raise ValueError("SSM response did not bind to the recorded command and runner.")
            save(self.state / "bootstrap-response.json", response)
            print("Bootstrap status:", response["Status"], response["ResponseCode"])
            if response["Status"] == "Success" and response["ResponseCode"] == 0:
                for key in ("doctor/rds.json", "doctor/aurora.json", "doctor/runtime.txt"):
                    self("s3api", "get-object", "--bucket", bucket, "--key", key,
                         str(self.state / key.split("/")[-1]))
            elif response["Status"] not in ACTIVE:
                raise ValueError("Bootstrap reached a terminal failure. Inspect the saved response.")
            return
        if journal.exists():
            raise ValueError("A bootstrap dispatch journal exists. Inspect status before any retry.")
        sha = digest(archive)
        key = f"bootstrap/{sha}.tar.gz"
        if action == "stage":
            self("s3api", "put-object", "--bucket", bucket, "--key", key, "--body", str(archive),
                 "--server-side-encryption", "AES256", "--checksum-algorithm", "SHA256")
        head = self("s3api", "head-object", "--bucket", bucket, "--key", key, "--checksum-mode", "ENABLED")
        if head.get("ChecksumSHA256") != base64.b64encode(bytes.fromhex(sha)).decode("ascii"):
            raise ValueError("The staged runner archive checksum does not match.")
        if action == "stage":
            print("Verified the staged runner archive.")
            return
        verify_topology(self, stack, out)
        managed = single(self("ssm", "describe-instance-information", "--filters",
                              f"Key=InstanceIds,Values={runner}"), "InstanceInformationList")
        if managed["InstanceId"] != runner or managed["PingStatus"] != "Online" or managed["PlatformType"] != "Linux":
            raise ValueError("The dedicated Linux SSM runner is unavailable.")
        self.quiet(runner)
        markers = {target: str(uuid4()) for target in ("rds", "aurora")}
        q = shlex.quote
        commands = [
            "set -eu", "umask 077", f"install -d -m 700 {REMOTE}", f"cd {REMOTE}",
            shlex.join(["aws", "s3api", "get-object", "--bucket", bucket, "--key", key,
                        "--expected-bucket-owner", self.scope.account, "--region", REGION, "runner.tar.gz"]) + " >/dev/null",
            "printf '%s\\n' " + q(f"{sha}  runner.tar.gz") + " | sha256sum -c -",
            "tar -xzf runner.tar.gz", "bash -n setup.sh",
            f"PIP_CONSTRAINT={REMOTE}/constraints.txt bash setup.sh {REGION}",
        ]
        runtime_check = ("from importlib.metadata import version; import platform, psycopg; "
                         "p = {x:version(x) for x in ('psycopg','psycopg-binary','typing_extensions')}; "
                         "print(platform.python_version(), psycopg.pq.version(), p); "
                         "assert tuple(p.values()) == ('3.3.9','3.3.9','4.16.0')")
        commands.extend([
            "{ cat /etc/system-release; psql --version; " +
            shlex.join([".venv/bin/python", "-c", runtime_check]) + "; } > runtime.txt",
            self.put_command(bucket, "doctor/runtime.txt", "runtime.txt"),
        ])
        for target, endpoint_key, secret_key in (
                ("rds", "RdsEndpoint", "RdsSecretArn"), ("aurora", "AuroraWriterEndpoint", "AuroraSecretArn")):
            commands.extend([
                shlex.join([".venv/bin/python", "lab.py", "init", "--region", REGION, "--target", target,
                            "--endpoint", out[endpoint_key], "--secret-arn", out[secret_key],
                            "--marker", markers[target]]) + " >/dev/null",
                shlex.join([".venv/bin/python", "lab.py", "doctor", "--target", target,
                            "--expected-endpoint", out[endpoint_key]]) + f" > {target}-doctor.json",
                self.put_command(bucket, f"doctor/{target}.json", f"{target}-doctor.json"),
            ])
        recorded = {"stack": self.scope.stack_id, "runner": runner, "archive_sha256": sha, "markers": markers}
        save(journal, recorded)
        recorded["command"] = self.send(runner, commands, "checkout-lab-bootstrap", 1200)
        save(journal, recorded)
        print("Bootstrap command accepted. Poll status with this state directory.")

    def put_command(self, bucket, key, file):
        return shlex.join(["aws", "s3api", "put-object", "--bucket", bucket, "--key", key, "--body", file,
                           "--expected-bucket-owner", self.scope.account, "--region", REGION,
                           "--server-side-encryption", "AES256", "--checksum-algorithm", "SHA256"]) + " >/dev/null"

    def salvage(self, out, target, label):
        runner, bucket = out["Runner"], out["Bucket"]
        self.quiet(runner)
        nonce = uuid4().hex
        commands = ["set -eu", "umask 077", f"cd {REMOTE}/runs/{target}/{label}", "found=0"]
        for name in (label + ".jsonl", label + "-report.json"):
            commands += [f"if test -f {name}; then",
                         self.put_command(bucket, f"recovery/{target}/{label}/{nonce}/{name}", name),
                         f"sha256sum -- {name}", "found=1", "fi"]
        commands += ['test "$found" -eq 1']
        invocation = self.send(runner, commands, f"checkout-recover-{target}-{label}", 90)
        save(self.state / f"recovery-{target}-{label}-{nonce}.json",
             {"command": invocation, "runner": runner, "prefix": f"recovery/{target}/{label}/{nonce}"})
        print("Recovery command accepted. Check its terminal status before exporting.")

    def bucket(self, inventory):
        entry = next((row for row in inventory if row["LogicalResourceId"] == "TransportBucket"), {})
        name = entry.get("PhysicalResourceId")
        if not name or entry.get("ResourceStatus") == "DELETE_COMPLETE":
            return None
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", name):
            raise ValueError("The stack bucket name is invalid.")
        try:
            data = self("s3api", "get-bucket-tagging", "--bucket", name)
        except CliError as exc:
            if exc.code == "NoSuchBucket":
                return None
            raise
        tags = {row["Key"]: row["Value"] for row in data["TagSet"]}
        if tags.get("LabStack") != self.scope.name:
            raise ValueError("Bucket ownership tag does not match the stack.")
        if self("s3api", "get-bucket-versioning", "--bucket", name).get("Status"):
            raise ValueError("Bucket versioning changed. Inspect and preserve all versions before cleanup.")
        return name

    def objects(self, bucket):
        if bucket is None:
            return {}
        body = self("s3api", "list-objects-v2", "--bucket", bucket)
        if body.get("IsTruncated") is True:
            raise ValueError("A complete S3 object listing could not be established.")
        return {item["Key"]: (item["ETag"], item["Size"]) for item in body.get("Contents", [])}

    def export(self, bucket):
        export_dir = self.state / "bucket-export"
        export_dir.mkdir(exist_ok=True)
        if (self.state / "cleanup-intent.json").exists():
            raise ValueError("Cleanup intent exists. Preserve the original export and reconcile the deletion.")
        current = self.objects(bucket)
        rows = []
        for key, (etag, size) in sorted(current.items()):
            filename = archive_name(key, etag, size)
            local = export_dir / filename
            pending = local.with_suffix(".partial")
            returned = self("s3api", "get-object", "--bucket", bucket, "--key", key,
                            "--if-match", etag, str(pending))
            if returned.get("ETag") != etag or pending.stat().st_size != size:
                raise ValueError("S3 object changed or the local download was incomplete.")
            pending.replace(local)
            parse = "not_applicable"
            try:
                if key.endswith(".json"):
                    json.loads(local.read_bytes())
                    parse = "valid"
                elif key.endswith(".jsonl"):
                    with local.open("rb") as stream:
                        for line in stream:
                            json.loads(line)
                    parse = "valid"
            except (ValueError, UnicodeError):
                parse = "partial_or_invalid_preserved"
            rows.append({"key": key, "file": filename, "etag": etag, "size": size,
                         "sha256": digest(local), "parse": parse})
        if current != self.objects(bucket):
            raise ValueError("The object inventory changed during export.")
        save(self.state / "export-manifest.json", {"stack": self.scope.stack_id, "bucket": bucket, "files": rows})
        print(f"Verified {len(rows)} private archived objects. Inspect the manifest and local trial evidence.")

    def delete(self, bucket, inventory):
        manifest_path = self.state / "export-manifest.json"
        manifest = read(manifest_path)
        manifest_sha = digest(manifest_path)
        intent_path = self.state / "cleanup-intent.json"
        intent = read(intent_path) if intent_path.exists() else None
        if manifest["stack"] != self.scope.stack_id or (
                manifest["bucket"] != bucket and not (intent and bucket is None)):
            raise ValueError("The export manifest does not match the verified stack and bucket.")
        if intent and (intent["stack"], intent["bucket"], intent["manifest_sha256"]) != (
                manifest["stack"], manifest["bucket"], manifest_sha):
            raise ValueError("Cleanup intent is bound to a different archive.")
        expected = {}
        for row in manifest["files"]:
            filename = archive_name(row["key"], row["etag"], row["size"])
            if row["file"] != filename or digest(self.state / "bucket-export" / filename) != row["sha256"]:
                raise ValueError("The archived evidence digest or name changed.")
            expected[row["key"]] = (row["etag"], row["size"])
        current = self.objects(bucket)
        if any(expected.get(key) != meta for key, meta in current.items()) or (not intent and current != expected):
            raise ValueError("Current S3 objects differ from the verified export. Inspect before cleanup.")
        if not intent:
            save(self.state / "cleanup-inventory-before.json", inventory)
            save(intent_path, {"stack": self.scope.stack_id, "bucket": manifest["bucket"],
                               "manifest_sha256": manifest_sha})
        keys = sorted(current)
        for start in range(0, len(keys), 1000):
            group = keys[start:start + 1000]
            request = self.state / "delete-objects.json"
            save(request, {"Objects": [{"Key": key} for key in group], "Quiet": False})
            result = self("s3api", "delete-objects", "--bucket", bucket, "--delete", "file://" + str(request))
            if result.get("Errors") or set(group) != {row["Key"] for row in result.get("Deleted", [])}:
                raise ValueError("Some bucket objects were not deleted. Inspect before retrying.")
        if self.objects(bucket):
            raise ValueError("The verified lab bucket is not empty.")
        self.scope.verify_identity(self("sts", "get-caller-identity"))
        self("cloudformation", "delete-stack", "--stack-name", self.scope.stack_id,
             "--client-request-token", "lab-cleanup-" + uuid4().hex)
        print("Stack deletion accepted. Wait for terminal status and check the saved inventory.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "stage", "dispatch", "status", "inspect", "salvage", "export", "delete"))
    parser.add_argument("--state-dir", required=True, type=Path, help="Operator-private evidence directory")
    parser.add_argument("--target", choices=("rds", "aurora"), help="Salvage target")
    parser.add_argument("--label", help="Salvage round label")
    parser.add_argument("--confirm-stack", help="Full stack ARN, required with delete")
    args = parser.parse_args()
    state = args.state_dir.resolve()
    try:
        scope = None if args.action == "prepare" else Scope.from_env()
        if args.action == "delete" and args.confirm_stack != scope.stack_id:
            raise ValueError("Delete requires --confirm-stack with the locked stack ARN.")
        if args.action == "salvage" and not (args.target and args.label and LABEL.fullmatch(args.label)):
            raise ValueError("Salvage requires an exact target and valid round label.")
        with exclusive(state):
            if args.action == "prepare":
                prepare(state)
                return 0
            api = Operator(scope, state)
            ready = args.action in {"stage", "dispatch", "status", "salvage"}
            stack, inventory = api.bind(ready)
            status = stack["StackStatus"]
            if args.action == "inspect":
                print(f"Stack status: {status}. Saved inventory of {len(inventory)} resources.")
            elif ready:
                out = bound_outputs(stack, inventory)
                if args.action == "salvage":
                    api.salvage(out, args.target, args.label)
                else:
                    api.bootstrap(args.action, stack, out)
            else:
                if status not in CLEANABLE:
                    raise ValueError("Wait for a stable stack state and inspect CloudFormation events.")
                runner = next((row.get("PhysicalResourceId") for row in inventory
                               if row["LogicalResourceId"] == "RunnerInstance" and
                               row["ResourceStatus"] not in {"DELETE_COMPLETE", "DELETE_SKIPPED"}), None)
                api.quiet(runner)
                bucket = api.bucket(inventory)
                if args.action == "export":
                    api.export(bucket)
                else:
                    api.delete(bucket, inventory)
        return 0
    except (CliError, OSError, KeyError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        print(f"Operation stopped. Inspect private state before retrying. {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
