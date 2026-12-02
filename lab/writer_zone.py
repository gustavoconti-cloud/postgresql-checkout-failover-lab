"""Capture private stack ENIs or correlate them with an original RDS round offline."""

import argparse
import hashlib
import hmac
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID

from controller import FAILED_EVENTS, instant, public_events, utc
from operate import CliError, Operator, digest, exclusive, read, save
from runner.evidence import EvidenceError, load_log
from scope import REGION, Scope, bound_outputs


class ProofError(ValueError):
    """A sanitized validation failure."""


def require(condition, message):
    if not condition:
        raise ProofError(message)


def inventory_binding(scope, handoff):
    stack, rows = handoff["stack"], handoff["resources"]
    scope.verify_stack(stack, ready=True)
    out = bound_outputs(stack, rows)
    inv = {row["LogicalResourceId"]: row.get("PhysicalResourceId") for row in rows
           if row.get("ResourceStatus") not in {"DELETE_COMPLETE", "DELETE_SKIPPED"}}
    require(inv["LabVpc"] == out["Vpc"] and inv["DatabaseSubnetGroup"] == out["DatabaseSubnetGroup"],
            "VPC or DB subnet-group output is outside the bound stack inventory.")
    require(bool(re.fullmatch(r"vpc-[a-f0-9]+", inv["LabVpc"])) and
            bool(re.fullmatch(r"sg-[a-f0-9]+", inv["DatabaseSecurityGroup"])),
            "Invalid private VPC or DB security group binding.")
    placement = {inv["DatabaseSubnetA"]: out["AvailabilityZoneA"],
                 inv["DatabaseSubnetB"]: out["AvailabilityZoneB"]}
    require(len(placement) == 2 and len(set(placement.values())) == 2 and
            all(re.fullmatch(r"subnet-[a-f0-9]+", subnet) for subnet in placement) and
            all(re.fullmatch(rf"{REGION}[a-z]", zone) for zone in placement.values()),
            "Expected two distinct private DB subnets in two stack AZs.")
    return out, inv["LabVpc"], inv["DatabaseSecurityGroup"], placement


def capture(scope, state, directory):
    with exclusive(state):
        directory.mkdir(parents=True, exist_ok=False)
        api = Operator(scope, directory)
        stack, resources = api.bind(ready=True)
        _, vpc, security_group, placement = inventory_binding(scope, {"stack": stack, "resources": resources})
        requested = utc()
        response = api("ec2", "describe-network-interfaces", "--filters",
                       f"Name=vpc-id,Values={vpc}", "Name=subnet-id,Values=" + ",".join(placement),
                       "Name=requester-managed,Values=true", f"Name=group-id,Values={security_group}")
        require(not response.get("NextToken"), "The EC2 ENI inventory was incomplete.")
        save(directory / "interfaces.json", {"schema_version": 1, "stack": scope.stack_id,
             "request_utc": requested, "response_utc": utc(), "response": response,
             "inventory_sha256": digest(directory / "stack-inventory.json")})


def address_match(meta, key, rows, vpc, group, placement):
    require(meta["database"] == "checkout" and meta["pg_is_in_recovery"] is False and
            meta["transaction_read_only"] == "off" and meta["synchronous_commit"] == "on" and
            meta["tls"]["active"] is True and meta["tls"]["sslmode"] == "verify-full",
            "Session metadata does not identify the authenticated lab writer.")
    require(meta["dns"]["address_count"] == 1 and meta["dns"]["families"] == ["IPv4"],
            "The offline check requires one IPv4 DNS answer at each endpoint observation.")
    matches = set()
    for interface in rows:
        subnet = interface["SubnetId"]
        zone = interface["AvailabilityZone"]
        if (interface["VpcId"] != vpc or placement.get(subnet) != zone or
                interface["RequesterManaged"] is not True or interface.get("RequesterId") != "amazon-rds" or
                group not in {row["GroupId"] for row in interface["Groups"]}):
            continue
        for address in {item["PrivateIpAddress"] for item in interface["PrivateIpAddresses"]}:
            ip = IPv4Address(address)
            server = hmac.new(key, f"server:{ip}/32".encode(), hashlib.sha256).hexdigest()
            dns = hmac.new(key, f"dns:{ip}".encode(), hashlib.sha256).hexdigest()
            if (hmac.compare_digest(server, meta["server_address_fingerprint"]) and
                    hmac.compare_digest(dns, meta["dns"]["address_set_fingerprint"])):
                matches.add((interface["NetworkInterfaceId"], zone))
    require(len(matches) == 1, "The SQL and DNS fingerprints do not jointly match exactly one managed ENI.")
    return matches.pop()


def correlate(scope, state, directory, label):
    round_root = (state / "rds" / label).resolve()
    require(round_root.parent == (state / "rds").resolve() and round_root.is_relative_to(state),
            "The round is outside the private state directory.")
    raw = round_root / "raw"
    api_logs = list((raw / "aws").glob("*-rds-reboot-db-instance.json"))
    stack_logs = list((raw / "aws").glob("*-cloudformation-describe-stacks.json"))
    require(len(api_logs) == len(stack_logs) == 1, "A unique original request or stack receipt is missing.")
    paths = {
        "original_stack": stack_logs[0], "original_request": api_logs[0],
        "bootstrap": state / "bootstrap.json", "sidecar": round_root / "sidecar.json",
        "log": raw / f"{label}.jsonl", "report": raw / f"{label}-report.json",
        "journal": raw / "journal.jsonl", "events": raw / "events.json",
        "api_before": raw / "topology-before-trigger.json", "api_after": raw / "topology-after-run.json",
        "inventory": directory / "stack-inventory.json", "interfaces": directory / "interfaces.json",
    }
    require(all(path.resolve().is_relative_to(state) for path in paths.values()),
            "An input escaped the private state directory.")
    initial_hashes = {role: digest(path) for role, path in paths.items()}
    out, vpc, security_group, placement = inventory_binding(scope, read(paths["inventory"]))
    capture_record = read(paths["interfaces"])
    require(capture_record["schema_version"] == 1 and capture_record["stack"] == scope.stack_id and
            capture_record["inventory_sha256"] == initial_hashes["inventory"],
            "The private ENI snapshot does not match its stack inventory.")
    original_stack = read(paths["original_stack"])
    old_stacks = json.loads(original_stack["stdout"])["Stacks"]
    require(original_stack["exit_code"] == 0 and len(old_stacks) == 1, "The original stack receipt is invalid.")
    scope.verify_stack(old_stacks[0], ready=True)
    old_outputs = {row["OutputKey"]: row["OutputValue"] for row in old_stacks[0]["Outputs"]}
    for name in ("Runner", "Vpc", "RdsId", "RdsEndpoint", "DatabaseSubnetGroup", "AvailabilityZoneA", "AvailabilityZoneB"):
        require(old_outputs[name] == out[name], "Original and captured physical stack bindings differ.")
    bootstrap = read(paths["bootstrap"])
    require(bootstrap["stack"] == scope.stack_id and bootstrap["runner"] == out["Runner"],
            "The local private bootstrap journal is outside the bound stack.")
    key = UUID(bootstrap["markers"]["rds"]).bytes
    expected_binding = hmac.new(key, f"database:rds:{out['RdsEndpoint']}:checkout".encode(),
                                hashlib.sha256).hexdigest()

    log = load_log(paths["log"])
    report, sidecar = read(paths["report"]), read(paths["sidecar"])
    identity = (label, "rds", "failover", log.start["run_id"])
    for item in (report, sidecar, log.start):
        require(tuple(item[key] for key in ("label", "target", "kind", "run_id")) == identity,
                "The runner files do not all identify the original RDS observation.")
    for role in ("log", "report"):
        filename = paths[role].name
        entry = sidecar["evidence_files"][filename]
        require(entry["path"] == f"raw/{filename}" and entry["sha256"] == initial_hashes[role],
                "An original runner artifact does not match the controller's evidence digest.")
    require(log.complete and report["complete"] is True and report["verification"] == "read_from_writer",
            "The original observation has no complete verified writer readback.")
    require(not report["ack_missing_ids"] and not report["unexpected_ids"], "Original writer reconciliation has integrity exceptions.")

    before, after = read(paths["api_before"]), read(paths["api_after"])
    journal = [json.loads(row) for row in paths["journal"].read_text(encoding="utf-8").splitlines()]
    dispatched = [entry for entry in journal if entry["phase"] == "trigger_in_flight"]
    accepted = [entry for entry in journal if entry["phase"] == "trigger_accepted"]
    require(len(dispatched) == len(accepted) == 1 and
            not any(entry["phase"] == "trigger_uncertain" for entry in journal),
            "An unambiguous original accepted request is required.")
    request, receipt = dispatched[0], read(paths["original_request"])
    operation = ["rds", "reboot-db-instance", "--db-instance-identifier", out["RdsId"], "--force-failover"]
    trigger = instant(request["trigger_utc"])
    aws_arn = f"arn:aws:rds:{REGION}:{scope.account}:db:{out['RdsId']}"
    response = json.loads(receipt["stdout"])["DBInstance"]
    require(request["operation"] == operation and request["prior_topology"] == before and request["run_id"] == identity[3] and
            sidecar["request_status"] == "accepted" and sidecar["transition_confirmed"] is False and
            trigger == instant(sidecar["trigger_utc"]) == instant(report["trigger_utc"]) and
            receipt["exit_code"] == 0 and response["DBInstanceArn"] == aws_arn and
            response["DBInstanceIdentifier"] == out["RdsId"] and
            instant(log.start["utc"]) <= trigger <= instant(request["utc"]) <= instant(receipt["start_utc"]) <=
            instant(receipt["end_utc"]) <= instant(accepted[0]["utc"]),
            "The original accepted request does not bind to this DB instance and run.")
    captured_events = read(paths["events"])
    bound = [entry for entry in captured_events["events"] if entry.get("SourceType") == "db-instance" and
             entry.get("SourceIdentifier") == out["RdsId"] and entry.get("SourceArn") == aws_arn and
             "failover" in entry.get("EventCategories", [])]
    observed = [event for event in public_events(bound)
                if trigger <= instant(event["utc"]) <= instant(log.last["utc"])]
    completed = [instant(event["utc"]) for event in observed if event["phase"] == "complete"]
    require(completed and any(event["phase"] == "start" and instant(event["utc"]) <= completed[-1] for event in observed) and
            not any(event["code"] in FAILED_EVENTS for event in observed),
            "The stored events do not establish ordered, in-window start and completion.")
    first, final = log.start["metadata"], report["writer_metadata"]
    require(first["binding"] == final["binding"] == log.start["binding"] == expected_binding and
            first["ca_sha256"] == final["ca_sha256"] and
            instant(first["observed_utc"]) <= trigger <= completed[-1] <= instant(log.last["utc"]) <=
            instant(final["observed_utc"]) <= instant(report["verification_utc"]) <=
            instant(capture_record["request_utc"]) <= instant(capture_record["response_utc"]),
            "Writer metadata binding or observation chronology does not match.")
    rows = capture_record["response"]["NetworkInterfaces"]
    old_eni, old_az = address_match(first, key, rows, vpc, security_group, placement)
    new_eni, new_az = address_match(final, key, rows, vpc, security_group, placement)
    require(before["healthy"] is True and after["healthy"] is True and
            before["writer_id"] == after["writer_id"] == out["RdsId"] and
            all(before[field] == after[field] for field in ("engine_version", "db_class")) and
            instant(before["observed_utc"]) <= trigger <= completed[-1] <= instant(after["observed_utc"]) and
            old_eni != new_eni and old_az != new_az and old_az == before["primary_az"] == after["primary_az"] and
            new_az == before["secondary_az"] == after["secondary_az"],
            "The two sessions do not establish the opposite-AZ move against the unchanged original API fields.")
    require(all(digest(path) == initial_hashes[role] for role, path in paths.items()),
            "An input changed during offline correlation.")

    alias = {out["AvailabilityZoneA"]: "A", out["AvailabilityZoneB"]: "B"}
    proof = {
        "schema_version": 1, "method": "authenticated_writer_fingerprints_to_stack_eni",
        "original_api_primary_az_after": alias[after["primary_az"]],
        "original_api_observed_utc": after["observed_utc"],
        "correlated_writer_az_before": alias[old_az], "correlated_writer_az_after": alias[new_az],
        "completion_utc": utc(completed[-1]), "writer_verification_utc": report["verification_utc"],
        "eni_capture_utc": capture_record["response_utc"], "verified_utc": utc(),
        "source_sha256": {role: digest for role, digest in initial_hashes.items() if role != "bootstrap"},
    }
    result = directory / f"proof-{label}.json"
    with result.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(proof, stream, indent=2, ensure_ascii=True)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "correlate"))
    parser.add_argument("--state-dir", required=True, type=Path, help="Operator-private state directory")
    parser.add_argument("--snapshot", required=True, help="Unique private ENI snapshot label")
    parser.add_argument("--label", help="Original RDS round label (correlate)")
    args = parser.parse_args()
    pattern = r"[a-z0-9][a-z0-9-]{0,47}"
    reserved = {"con", "prn", "aux", "nul"} | {f"{kind}{n}" for kind in ("com", "lpt") for n in range(1, 10)}
    if (not re.fullmatch(pattern, args.snapshot) or args.snapshot in reserved or
            (args.action == "correlate" and (not re.fullmatch(pattern, args.label or "") or args.label in reserved))):
        parser.error("Use unique lowercase labels of at most 48 letters, digits and hyphens.")
    try:
        scope = Scope.from_env()
        state = args.state_dir.resolve(strict=True)
        directory = (state / "network" / args.snapshot).resolve()
        require(directory.parent == state / "network", "The snapshot is outside the private state directory.")
        if args.action == "capture":
            capture(scope, state, directory)
            print("Saved a private ENI snapshot for the bound stack.")
        else:
            correlate(scope, state, directory, args.label)
            print("Verified offline placement correlation. Saved the derived proof in the private snapshot directory.")
    except ProofError as exc:
        print(f"Placement check stopped: {exc}", file=sys.stderr)
        return 1
    except (CliError, EvidenceError, OSError, KeyError, TypeError, ValueError,
            subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        print(f"Placement check stopped ({type(exc).__name__}). Inspect the private inputs.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
