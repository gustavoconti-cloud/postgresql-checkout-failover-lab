# Reproduce the PostgreSQL failover lab

This kit compares an RDS for PostgreSQL 16 Multi-AZ DB instance with an Aurora PostgreSQL 16 Standard provisioned cluster. A single Amazon Linux 2023 runner writes synthetic checkout rows to one writer endpoint at a time. It follows the same observation and reconciliation rules as the measured lab. The public kit has different operator bindings and a dependency lock. It has been tested offline, with a second AWS deployment still pending.

## Requirements and observed versions

Use Windows PowerShell, Python 3.11 or later, AWS CLI v2, and an explicit AWS CLI profile for an approved lab account. Keep the workstation clock synchronized. The operator needs permissions to provision, inspect and delete the CloudFormation stack, run SSM commands on the lab runner, use the lab transport bucket, inspect RDS events and trigger failover on the two lab databases. The runner role is scoped to SSM transport, lab bucket objects and retrieval of the two lab-managed secrets. Set an approved spend and time window for this temporary infrastructure.

| Component | Observed version or setting |
| --- | --- |
| Region | `us-east-1` |
| RDS and Aurora engine | PostgreSQL 16.15 on each service |
| DB class | `db.r6g.large` on all three DB instances |
| Runner | `t3.small`, Amazon Linux 2023 release `2023.12.20261120` |
| Runner Python and psql | Python 3.11.18 and psql 16.16 |
| Python dependencies | `psycopg` 3.3.9, `psycopg-binary` 3.3.9, `typing_extensions` 4.16.0 |
| Probe libpq | 18.6, reported by `psycopg.pq.version()` as `180006` |

`runner/constraints.txt` pins the three Python distributions during the original setup script. The AL2023 AMI and its package repositories determine the installed RPM versions. Select an approved AMI for the observed release when available. Record any version or AZ differences as conditions of the new run.

## 1. Select the account, versions, and stack

Run from this kit directory. Choose a new private state directory outside the public package. Use the same directory in every command for one stack.

```powershell
$env:LAB_AWS_PROFILE = '<approved-AWS-CLI-profile>'
$env:LAB_EXPECTED_ACCOUNT = '<approved-12-digit-account-ID>'
$env:LAB_RUN_TAG = '<approved-unique-run-token>'
$env:AWS_IGNORE_CONFIGURED_ENDPOINT_URLS = 'true'
$region = 'us-east-1'
$state = '<private-absolute-state-directory>'
$stack = '<approved-unique-stack-name>'
$labAws = @('--profile', $env:LAB_AWS_PROFILE, '--region', $region, '--no-cli-pager', '--no-cli-auto-prompt')

if ($env:LAB_EXPECTED_ACCOUNT -notmatch '^[0-9]{12}$' -or
    $env:LAB_RUN_TAG -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$' -or
    $stack -notmatch '^[A-Za-z][A-Za-z0-9-]{0,127}$' -or
    -not [IO.Path]::IsPathRooted($state) -or (Test-Path -LiteralPath $state)) {
  throw 'Supply the approved inputs and a new private state directory'
}
$account = aws @labAws sts get-caller-identity --query Account --output text
if ($LASTEXITCODE -ne 0 -or $account -ne $env:LAB_EXPECTED_ACCOUNT) { throw 'Unexpected AWS account' }

aws @labAws ec2 describe-availability-zones --filters Name=state,Values=available Name=zone-type,Values=availability-zone --query 'AvailabilityZones[].[ZoneName,ZoneId]' --output table
aws @labAws rds describe-orderable-db-instance-options --engine postgres --engine-version 16.15 --db-instance-class db.r6g.large --query 'OrderableDBInstanceOptions[?StorageType == ''gp3'' && MultiAZCapable == `true`].AvailabilityZones[].Name' --output json
aws @labAws rds describe-orderable-db-instance-options --engine aurora-postgresql --engine-version 16.15 --db-instance-class db.r6g.large --query 'OrderableDBInstanceOptions[].AvailabilityZones[].Name' --output json
```

Select two distinct offered standard AZs for both targets. Choose another available PostgreSQL 16 version only if you can record the deviation. The Aurora writer is initially created in AZ A and its reader in AZ B. RDS chooses its initial primary AZ. The runner stays in AZ A for every observation. Verify actual placement in the bootstrap and round evidence.

```powershell
$azA = '<runner-and-initial-Aurora-writer-AZ>'
$azB = '<initial-Aurora-reader-AZ>'
$rdsVersion = '16.15'
$auroraVersion = '16.15'
# Pin the AL2023 x86_64 AMI you approved, or resolve the current AL2023 default.
$ami = aws @labAws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text
if ($LASTEXITCODE -ne 0 -or $ami -notmatch '^ami-[0-9a-f]+$') { throw 'AMI lookup failed' }
if ($azA -eq $azB -or @($azA, $azB).Where({ $_ -notmatch '^us-east-1[a-z]$' })) { throw 'Specify two distinct standard AZs' }

aws @labAws cloudformation validate-template --template-body file://template.json | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Template validation failed' }
New-Item -ItemType Directory -Path $state -ErrorAction Stop | Out-Null
$parameters = @(
  "ParameterKey=AvailabilityZoneA,ParameterValue=$azA",
  "ParameterKey=AvailabilityZoneB,ParameterValue=$azB",
  "ParameterKey=RdsEngineVersion,ParameterValue=$rdsVersion",
  "ParameterKey=AuroraEngineVersion,ParameterValue=$auroraVersion",
  "ParameterKey=RunnerAmiId,ParameterValue=$ami"
)
$arn = aws @labAws cloudformation create-stack --stack-name $stack --template-body file://template.json --capabilities CAPABILITY_IAM --on-failure DO_NOTHING --tags Key=Purpose,Value=postgres16-failover-lab "Key=LabRun,Value=$env:LAB_RUN_TAG" --parameters $parameters --query StackId --output text
$stackArnPrefix = "arn:aws:cloudformation:${region}:$($env:LAB_EXPECTED_ACCOUNT):stack/$stack/"
if ($LASTEXITCODE -ne 0 -or $arn -notlike "$stackArnPrefix*") { throw 'Creation not confirmed. Find and inspect the proposed name and tags before retrying.' }
$env:LAB_STACK_ID = $arn
Set-Content -LiteralPath (Join-Path $state 'stack-arn.txt') -Value $arn -Encoding ASCII -ErrorAction Stop

aws @labAws cloudformation wait stack-create-complete --stack-name $env:LAB_STACK_ID
if ($LASTEXITCODE -ne 0) { throw 'Inspect this stack by its exact ARN before proceeding or cleaning up.' }
```

If the create response is lost, use `describe-stacks --stack-name $stack` once to discover the ARN. Verify the account, region, proposed name, and both tags before saving it or running any mutation. In a new shell, restore the profile, expected account and run tag and then set `$env:LAB_STACK_ID = (Get-Content -LiteralPath (Join-Path $state 'stack-arn.txt') -Raw).Trim()`.

## 2. Bootstrap the bound runner

`operate.py` cross-checks the exact stack ARN and both tags with CloudFormation and verifies its physical instance, bucket and database outputs. It uploads a checksummed archive to the bound bucket and dispatches `AWS-RunShellScript` only to the bound Linux runner. SSM runs as root and uses Bash for `setup.sh`. The commands below run on Windows.

```powershell
python -B .\operate.py inspect  --state-dir $state
python -B .\operate.py prepare  --state-dir $state
python -B .\operate.py stage    --state-dir $state
python -B .\operate.py dispatch --state-dir $state
python -B .\operate.py status   --state-dir $state
```

Run the steps individually and check each exit code. Repeat `status` until it reports `Success 0` and has saved `rds.json`, `aurora.json` and `runtime.txt` locally. If the runner has yet to register with SSM, wait for it to become `Online` using the stack's `Runner` output. If the dispatch journal exists but has no command ID, inspect SSM by runner and the `checkout-lab-bootstrap` comment. Identify the actual result before any new request. The journal holds the two unique sentinels. Preserve it for any authorized retry so the initialized databases retain their existing bindings.

For reference, the helper stages these operations on the EC2 runner after archive verification and extraction. The placeholders come from the verified stack outputs and the bootstrap journal.

```bash
cd /opt/failover-lab
PIP_CONSTRAINT=/opt/failover-lab/constraints.txt bash setup.sh us-east-1
.venv/bin/python lab.py init --region us-east-1 --target rds \
  --endpoint "$RDS_WRITER" --secret-arn "$RDS_SECRET_ARN" --marker "$RDS_SENTINEL" >/dev/null
.venv/bin/python lab.py init --region us-east-1 --target aurora \
  --endpoint "$AURORA_WRITER" --secret-arn "$AURORA_SECRET_ARN" --marker "$AURORA_SENTINEL" >/dev/null
.venv/bin/python lab.py doctor --target rds --expected-endpoint "$RDS_WRITER" > rds-doctor.json
.venv/bin/python lab.py doctor --target aurora --expected-endpoint "$AURORA_WRITER" > aurora-doctor.json
```

The DDL is in [`configure_database()`](runner/lab.py#L286). In database `checkout`, schema `failover_probe` contains `identity(singleton boolean PRIMARY KEY CHECK(singleton), marker uuid NOT NULL)` and `orders(order_id uuid PRIMARY KEY, run_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp())`. The latter has an index on `run_id`. The probe role reads the identity and inserts and reads orders. Bootstrap obtains the managed secret inside the runner process. Keep the runner's private files under `/run/failover-lab` outside artifact exports.

## 3. Run and verify the observations

Run each command separately so its receipt can be inspected before the next. Start with one no-trigger baseline per target. Then run three newly labeled trials for each target. The loop stops on the first nonzero result and preserves its evidence.

```powershell
python -B .\controller.py baseline --target rds --label rds-baseline --state-dir $state
if ($LASTEXITCODE -ne 0) { throw 'Inspect RDS baseline evidence' }
python -B .\controller.py baseline --target aurora --label aurora-baseline --state-dir $state
if ($LASTEXITCODE -ne 0) { throw 'Inspect Aurora baseline evidence' }
foreach ($round in 1..3) {
  foreach ($target in 'rds','aurora') {
    $label = '{0}-{1:00}' -f $target, $round
    python -B .\controller.py trial --target $target --label $label --state-dir $state
    if ($LASTEXITCODE -ne 0) { throw "Inspect the private evidence for $label" }
  }
}
```

The baseline lasts 60 seconds. A trial observes the writer for 420 seconds and needs a live, fresh 60-second contiguous ACK span before the controller triggers failover. The controller issues `reboot-db-instance --force-failover` for RDS or `failover-db-cluster` targeting the current Aurora reader. It checks the role transition across the two AZs, correlates RDS events with the UTC request, requires a final 60-second ACK span, and reconciles each order on the verified current writer. The latency metric is the completed gap between consecutive acknowledgments on the runner monotonic clock.

| Evidence | What to verify |
| --- | --- |
| `$state/<target>/<label>/sidecar.json` | Expected label, operation and version, incident markers for a trial, and an empty `validation_issues` array for eligible records |
| `raw/<label>.jsonl` | Run UUID, attempt and response events, monotonic timestamps, and completed observation |
| `raw/<label>-report.json` | Verified writer read, no missing acknowledged orders, and reconciliation of every probed UUID |
| `raw/events.json`, `raw/journal.jsonl` and `raw/aws/` | Trigger request and AWS event chain, SSM outcome, and exact resource readbacks |

If no measured round contains a persisted order with an ambiguous commit response, run the separate application-boundary demonstration. It suppresses a successful commit response and verifies the same UUID on the writer. Exclude it from the availability comparison.

```powershell
python -B .\controller.py demo --target rds --label rds-demo-lost-response --state-dir $state
```

## 4. Investigate mismatched service and writer evidence

The measured lab encountered two different mismatches. The Aurora cluster emitted `Completed customer initiated failover to DB instance: <member>`. The controller recognizes this wording as `aurora_customer_failover_completed`, a local normalized label. It requires the bound cluster, the member requested for promotion, and both start and completion in the service event window. The original generic completion wording continues to use the published AWS event ID when applicable. Check the requested member in `raw/journal.jsonl`, the AWS request response in `raw/aws/`, the cluster events in `raw/events.json`, and the before and after writer roles.

In an RDS round, the service emitted start and completion while the post-round `DescribeDBInstances` response still placed the primary in its former AZ. The original authenticated PostgreSQL writer sessions and DNS observations mapped to distinct managed ENIs on opposite private subnets. This gave separate evidence for the writer's placement. The original AWS readback and each reconciled order outcome remained in the record.

Preserve the originals before investigating. Keep `raw/events.json`, the exact AWS CLI receipts in `raw/aws/`, both topology snapshots, the journal, the immutable JSONL and its first writer reconciliation report together. Keep the initial sidecar and check the recorded SHA-256 digests. Review `read_from_writer`, TLS `verify-full`, the matching database binding and order-level reconciliation before drawing a conclusion. A later `describe-db-instances` or `describe-events` query is a new observation. If you need supplemental AWS events, query `aws @labAws rds describe-events --source-type db-instance --source-identifier $rdsId --start-time $windowStart --end-time $windowEnd --output json` and redirect the response to a new file in private storage. Derive the ID from the verified `RdsId` stack output and the interval from `raw/events.json`. Use `db-cluster` and the verified `ClusterId` for Aurora. Preserve source, timestamp, event category and literal message.

For an RDS placement discrepancy, capture the bound inventory while the stack still exists and as close to the observations as possible. Then run the offline correlation. Keep the scope environment variables from §1 set to the same stack. Replace the example label with the actual RDS round label.

```powershell
$snapshot = 'eni-after-rds-round'
$label = '<original-rds-round-label>'
python -B .\writer_zone.py capture --state-dir $state --snapshot $snapshot
if ($LASTEXITCODE -ne 0) { throw 'Inspect the private ENI capture before continuing' }
python -B .\writer_zone.py correlate --state-dir $state --snapshot $snapshot --label $label
if ($LASTEXITCODE -ne 0) { throw 'Placement attribution is unresolved. Preserve the original evidence.' }
```

`capture` uses read-only STS, CloudFormation, and EC2 calls. The EC2 result is confined to requester-managed ENIs in the verified stack VPC, its two private database subnets and the lab database security group. It records the inventory and capture time under `$state/network/<snapshot>/`. `correlate` runs offline and emits only a status line to the terminal. It checks the exact original instance, accepted failover receipt, ordered in-window service events, and authenticated before and after writer metadata. It computes the runner's HMAC-SHA256 using the original RDS sentinel locally and matches both the SQL `server:IPv4/32` and DNS `dns:IPv4` fingerprints to exactly one ENI with requester `amazon-rds` per observation. The check requires one IPv4 DNS answer at each end and opposite, bound subnets. The separate proof uses AZ aliases, timestamps and hashes. Original files and eligibility flags stay as captured.

The raw ENI snapshot, CLI receipts, original stack identifiers and sentinel belong in operator-private storage. Use a private directory governed by your workstation ACLs and avoid shell tracing, debug logs and terminal dumps of these files. The helper reads the local sentinel and emits redacted status. A later ENI inventory can become ambiguous as interfaces or addresses change. Leave the discrepancy unresolved if either match is missing, duplicate, outside the bound subnets or inadequately timed. The proof supports an independently reviewed placement attribution. Keep any derived protocol analysis separate and retain the original request, AWS readback, session metadata and row-by-row results. Apply the original timing and integrity criteria to any derived result.

## 5. Preserve evidence and remove the lab

In the measured account, GuardDuty automatically created an interface endpoint and a dedicated security group in the new lab VPC. Those resources were outside the CloudFormation template. A subnet dependency remained after the database instances and runner were gone. If that occurs in a reproduction, inspect the remaining interfaces and their owner. An account security service may still be using a shared VPC. For an exclusively owned, empty lab VPC, reconcile the exact endpoint and its dedicated group with the account’s security owner or authorized operator, verify removal of their interfaces, and resume standard deletion of the original stack by ARN. Keep account-wide security monitoring enabled. [AWS guidance for IaC and GuardDuty-managed agents](https://docs.aws.amazon.com/guardduty/latest/ug/using-iac-with-gdu-automated-agents-runtime-monitoring.html)

Stop dispatching new rounds. If a command or failover request was interrupted, inspect the journal and SSM invocation for the exact runner. Wait for its terminal state and inspect RDS events and topology before interpreting outcomes. If a terminal SSM invocation has unexported run files, stage the exact target and label with `salvage`. Review its saved `recovery-*.json` for the command ID and wait for terminal success before export. Treat salvaged files as partial evidence for investigation.

```powershell
# Run only when a known interrupted round needs evidence recovery.
python -B .\operate.py salvage --target rds --label rds-01 --state-dir $state
# On terminal success, or when no salvage is needed:
python -B .\operate.py export --state-dir $state
```

To look up the salvage command without displaying its contents, use the exact command ID and runner ID from the recovery receipt or bootstrap journal with `aws @labAws ssm get-command-invocation --command-id $commandId --instance-id $runnerId --query '{Status:Status,ResponseCode:ResponseCode}'`. If the process left `.active-round`, establish that the local process ended and that no command is active on the bound runner before removing that empty lock directory.

Inspect the private `export-manifest.json`, its mapped files in `bucket-export/`, and the original local round directories. Copy them to an approved durable location and re-open the results. The helper also supports a partly created stack once it reaches a stable status. It finds the runner and bucket by their physical resource records when CloudFormation outputs are absent. An absent bucket can produce a valid empty manifest, with any available local evidence still to preserve.

```powershell
python -B .\operate.py delete --state-dir $state --confirm-stack $env:LAB_STACK_ID
if ($LASTEXITCODE -ne 0) { throw 'Inspect cleanup intent, bucket inventory and stack state' }
aws @labAws cloudformation wait stack-delete-complete --stack-name $env:LAB_STACK_ID
if ($LASTEXITCODE -ne 0) { throw 'Inspect exact CloudFormation deletion events' }
aws @labAws cloudformation list-stack-resources --stack-name $env:LAB_STACK_ID --query 'StackResourceSummaries[].[LogicalResourceId,PhysicalResourceId,ResourceStatus]' --output table
```

Deletion rechecks all local archive digests, the exact account, stack tags, ownership of the bucket and its current object list. An interrupted deletion with a saved intent can resume using that manifest when the remaining objects are a verified subset. If deletion is already in progress, monitor it using the same ARN. Inspect `DELETE_FAILED` events and unexpected retained resources before a retry. Confirm resource removal against `cleanup-inventory-before.json` and, where authorized, service readbacks for the exact DB instances, cluster, EC2 instance, volumes, bucket and retained backups or snapshots. The template skips final DB snapshots. Backup policy and any resources created outside the stack have their own lifecycle.

## Source provenance and references

The CloudFormation template and original runner files are byte copies. The public controller replaces the original operator configuration with the four environment variables above, validates the exact stack tags and physical inventory, and recognizes the observed Aurora completion wording. The trial gates, triggers, runner measurements and reconciliation logic are preserved. The bootstrap and cleanup helper adds portability, the dependency lock, and export and deletion handling for interrupted or partial runs. The placement helper adds a separate offline correlation path. `SHA256SUMS` contains the kit file digests. Run the offline runner tests from `runner/` with `python -B -m unittest discover -p 'test_*.py' -v`.

Dependencies are obtained from the operator's AWS and package sources. See the official [CloudFormation template reference](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/), [RDS Multi-AZ DB instance guide](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html), [Aurora high availability guide](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Concepts.AuroraHighAvailability.html), [Systems Manager Run Command guide](https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html), [RDS TLS guidance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html), [Amazon Linux 2023 guide](https://docs.aws.amazon.com/linux/al2023/ug/what-is-amazon-linux.html), [Psycopg installation guide](https://www.psycopg.org/psycopg3/docs/basic/install.html) and [typing_extensions documentation](https://typing-extensions.readthedocs.io/).
