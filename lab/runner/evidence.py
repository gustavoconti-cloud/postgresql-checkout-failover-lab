"""Validate a serial probe log and derive client-observed timings."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from uuid import UUID


SECOND = 1_000_000_000
HEALTHY_GAP_NS = 2_500_000_000
STABLE_SPAN_NS = 60 * SECOND
WINDOW_SECONDS = {"baseline": 60, "failover": 420, "demo": 0}


class EvidenceError(Exception):
    """A sanitized error that can be shown to the operator."""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def as_utc(value):
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.utcoffset() != timedelta(0):
            raise ValueError
        return timestamp.astimezone(timezone.utc)
    except (ValueError, AttributeError, OverflowError) as exc:
        raise EvidenceError("Expected an ISO 8601 UTC timestamp") from exc


def seconds(nanoseconds):
    return round(nanoseconds / SECOND, 6)


def span(first, last):
    return last["mono_ns"] - first["mono_ns"]


def valid_uuid(value):
    return isinstance(value, str) and str(UUID(value)) == value


@dataclass
class RunLog:
    start: dict
    last: dict
    end: dict | None
    attempts: dict
    results: dict
    timeline: list
    truncated_tail: bool

    @property
    def complete(self):
        return (
            self.end is not None
            and self.end.get("complete") is True
            and self.end.get("reason") == "window_elapsed"
            and self.start["seconds"] == WINDOW_SECONDS[self.start["kind"]]
            and span(self.start, self.end) >= self.start["seconds"] * SECOND
            and not self.truncated_tail
            and bool(self.attempts)
            and len(self.attempts) == len(self.results)
        )


def load_log(path):
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise EvidenceError("Could not open the run log") from exc
    truncated_tail = bool(raw) and not raw.endswith(b"\n")
    lines = raw.splitlines()
    if truncated_tail:
        # A killed process may leave a partial write. Preserve the valid prefix.
        lines.pop()
    try:
        records = [json.loads(line) for line in lines]
        if not records or records[0]["event"] != "start":
            raise ValueError
        start = records[0]
        if (not valid_uuid(start["run_id"]) or start["kind"] not in WINDOW_SECONDS
                or type(start["seconds"]) is not int or start["seconds"] < 0):
            raise ValueError
        attempts, results = {}, {}
        current_id, end, previous_mono, previous_attempt = None, None, -1, None
        for index, record in enumerate(records):
            as_utc(record["utc"])
            mono = record["mono_ns"]
            if (record["run_id"] != start["run_id"] or type(mono) is not int
                    or mono < previous_mono or end is not None):
                raise ValueError
            previous_mono = mono
            event = record["event"]
            if event == "attempt":
                order_id = record["order_id"]
                if (current_id is not None or not valid_uuid(order_id) or order_id in attempts
                        or (start["kind"] != "demo" and mono >= start["mono_ns"] + start["seconds"] * SECOND)
                        or (previous_attempt is not None and mono - previous_attempt < SECOND)):
                    raise ValueError
                attempts[order_id] = record
                current_id, previous_attempt = order_id, mono
            elif event == "result":
                order_id = record["order_id"]
                if order_id != current_id or record["outcome"] not in {"ack", "blocked", "unknown"}:
                    raise ValueError
                results[order_id] = record
                current_id = None
            elif event == "end":
                end = record
            elif event != "start" or index != 0:
                raise ValueError
    except (KeyError, TypeError, ValueError, EvidenceError, UnicodeError) as exc:
        raise EvidenceError("Invalid event sequence or timestamps in the run log") from exc
    timeline = [
        results.get(order_id, dict(attempt, outcome="unknown", stage="result_missing"))
        for order_id, attempt in attempts.items()
    ]
    return RunLog(start, records[-1], end, attempts, results, timeline, truncated_tail)


def stable_tail(timeline, edge_mono):
    """Return the trailing consecutive ACK span, requiring a fresh last ACK."""
    if (not timeline or timeline[-1]["outcome"] != "ack"
            or not 0 <= edge_mono - timeline[-1]["mono_ns"] <= HEALTHY_GAP_NS):
        return 0
    newest = previous = timeline[-1]
    for event in reversed(timeline[:-1]):
        if event["outcome"] != "ack" or span(event, previous) > HEALTHY_GAP_NS:
            break
        previous = event
    return span(previous, newest)


def gap_record(previous, current):
    return {
        "before_utc": previous["utc"],
        "after_utc": current["utc"],
        "before_mono_ns": previous["mono_ns"],
        "after_mono_ns": current["mono_ns"],
        "seconds": seconds(span(previous, current)),
    }


def summarize(log, trigger=None, trigger_confirmed=False, transition=None):
    start_utc, last_utc = as_utc(log.start["utc"]), as_utc(log.last["utc"])
    trigger_in_window = trigger is not None and start_utc <= trigger <= last_utc
    transition_in_window = trigger_in_window and transition is not None and trigger <= transition <= last_utc
    trigger_edge = None
    if trigger_in_window:
        trigger_edge = log.start["mono_ns"] + round((trigger - start_utc).total_seconds() * SECOND)
    acks = [event for event in log.timeline if event["outcome"] == "ack"]
    pairs = list(zip(acks, acks[1:]))
    gaps = [gap_record(prev, curr) for prev, curr in pairs]
    before = [event for event in log.timeline if trigger is not None and as_utc(event["utc"]) < trigger]
    after = [event for event in log.timeline if trigger is not None and as_utc(event["utc"]) >= trigger]
    last_before = next((event for event in reversed(before) if event["outcome"] == "ack"), None)
    first_bad = next((event for event in after if event["outcome"] != "ack"), None)
    prior_ack, recovery = None, None
    if first_bad is not None:
        prior_ack = next((event for event in reversed(acks) if span(event, first_bad) > 0), None)
        recovery = next((event for event in acks if span(first_bad, event) > 0), None)
    pre_stable = stable_tail(before, trigger_edge) if trigger_edge is not None else 0
    post_stable = stable_tail(
        [event for event in after if as_utc(event["utc"]) >= transition], log.last["mono_ns"]
    ) if transition_in_window else 0
    censored = None
    if trigger_in_window:
        if after and after[-1]["outcome"] != "ack":
            anchor = acks[-1] if acks else after[0]
            censored = max(0, span(anchor, log.last))
        elif acks and span(acks[-1], log.last) > HEALTHY_GAP_NS:
            censored = span(acks[-1], log.last)

    timing_samples = (log.last, *log.attempts.values(), *log.results.values())
    drift = max(
        abs((as_utc(event["utc"]) - start_utc).total_seconds() - span(log.start, event) / SECOND)
        for event in timing_samples
    )
    issues = []
    if not log.complete:
        issues.append("incomplete_window")
    if not log.start.get("metadata", {}).get("clock", {}).get("synchronized") or drift > 1:
        issues.append("clock_sync_unverified")
    kind = log.start["kind"]
    if kind == "baseline":
        if (len(acks) != len(log.attempts) or len(acks) < 59
                or span(log.start, acks[0]) > HEALTHY_GAP_NS
                or stable_tail(log.timeline, log.last["mono_ns"]) < 57 * SECOND):
            issues.append("baseline_ack_cadence_unstable")
        observation = "control without a failover request"
    elif kind == "demo":
        observation = "simulated lost commit response"
    else:
        if not trigger_in_window:
            issues.append("trigger_outside_window_or_missing")
        if not trigger_confirmed:
            issues.append("control_plane_confirmation_missing")
        if not transition_in_window:
            issues.append("transition_outside_window_or_missing")
        if pre_stable < STABLE_SPAN_NS:
            issues.append("insufficient_stable_ack_before_trigger")
        if post_stable < STABLE_SPAN_NS:
            issues.append("insufficient_stable_ack_after_transition")
        if not trigger_in_window:
            observation = "trigger time cannot be placed in the log"
        elif censored is not None:
            observation = "trailing disruption without a recovery ACK before logging ended"
        elif first_bad is None:
            observation = "no non-ack result observed after trigger"
        elif recovery is None:
            observation = "no recovery ACK before logging ended"
        else:
            observation = "non-ack followed by ack"

    return {
        "run_id": log.start["run_id"],
        "label": log.start["label"],
        "target": log.start["target"],
        "kind": kind,
        "complete": log.complete,
        "requested_window_s": log.start["seconds"],
        "observed_window_s": seconds(span(log.start, log.last)),
        "observation_start_utc": log.start["utc"],
        "observation_end_utc": log.last["utc"],
        "observation_start_mono_ns": log.start["mono_ns"],
        "observation_end_mono_ns": log.last["mono_ns"],
        "truncated_tail": log.truncated_tail,
        "attempted": len(log.attempts),
        "missing_result_ids": sorted(log.attempts.keys() - log.results.keys()),
        "client_outcomes": dict(Counter(event["outcome"] for event in log.timeline)),
        "trigger_utc": trigger.isoformat() if trigger is not None else None,
        "trigger_in_log_window": trigger_in_window,
        "trigger_confirmed": trigger_confirmed,
        "transition_utc": transition.isoformat() if transition is not None else None,
        "transition_in_log_window": transition_in_window,
        "ack_max_healthy_interval_s": seconds(HEALTHY_GAP_NS),
        "pre_trigger_stable_ack_s": seconds(pre_stable) if trigger_in_window else None,
        "post_recovery_stable_ack_s": seconds(post_stable) if transition_in_window else None,
        "clock_elapsed_difference_s": round(drift, 6),
        "last_ack_before_trigger_utc": last_before["utc"] if last_before else None,
        "first_non_ack_after_trigger_utc": first_bad["utc"] if first_bad else None,
        "first_ack_after_non_ack_utc": recovery["utc"] if recovery else None,
        "observed_ack_gap_s": seconds(span(prior_ack, recovery)) if prior_ack and recovery else None,
        "failed_attempt_start_to_next_ack_s": (
            seconds(span(log.attempts[first_bad["order_id"]], recovery)) if recovery else None
        ),
        "trigger_to_ack_after_non_ack_s": (
            round((as_utc(recovery["utc"]) - trigger).total_seconds(), 6) if recovery else None
        ),
        "max_completed_ack_gap_crossing_or_after_trigger_s": max(
            (gap["seconds"] for gap in gaps if trigger_in_window and as_utc(gap["after_utc"]) >= trigger),
            default=None,
        ),
        "max_completed_ack_gap_s": max((gap["seconds"] for gap in gaps), default=None),
        "unrecovered_lower_bound_s": seconds(censored) if censored is not None else None,
        "observation": observation,
        "simulated_timeout_delivered": any(event.get("error") == "SimulatedResponseTimeout" for event in log.timeline),
        "ack_gaps": gaps,
        "protocol_issues": issues,
    }


def reconcile_report(report, log, actual):
    reconciliation = []
    for attempt in log.timeline:
        order_id = attempt["order_id"]
        if actual is None:
            database = "unknown"
        elif order_id in actual:
            database = "present"
        else:
            database = "absent_at_verification"
        reconciliation.append(
            {"order_id": order_id, "client": attempt["outcome"], "database": database,
             "attempt_utc": log.attempts[order_id]["utc"],
             "result_utc": log.results[order_id]["utc"] if order_id in log.results else None,
             "stage": attempt["stage"]}
        )
    report["reconciliation"] = reconciliation
    report["reconciliation_counts"] = dict(Counter(
        f"{record['client']}:{record['database']}" for record in reconciliation
    ))
    report["ack_missing_ids"] = [row["order_id"] for row in reconciliation
                                 if row["client"] == "ack" and row["database"] == "absent_at_verification"]
    report["unexpected_ids"] = sorted(actual - log.attempts.keys()) if actual is not None else None
    issues = report["protocol_issues"]
    if actual is None:
        issues.append("writer_read_unavailable")
    if report["ack_missing_ids"]:
        issues.append("ack_missing_from_verified_writer")
    if report["unexpected_ids"]:
        issues.append("unexpected_order_ids_on_verified_writer")
    if any(row["client"] == "blocked" and row["database"] == "present" for row in reconciliation):
        issues.append("precommit_failure_persisted")
    if report["kind"] == "demo" and (
        not report["simulated_timeout_delivered"] or report["reconciliation_counts"] != {"unknown:present": 1}
    ):
        issues.append("demonstration_outcome_unverified")
    report["protocol_eligible"] = not issues and report["kind"] != "demo"
    return report
