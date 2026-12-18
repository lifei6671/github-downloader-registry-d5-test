"""Read-only health checks. The locked registry executable owns package semantics."""
import json
import os
import re
import tempfile
import time
import zipfile
from pathlib import Path

from discover import TEMP, MAX_REPORT, ALLOWED, snapshot, save
from discovery_state import Budget, OWNER, MAX_AGE, epoch, unpack
from policy import check, parse
from registry import (SOURCE, REPO, LOCK, HEAD, CAT, STATE_LIMIT, SHA, acquire, command,
                      digest, git, remote)

WORKFLOW = ".github/workflows/health-check.yml"
REPAIR = ".github/workflows/repair.yml"
STATE = "health-state.json"
REPORT = "health-report.json"
SUMMARY = "health-report.md"
WORK = TEMP / "health"
MAX_RECOVERY = 5
MIN_INTERVAL = 86400
JOBS = {"health-state": (STATE, STATE_LIMIT), "health-report": (REPORT, MAX_REPORT),
        "rotation": ("state.json", STATE_LIMIT)}
CONTROL = 30


def guard(path):
    event = os.environ["GITHUB_EVENT_NAME"]
    check(path in (WORKFLOW, REPAIR) and os.environ["GITHUB_WORKFLOW_REF"] == REPO+"/"+path+"@"+HEAD
          and os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_REPOSITORY_ID"] == SOURCE
          and os.environ["GITHUB_REF"] == HEAD and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
          and event in ALLOWED and (event != "workflow_dispatch" or int(os.environ["GITHUB_ACTOR_ID"]) == OWNER)
          and git("rev-parse", "HEAD") == os.environ["GITHUB_SHA"] == remote(HEAD),
          "expected first attempt at the trusted master")


def trusted(run, now, path=WORKFLOW):
    return (run["path"] == path and run["run_attempt"] == 1 and run["head_branch"] == "master"
            and (run.get("head_repository") or {}).get("id") == int(SOURCE)
            and re.fullmatch(SHA, run["head_sha"]) and run["status"] == "completed"
            and 0 <= now-epoch(run["created_at"]) <= MAX_AGE
            and (run["event"] == "schedule" or run["event"] == "workflow_dispatch" and
                 run["actor"]["id"] == OWNER or path.endswith("/publish.yml") and run["event"] == "push"))


def artifact(api, run, name):
    file, limit = JOBS[name]
    items = api(f"actions/runs/{run['id']}/artifacts?name={name}")["artifacts"]
    check(len(items) == 1, "missing or ambiguous artifact")
    item = items[0]
    check(item["name"] == name and not item["expired"] and item["workflow_run"]["id"] == run["id"]
          and item["size_in_bytes"] <= limit+65536)
    return unpack(api(f"actions/artifacts/{int(item['id'])}/zip", raw=True), file, limit)


def base_request(commit, previous, catalog):
    return dict(version=1, source_repo_id=SOURCE, owner_id=str(OWNER),
                catalog_id=catalog["catalog_id"], catalog_commit=commit,
                revision=catalog["revision"], snapshot_hash=digest(previous))


def checker():
    lock = parse(LOCK.read_bytes())
    return lock["version"]+"-"+lock["commit"]


def validate_state(state, request, now):
    check(state["state_version"] == 1 and state["schema_version"] == state["match_version"] == 1
          and state["source_repo_id"] == SOURCE and state["owner_id"] == str(OWNER)
          and state["catalog_id"] == request["catalog_id"] and state["replay"] is False
          and now-MAX_AGE <= state["run_started_at"] <= state["run_completed_at"] <= now
          and 0 <= state["global_cooldown_until"] <= now+MAX_AGE
          and 0 < state["revision"] <= request["revision"] and
          (state["revision"] != request["revision"] or state["snapshot_hash"] == request["snapshot_hash"]))
    rows = state["entries"]
    check(type(rows) is list and len(rows) <= 1000 and len({r["package_id"] for r in rows}) == len(rows))
    for row in rows:
        check(type(row["failure_count"]) is int and 0 <= row["failure_count"] <= 8 and
              re.fullmatch("[0-9a-f]{64}", row["package_hash"]) and
              type(row.get("endpoint_cache", [])) is list and type(row.get("profiles", [])) is list and
              len(row.get("profiles", [])) <= 16 and
              re.fullmatch(r"github:[1-9]\d{0,18}", row["package_id"]) and
              0 <= row["last_success_at"] <= row["last_checked_at"] <= state["run_completed_at"]
              and all(0 <= row[k] <= now+MAX_AGE for k in ("next_due_at", "retry_at", "poll_at")))


def restore(api, request, now, current, rotation=False):
    workflow = "publish.yml" if rotation else "health-check.yml"
    path = ".github/workflows/"+workflow
    items = api(f"actions/workflows/{workflow}/runs?branch=master&status=completed&per_page=100")
    name = "rotation" if rotation else "health-state"
    available = api(f"actions/artifacts?name={name}&per_page=100")["artifacts"]
    ids = {a["workflow_run"]["id"] for a in available if not a["expired"] and a["name"] == name}
    attempts = 0
    cooldown = 0
    for run in sorted(items["workflow_runs"], key=lambda x: x["run_number"], reverse=True):
        if not trusted(run, now, path) or not rotation and run["run_number"] >= current:
            continue
        if run["id"] not in ids or run["conclusion"] not in ("success", "failure"):
            continue
        if attempts >= MAX_RECOVERY:
            break
        attempts += 1
        try:
            obj = artifact(api, run, name)
            if rotation:
                check(obj["source_repo_id"] == SOURCE and obj["catalog_id"] == request["catalog_id"]
                      and 0 <= now-obj["checked"] <= MAX_AGE and 0 <= obj["cooldown"] <= now+MAX_AGE)
                cooldown = max(cooldown, obj["cooldown"])
                check(obj["source_commit"] == run["head_sha"] and len(obj["entries"]) <= 1000)
            else:
                validate_state(obj, request, now)
                cooldown = max(cooldown, obj["global_cooldown_until"])
                check(obj["checker_version"] == checker())
            if run["conclusion"] == "success":
                print("restored", workflow, run["id"])
                return obj, cooldown, run
        except (KeyError, TypeError, ValueError, zipfile.BadZipFile):
            print("ignored invalid or missing checkpoint", run["id"])
    return None, cooldown, None


def select_ids(raw, catalog):
    if not raw:
        return []
    ids = [item.strip() for item in raw.split(",")]
    check(0 < len(ids) <= 150 and set(ids) <= {p["id"] for p in catalog["packages"]},
          "select published package IDs only")
    return list(dict.fromkeys(ids))


def invoke(tool, command_name, previous, request, budget, out, state=None, rotation=None):
    budget.charge(0)
    check(budget.left > 0)
    request["budget"] = min(470, budget.left)
    env = os.environ.copy()
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        for key, data in (("REGISTRY_STATE", state), ("REGISTRY_ROTATION", rotation)):
            env.pop(key, None)
            if data is not None:
                path = tmp / key
                save(path, data, STATE_LIMIT)
                env[key] = str(path)
        save(tmp/"input.json", request)
        response = parse(command(tool, command_name, previous, tmp/"input.json", out, env=env,
                                 timeout=min(790, max(1, budget.deadline-int(time.time())-20))))
    check(0 <= response["requests"] <= request["budget"])
    budget.left -= response["requests"]
    budget.last = time.monotonic()
    budget.cooldown = max(budget.cooldown, response["cooldown"])
    return response


def scan(tmp):
    guard(WORKFLOW)
    now = int(time.time())
    current = int(os.environ["GITHUB_RUN_NUMBER"])
    commit, previous, catalog = snapshot(tmp)
    request = base_request(commit, previous, catalog)
    ids = select_ids(os.environ.get("PACKAGE_IDS", ""), catalog)
    request["mode"] = "select" if ids else "due"
    if ids:
        request["package_ids"] = ids
    budget = Budget(500)
    active = budget.api("actions/workflows/publish.yml/runs?branch=master&per_page=5")
    check(all(r["status"] == "completed" for r in active["workflow_runs"]), "publication takes priority")
    state, cool, _ = restore(budget.api, request, now, current)
    # Test source only. Age prior observation times by one simulated day,
    # leaving network cooldowns, real run timestamps and all verdicts intact.
    if os.environ.get("ADVANCE") == "true":
        check(SOURCE == "1501858042" and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and state)
        for entry in state["entries"]:
            for row in [entry, *entry.get("profiles", [])]:
                for key in ("last_checked_at", "last_success_at", "next_due_at", "target_at",
                            "first_seen_at", "last_seen_at", "recovered_at"):
                    if row.get(key):
                        row[key] -= MIN_INTERVAL
        print("Synthetic elapsed time in sandbox: 24 hours")
    rotation, other, _ = restore(budget.api, request, now, current, True)
    if os.environ.get("ADVANCE") == "true":
        rotation = None  # Force a fresh upstream read for each simulated day.
    budget.cooldown = max(budget.cooldown, cool, other)
    check(budget.cooldown <= time.time(), f"global cooldown until {budget.cooldown}")
    check(remote(CAT) == commit and remote(HEAD) == os.environ["GITHUB_SHA"], "baseline moved")
    # gh release download resolves the tag and downloads one immutable locked asset.
    budget.charge(2)
    tool = acquire(tmp, parse(LOCK.read_bytes()))
    check(budget.left >= 500-CONTROL, "control budget exhausted")
    summary = invoke(tool, "check", previous, request, budget, WORK, state, rotation)
    result = parse((WORK/REPORT).read_bytes())
    checkpoint = parse((WORK/STATE).read_bytes())
    validate_state(checkpoint, request, int(time.time()))
    check(result["snapshot_hash"] == request["snapshot_hash"] and result["catalog_commit"] == commit
          and result["checker_version"] == checker() and result["requests"] == summary["requests"]
          and sum(result["counts"].values()) == len(catalog["packages"]))
    print("health", json.dumps(summary), "API budget used including orchestration", 500-budget.left)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as stream:
        stream.write((WORK/SUMMARY).read_text(encoding="utf8"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        scan(Path(folder))
