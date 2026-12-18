"""Run only on the reviewed master. Candidate data never changes the working tree."""
from collections import Counter
import hashlib
import subprocess
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

from candidates import category, eligible, remaining, rotate, DAY
from discovery_state import Budget, ledger, restore, STATE, REPORT, RECORD_VERSION, WORKFLOW, TEST_WORKFLOW
from model import encode, verify
from policy import load, check, parse
from registry import (HEAD, REPO, SOURCE, CAT, LOCK, LIMIT, STATE_LIMIT, PACKAGE, acquire, command,
                      digest, fetch, git, remote, blob, run_cli)
import re

TEMP = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
WORK = TEMP / "discovery"
POLICY = Path("automation/policy.json")
SOURCE_FILE = Path("catalog.source.json")
MAX_REPORT = 1 << 20
ALLOWED = ("workflow_dispatch", "schedule")


def save(path, obj, limit=LIMIT):
    body = encode(obj).encode()
    check(len(body) <= limit, "report too large")
    path.write_bytes(body)


def binding(base, catalog):
    return dict(version=RECORD_VERSION, repo=SOURCE, catalog=catalog["catalog_id"],
                base=base, policy=digest(POLICY), tool=digest(LOCK),
                run=int(os.environ["GITHUB_RUN_ID"]), attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]))


def guard():
    allowed = [REPO+"/"+WORKFLOW+"@"+HEAD]
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        allowed.append(REPO+"/"+TEST_WORKFLOW+"@"+HEAD)
    check(os.environ["GITHUB_WORKFLOW_REF"] in allowed and os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_REPOSITORY_ID"] == SOURCE
          and os.environ["GITHUB_REF"] == HEAD and os.environ["GITHUB_EVENT_NAME"] in ALLOWED
          and os.environ["GITHUB_RUN_ATTEMPT"] == "1" and git("rev-parse", "HEAD") ==
          os.environ["GITHUB_SHA"] == remote(HEAD), "not current trusted master")


def snapshot(directory):
    sha = remote(CAT)
    fetch(CAT, sha)
    path = directory / "previous.json"
    path.write_bytes(blob(sha, "catalog.json", LIMIT))
    old = parse(path.read_bytes())
    check(old["catalog_id"] == parse(SOURCE_FILE.read_bytes())["catalog_id"])
    return sha, path, old


def known(old):
    ids = {x["repository"]["id"] for x in old["packages"]}
    ids.update(parse(p.read_bytes())["repository"]["id"] for p in Path("packages").glob("*/*.json"))
    return ids


def cli(tool, request, budget):
    offline = request["mode"] == "replay"
    if not offline:
        budget.charge(0)
        check(budget.left > 0)
        request["budget"] = budget.left
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        save(tmp/"input", request)
        out = tmp/"out"
        summary = parse(command(tool, "discover", ".", tmp/"input", out, timeout=min(780, max(1, budget.deadline-int(time.time())))))
        report = parse((out/"report.json").read_bytes())
        check(summary["requests"] == report["requests"] and report["version"] == 1)
        if not offline:
            budget.left -= report["requests"]
            budget.cooldown = max(budget.cooldown, report.get("cooldown", 0))
            budget.last = time.monotonic()
        if request["mode"] == "search":
            return report
        check(len(report["rows"]) == 1)
        row = report["rows"][0]
        if (out/"replay.json").exists():
            row["sample"] = parse((out/"replay.json").read_bytes())["samples"][0]
        if "path" in row:
            check(re.fullmatch(PACKAGE, row["path"]))
            p = out/row["path"]
            check(p.is_file() and not p.is_symlink() and digest(p) == row["definition"])
            row["package"] = p.read_text(encoding="utf8")
        return row


def collect(tool, policy, budget, state, now, targeted):
    cfg = policy["discovery"]
    history = state["history"]
    slots = remaining(policy["submission"], history, now)
    counts = Counter()
    blocked = set(history["known"]) | {rid for p in history["records"].values()
                                     for rid in p["ids"] if eligible(policy, rid, now, history) != "eligible"}
    if targeted:
        if policy["submission"]["dry_run"] and slots:
            # Exercise the real topic cursor, without inspecting unapproved IDs.
            rotate(dict(cfg, max_search_pages_per_run=1), state, lambda q: cli(tool, q, budget),
                   blocked | {x["id"] for x in targeted}, counts, now)
        candidates = targeted
    elif slots:
        candidates = rotate(cfg, state, lambda q: cli(tool, q, budget), blocked, counts, now)
    else:
        candidates = []
    rows = []
    decisions = state["decisions"] = []
    counts["input"] = len(candidates)
    for item in candidates:
        rid = item["id"]
        decision = dict(id=rid, name=item["name"])
        decisions.append(decision)
        reason = eligible(policy, rid, now, history)
        if reason != "eligible":
            decision["reason"] = reason
            counts[reason] += 1
            continue
        if (slots <= 0 or budget.left < 45 + 25*len(rows) or budget.cooldown > now or
                time.monotonic()-budget.started > 680):
            decision["reason"] = "pending"
            counts["pending"] += len(candidates) - len(decisions) + 1
            break
        result = cli(tool, dict(version=1, mode="inspect", repositories=[item["name"]],
                                graphql=cfg["graphql"], materials=policy["ai"]["enabled"]), budget)
        decision["reason"] = result.get("reason", result["status"])
        sample = result.get("sample", {})
        if result["status"] == "deferred":
            counts["deferred"] += 1
            item["due"] = max(now+3600, budget.cooldown)
            continue
        if not targeted:
            state["evaluated"][rid] = now + DAY
            state["queue"].remove(item)
        if result.get("id") != rid or sample.get("license") not in cfg["licenses"]:
            decision["reason"] = "identity_or_license"
            counts["identity_or_license"] += 1
            continue
        counts[result["status"]] += 1
        choices = {cfg["categories"][t] for t in sample.get("topics", []) if t in cfg["categories"]}
        row = dict(name=result["name"], id=rid, sample=sample, topics=sample.get("topics", []),
                   description=sample.get("description", ""), excerpt=result.get("excerpt", ""),
                   media=result.get("media", []), category=category(cfg, sample.get("topics", [])),
                   conflict=len(choices)>1, reason=result.get("reason"), status=result["status"])
        if result.get("package") and not row["conflict"] and (row["category"] or policy["ai"]["enabled"]):
            decision["reason"] = "awaiting verification"
            rows.append(row)
            slots -= 1
        else:
            counts["manual_review"] += 1
        if len(rows) >= 10:
            break
    return rows, counts


def scan(tmp, policy):
    guard()
    tool = acquire(tmp, parse(LOCK.read_bytes()))
    base = git("rev-parse", "HEAD")
    sha, previous, old = snapshot(tmp)
    command(tool, "validate", previous)
    identity = binding(base, old)
    budget, now = Budget(), int(time.time())
    current = int(os.environ["GITHUB_RUN_NUMBER"]) if os.environ["GITHUB_WORKFLOW_REF"].endswith(
        "/discover.yml@refs/heads/master") else sys.maxsize
    state = dict(identity, cursor=0, queue=[], cooldown=0)
    state.update(timestamp=now, revision=old["revision"], snapshot=digest(previous), catalog_sha=sha)
    rows, counts = [], Counter()
    state["run_number"] = int(os.environ["GITHUB_RUN_NUMBER"])
    initial_cursor = 0
    try:
        state.update(restore(budget.api, identity, now, current, bool(policy["submission"]["test_ids"])))
        initial_cursor = state["cursor"]
        if state["cooldown"] > now:
            counts["cooldown"] += 1
        else:
            state["history"] = ledger(budget.api, known(old), state.setdefault("history", {}),
                                      int(os.environ.get("BOT_ID") or 0), now)
            targets = policy["submission"]["test_ids"]
            selected = os.environ.get("TEST_ID")
            check(not selected or selected in targets, "unknown test ID")
            pinned = []
            for rid in ([selected] if selected else targets):
                item = budget.get("repositories/"+rid)
                check(not item["private"] and str(item["id"]) == rid)
                pinned.append(dict(id=rid, name=item["full_name"]))
            rows, counts = collect(tool, policy, budget, state, now, pinned)
            state["last_success"] = now
    except (ValueError, KeyError, TypeError, subprocess.SubprocessError, OSError) as exc:
        print("Discovery paused", type(exc).__name__)
        counts["incomplete"] += 1
        rows = []
    finally:
        state["cooldown"] = max(state["cooldown"], budget.cooldown)
        if counts.get("incomplete"):
            state["cursor"] = initial_cursor
        for item in state["queue"]:
            if len(encode(item)) > 4096:
                item.pop("topics", None)
        if len(encode(state).encode()) > STATE_LIMIT:
            state.pop("history", None)
        save(WORK/STATE, state, STATE_LIMIT)
    prompt = dict(categories=old["categories"], rows=[
        {k: x[k] for k in ("name", "id", "topics", "description", "excerpt")} for x in rows],
        cache=state.get("cache", {}))
    save(TEMP/"prompt.json", prompt)
    save(WORK/"input.json", dict(identity=identity, rows=rows, counts=counts, left=budget.left,
                                 deadline=budget.deadline))
    print("scan", dict(counts), "selected", len(rows), "remaining", budget.left)


def proposal(tool, row, suggestion, categories, policy, budget):
    rid = row["id"]
    category_id = row["category"]
    req = dict(mode="replay", version=1, samples=[row["sample"]])
    if suggestion:
        verify(suggestion, categories, policy["ai"])
        if category_id and suggestion["category_id"] not in (category_id, None):
            return None
        category_id = category_id or suggestion["category_id"]
        req["description"] = suggestion["description"]
    if not category_id or row["conflict"]:
        return None
    req["category_id"] = category_id
    result = cli(tool, req, budget)
    if result["status"] != "ready" or result["id"] != rid:
        return None
    result["origin"] = "model" if suggestion else "upstream"
    result["category_source"] = "topic" if row["category"] else "model"
    result["media"] = row.get("media", [])
    return result


def recheck(tool, plan, old_file, budget):
    data = plan["package"].encode()
    p = parse(data)
    repo = p["repository"]
    name = repo["owner"]+"/"+repo["name"]
    rel = "packages/"+name.lower()+".json"
    check(re.fullmatch(PACKAGE, rel) and rel == plan["path"] and not Path(rel).exists()
          and len(data) <= 256*1024 and hashlib.sha256(data).hexdigest() == plan["definition"]
          and repo["id"] == plan["id"] and plan["name"] == name)
    request = dict(version=1, mode="verify", repositories=[name], candidate=p, category_id=p["category_id"])
    policy = load()
    cfg = policy["discovery"]
    check(plan["origin"] in ("upstream", "model"))
    if plan["origin"] == "model":
        check(policy["ai"]["enabled"])
        verify(dict(description=p["description"], category_id=p["category_id"]),
               parse(SOURCE_FILE.read_bytes())["categories"], policy["ai"])
        request["description"] = p["description"]
    result = cli(tool, request, budget)
    check(result["status"] == "ready" and result["evidence"] == plan["evidence"]
          and result["definition"] == plan["definition"], "official evidence changed")
    topics = result["sample"].get("topics", [])
    check(result["sample"]["license"] in cfg["licenses"] and plan["id"] not in cfg["excluded"]
          and result["reviews"] == plan["reviews"] and result["package"] == plan["package"]
          and (category(cfg, topics) == p["category_id"] or plan["origin"] == "model"
               and not any(t in cfg["categories"] for t in topics)), "unapproved suggestion")
    plan["sample"] = result["sample"]
    plan["uncovered"] = result.get("uncovered", [])
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        tree = tmp/"source"
        shutil.copytree("packages", tree/"packages", symlinks=True)
        shutil.copyfile(SOURCE_FILE, tree/SOURCE_FILE)
        target = tree/rel
        target.parent.mkdir(exist_ok=True)
        check(target.resolve().is_relative_to(tree.resolve()) and not target.is_symlink())
        with target.open("xb") as f:
            f.write(data)
        budget.charge(0)
        check(budget.left > 10 and budget.cooldown <= time.time())
        report, delta = run_cli(tool, tree, old_file, tmp, git("rev-parse", "HEAD"), True, None, budget)
        check(delta["definitions"] == [p["id"]] and not delta["removed"] and report["bytes"] <= LIMIT)
        return report


def finalize(tmp, policy):
    guard()
    tool = acquire(tmp, parse(LOCK.read_bytes()))
    sha, previous, old = snapshot(tmp)
    request = parse((WORK/"input.json").read_bytes())
    state = parse((WORK/STATE).read_bytes())
    check(request["identity"] == binding(git("rev-parse", "HEAD"), old)
          and state["catalog_sha"] == sha and state["snapshot"] == digest(previous))
    suggestions = TEMP/"suggestions.json"
    model = parse(suggestions.read_bytes()) if suggestions.exists() and policy["ai"]["enabled"] else {}
    state["cache"] = model.pop("cache", state.get("cache", {}))
    answers = model.pop("suggestions", {})
    model.setdefault("calls", 0)
    model.setdefault("reserved_micros", 0)
    budget = Budget(request["left"], request["deadline"])
    budget.cooldown = state["cooldown"]
    plans = []
    decisions = {d["id"]: d for d in state.pop("decisions", [])}
    for row in request["rows"]:
        decision = decisions[row["id"]]
        try:
            plan = proposal(tool, row, answers.get(row["id"]), old["categories"], policy, budget)
            if not plan:
                decision["reason"] = "manual"
                continue
            plan["aggregate"] = recheck(tool, plan, previous, budget)
            decision["reason"] = "verified"
            plans.append(plan)
        except (ValueError, subprocess.SubprocessError) as exc:
            print("Verification deferred", row["id"], type(exc).__name__)
            decision["reason"] = "verification deferred"
            request["counts"]["incomplete"] = request["counts"].get("incomplete", 0) + 1
            if isinstance(exc, subprocess.SubprocessError):
                break
        finally:
            state["cooldown"] = max(state["cooldown"], budget.cooldown)
            save(WORK/STATE, state, STATE_LIMIT)
    history = state.get("history", {})
    slots = remaining(policy["submission"], history, int(time.time()))
    request["counts"].update(verified=len(plans), submitted=0)
    report = dict(identity=request["identity"], catalog_sha=sha, counts=request["counts"],
                  model=model, remaining=budget.left, cursor=state["cursor"], plans=plans,
                  deadline=budget.deadline, slots=slots, requests=470-budget.left,
                  cooldown=state["cooldown"], decisions=list(decisions.values()))
    save(WORK/REPORT, report, MAX_REPORT)
    save(WORK/STATE, state, STATE_LIMIT)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as f:
        print("## Discovery", file=f)
        print("Revision", old["revision"], "Candidates", len(plans), "Cursor", state["cursor"],
              "Remaining", budget.left, "Cooldown", state["cooldown"], file=f)
        print(encode(request["counts"]), encode(model), file=f)
        print("Slots", slots, file=f)
        for item in decisions.values():
            print("-", item["id"], item["reason"], file=f)
        for plan in plans:
            print("-", plan["id"], plan["name"], plan["definition"], plan["aggregate"]["bytes"], file=f)
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        test = os.environ["GITHUB_WORKFLOW_REF"].endswith("/test-submission.yml@refs/heads/master")
        ready = (bool(plans) and slots >= len(plans) and not policy["submission"]["dry_run"]
                 and bool(policy["submission"]["test_ids"]) == test and not request["counts"].get("incomplete")
                 and budget.cooldown <= time.time() < budget.deadline and budget.left > 40)
        print("ready="+str(ready).lower(), file=f)


if __name__ == "__main__":
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as dest:
        {"scan": scan, "finalize": finalize}[sys.argv[1]](Path(dest), load())
