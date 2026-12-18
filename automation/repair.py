"""Recheck a confirmed failure against live releases before a narrow, reviewed change."""
import base64
import copy
import hashlib
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from candidates import remaining
from discover import known, save, snapshot, TEMP, MAX_REPORT
from discovery_state import Budget, OWNER, ledger, REPAIR_PREFIX, REPAIR_STAMP
from health import (REPAIR, MIN_INTERVAL, artifact, base_request, checker, guard,
                    invoke, trusted, validate_state)
from model import encode
from policy import load, check, parse
from registry import (HEAD, CAT, LOCK, SOURCE, PACKAGE, SHA, acquire, digest, git,
                      remote, run_cli)
from submit import clean, request

PROPOSAL = TEMP / "repair-proposal.json"
TICKET = TEMP / "repair-ticket.json"
POLICY = Path("automation/repair-policy.json")
FIELDS = {"rules", "release_rules"}
HEX = r"[a-f0-9]{64}"


def config():
    cfg = parse(POLICY.read_bytes())
    check(set(cfg) == {"dry_run", "test_ids"} and type(cfg["dry_run"]) is bool
          and type(cfg["test_ids"]) is list and len(cfg["test_ids"]) <= 2
          and all(re.fullmatch(r"[1-9]\d{0,18}", x) for x in cfg["test_ids"]))
    return cfg


def writing(rid):
    cfg = config()
    if cfg["dry_run"] or os.environ.get("REPAIR_WRITE") != "true":
        return False
    if os.environ["GITHUB_EVENT_NAME"] == "schedule":
        return not cfg["test_ids"] and os.environ.get("REPAIR_ACTIVE") == "true"
    return (os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
            and int(os.environ["GITHUB_ACTOR_ID"]) == OWNER
            and rid in cfg["test_ids"] and os.environ.get("TEST_ID") == rid)


def active(rid, fingerprint, history, now, path=None):
    policy = load()
    check(history["complete"] and remaining(policy["submission"], history, now) > 0,
          "history incomplete or no submission slots")
    check(rid in history["known"] and rid not in policy["discovery"]["excluded"])
    check(sum(rec["bot"] for rec in history["records"].values()) < 2, "two-draft sandbox limit")
    for record in history["records"].values():
        if record["open"] and path:
            check(path not in record.get("paths", []) and path not in record.get("previous_paths", []),
                  "open deletion, move or replacement")
        if rid not in record["ids"]:
            continue
        check(not record["open"], "review in progress")
        if record["bot"] and record["branch"] == REPAIR_PREFIX+rid:
            check(record.get("fingerprint") and record["fingerprint"] != fingerprint,
                  "previous decision on this failure")


def confirmed(state, report, now):
    if report.get("truncated"):
        return
    rows = {row["package_id"]: row for row in report["items"]}
    for entry in state["entries"]:
        row = rows.get(entry["package_id"])
        if not row or row["status"] != "abnormal" or entry.get("result") != "abnormal":
            continue
        for t in entry.get("profiles", []):
            if not t.get("confirmed") or t.get("problem") not in ("no_match", "ambiguous", "target_drift"):
                continue
            if (0 < t["target_at"] < t["first_seen_at"] <= t["last_seen_at"]-MIN_INTERVAL
                    and t["last_seen_at"] == entry["last_checked_at"] and 0 <= now-t["last_seen_at"] <= MIN_INTERVAL
                    and any(p["profile_id"] == t["profile_id"] and p.get("confirmed")
                            and p["fingerprint"] == t["fingerprint"] for p in row.get("profiles", []))):
                yield dict(package=entry["package_id"], profile=t["profile_id"], fingerprint=t["fingerprint"])


def evidence(api, base, binding, now, run_id=None):
    if run_id is not None:
        run = api("actions/runs/"+str(int(run_id)))
    else:
        runs = api("actions/workflows/health-check.yml/runs?branch=master&status=completed&per_page=12")
        valid = [r for r in runs["workflow_runs"] if trusted(r, now) and r["conclusion"] != "skipped"]
        if not valid:
            return None
        run = max(valid, key=lambda r: r["run_number"])
    check(trusted(run, now) and run["conclusion"] == "success" and run["head_sha"] == base,
          "health baseline changed or failed")
    state = artifact(api, run, "health-state")
    report = artifact(api, run, "health-report")
    validate_state(state, binding, now)
    for obj in (state, report):
        check(obj["checker_version"] == checker() and obj["source_repo_id"] == SOURCE
              and all(obj[k] == binding[k] for k in ("revision", "snapshot_hash", "catalog_commit")))
    check(state["run_started_at"] == report["run_started_at"] and
          state["run_completed_at"] == report["run_completed_at"] and
          state["global_cooldown_until"] <= now)
    return run["id"], state, list(confirmed(state, report, now))


def location(old, selection):
    package = next(p for p in old["packages"] if p["id"] == selection["package"])
    repo = package["repository"]
    name = repo["owner"]+"/"+repo["name"]
    path = "packages/"+name.lower()+".json"
    check(re.fullmatch(PACKAGE, path) and Path(path).is_file() and not Path(path).is_symlink())
    original = parse(Path(path).read_bytes())
    check(original == package and original["id"] == package["id"] == "github:"+repo["id"] and original["repository"] == repo
          and original["release"]["mode"] == "latest")
    return repo["id"], name, path, original


def rebuild(original, candidate, profile):
    # Copy only the selected fields into the reviewed source, including any explicit empty lists.
    result = copy.deepcopy(original)
    selected = next(p for p in result["profiles"] if p["id"] == profile)
    new = next(p for p in candidate["profiles"] if p["id"] == profile)
    for k in FIELDS:
        if k in new:
            selected[k] = new[k]
        else:
            selected.pop(k, None)
    check(result != original, "no rule difference")
    return result


def build_plan(tmp, tool, binding, previous, state, selection, run, budget, candidate=None):
    old = parse(previous.read_bytes())
    rid, name, path, original = location(old, selection)
    check(rid not in load()["discovery"]["excluded"])
    req = dict(binding, mode="propose" if candidate is None else "verify",
               package_ids=[selection["package"]], profile_id=selection["profile"],
               fingerprint=selection["fingerprint"])
    if candidate is not None:
        req["candidate"] = candidate
    result = invoke(tool, "repair", previous, req, budget, tmp/"result", state)
    if "candidate" not in result:
        print("no change", rid, result["reason"])
        return None
    check(result["package_id"] == selection["package"] and result["snapshot_hash"] == binding["snapshot_hash"]
          and result["track"]["fingerprint"] == selection["fingerprint"] and result["checker_version"] == checker()
          and result["fields"] and set(result["fields"]) <= FIELDS and re.fullmatch(HEX, result["proof"]))
    updated = rebuild(original, result["candidate"], selection["profile"])
    if candidate is not None:
        check(candidate == updated, "non-rule fields changed")
    tree = tmp/"source"
    tree.mkdir()
    shutil.copyfile("catalog.source.json", tree/"catalog.source.json")
    shutil.copytree("packages", tree/"packages", symlinks=True)
    check((tree/path).resolve().is_relative_to(tree.resolve()))
    content = (encode(updated)+"\n").encode()
    check(len(content) <= 256*1024)
    (tree/path).write_bytes(content)
    base = git("rev-parse", "HEAD")
    budget.charge(0)
    _, delta = run_cli(tool, tree, previous, tmp, base, True, None, budget)
    check(delta["definitions"] == [selection["package"]] and not delta["removed"]
          and not delta["source_changed"] and set(delta["displays"]) <= {selection["package"]})
    built = parse((tmp/"catalog.json").read_bytes())
    normalized = next(x for x in built["packages"] if x["id"] == selection["package"])
    check(normalized == result["candidate"], "candidate no longer matches source")
    upstream = budget.get("repos/"+name)
    check(str(upstream["id"]) == rid and upstream["full_name"].lower() == name.lower()
          and upstream["private"] is False)
    license_id = (upstream.get("license") or {}).get("spdx_id") or "NOASSERTION"
    return dict(selection, id=rid, base=base, catalog=binding["catalog_commit"], run=run, tool=digest(LOCK),
                definition=hashlib.sha256(content).hexdigest(), path=path, name=name, content=content.decode(),
                license=license_id, proof=result["proof"], before=result["before"], after=result["after"],
                track=result["track"])


def stamp(plan):
    return {k: plan[k] for k in ("id", "package", "profile", "fingerprint", "run", "base",
                                  "catalog", "tool", "definition", "proof")}


def body(plan):
    track = plan["track"]
    text = ["独立测试源。模拟时钟，附件仅含 README.txt。", f"[{clean(plan['name'])}](https://github.com/{plan['name']})",
            f"仓库 ID {plan['id']}，许可 {clean(plan['license'])}，模板 {clean(plan['profile'])}",
            "最近成功目标 "+clean(track["last_target"])+"，版本 "+clean(track["last_tag"]),
            f"首次和再次确认时间（Unix 秒） {track['first_seen_at']} / {track['last_seen_at']}",
            f"[检查记录](https://github.com/lifei6671/github-downloader-registry-d5-test/actions/runs/{plan['run']})",
            "版本 | 规则 | 目标 | 命中 | 漏选 | 多选", "---|---|---|---|---|---"]
    for old, new in zip(plan["before"], plan["after"], strict=True):
        for title, row in (("旧", old), ("新", new)):
            text.append(" | ".join(clean(v) or "无" for v in
                                   [row["tag"], title, *[", ".join(row[k]) for k in ("target","hits","missing","extra")]]))
    text.extend(["仅验证上述模板及样本，其他平台未覆盖。请复核误选和历史版本分界后再决定是否合并。",
                 "故障指纹 "+plan["fingerprint"], "回放摘要 "+plan["proof"]])
    content = "\n".join(text)
    check(len(content) <= 60000)
    return content


def details(message):
    footer = message.splitlines()[-1]
    check(footer.startswith(REPAIR_STAMP))
    result = parse(footer[len(REPAIR_STAMP):])
    check(re.fullmatch(HEX, result["fingerprint"]) and result["package"] == "github:"+result["id"])
    return result


def recover_branch(plan, budget, history):
    branch = REPAIR_PREFIX+plan["id"]
    sha = remote("refs/heads/"+branch)
    if not sha:
        return None
    check(re.fullmatch(SHA, sha) and not any(pr["branch"] == branch and pr["head"] == sha
          for pr in history["records"].values()), "previously submitted or invalid branch")
    commit = budget.api("commits/"+sha)
    check(commit["sha"] == sha and [p["sha"] for p in commit["parents"]] == [plan["base"]]
          and (commit["author"] or {}).get("id") == int(os.environ["BOT_ID"])
          and details(commit["commit"]["message"]) == stamp(plan)
          and len(commit["files"]) == 1 and commit["files"][0]["filename"] == plan["path"]
          and commit["files"][0]["status"] == "modified", "branch differs")
    b = budget.api("git/blobs/"+commit["files"][0]["sha"])
    check(base64.b64decode(b["content"]) == plan["content"].encode())
    return sha


def reconcile(plan, budget, known_ids, previous):
    now = int(time.time())
    history = ledger(budget.api, known_ids, previous, int(os.environ["BOT_ID"]), now)
    active(plan["id"], plan["fingerprint"], history, now, plan["path"])
    return history


def current(plan):
    check(remote(HEAD) == plan["base"] and remote(CAT) == plan["catalog"]
          and digest(LOCK) == plan["tool"], "source moved")


def review(tmp, prepare):
    guard(REPAIR)
    budget = Budget()
    ticket = parse(PROPOSAL.read_bytes()) if prepare else None
    if ticket:
        budget.left, budget.deadline = ticket["remaining"], ticket["deadline"]
    base = git("rev-parse", "HEAD")
    commit, previous, old = snapshot(tmp)
    binding = base_request(commit, previous, old)
    verified = evidence(budget.api, base, binding, int(time.time()))
    if not verified:
        check(not prepare)
        print("No completed health check")
        return
    run, state, choices = verified
    selected = os.environ.get("TEST_ID")
    if selected:
        choices = [item for item in choices if item["package"] == "github:"+selected]
    print("Health run", run, "confirmed failures", len(choices))
    if not choices:
        check(not prepare, "no confirmed failure")
        return
    check(int(os.environ["BOT_ID"]) > 0)
    history = ledger(budget.api, known(old), {}, int(os.environ["BOT_ID"]), int(time.time()))
    eligible = []
    for item in choices:
        rid = item["package"].removeprefix("github:")
        try:
            _, _, path, _ = location(old, item)
            active(rid, item["fingerprint"], history, int(time.time()), path)
            eligible.append(item)
        except ValueError as exc:
            print("suppressed", rid, str(exc))
    if not eligible:
        check(not prepare)
        return
    choice = eligible[0]
    if prepare:
        check(ticket["run"] == run and writing(ticket["id"]) and
              all(ticket[k] == v for k, v in choice.items()), "review changed")
    budget.charge(2)
    tool = acquire(tmp, parse(LOCK.read_bytes()))
    plan = build_plan(tmp, tool, binding, previous, state, choice, run, budget,
                      parse(ticket["content"]) if ticket else None)
    if not plan:
        check(not prepare, "evidence changed")
        return
    current(plan)
    content = body(plan)
    check(budget.left >= 25 and budget.cooldown <= time.time())
    plan.update(remaining=budget.left, deadline=budget.deadline)
    if prepare:
        check(stamp(ticket) == stamp(plan) and writing(plan["id"]))
        recover_branch(plan, budget, history)
        save(TICKET, dict(plan, remaining=budget.left, history=history))
    else:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as stream:
            stream.write(content)
        save(PROPOSAL, plan, MAX_REPORT)
        if writing(plan["id"]):
            with open(os.environ["GITHUB_OUTPUT"],"a", encoding="utf8") as output:
                print("ready=true", file=output)


def submit():
    guard(REPAIR)
    plan = parse(TICKET.read_bytes())
    rid = plan["id"]
    check(writing(rid) and re.fullmatch(r"[1-9]\d{0,18}", rid) and re.fullmatch(PACKAGE, plan["path"])
          and hashlib.sha256(plan["content"].encode()).hexdigest() == plan["definition"])
    budget = Budget(plan["remaining"], plan["deadline"])
    current(plan)
    history = reconcile(plan, budget, plan["history"]["known"], plan["history"])
    branch = REPAIR_PREFIX+rid
    existing = recover_branch(plan, budget, history)
    title = "修复规则 "+plan["name"]
    content = body(plan)
    token = os.environ["APP_TOKEN"]
    if not existing:
        parent = budget.api("git/commits/"+plan["base"])["tree"]["sha"]
        tree = request("git/trees", dict(base_tree=parent, tree=[dict(path=plan["path"],
                       mode="100644", type="blob", content=plan["content"])]), token, budget)
        message = title+"\n\n"+REPAIR_STAMP+encode(stamp(plan))
        commit = request("git/commits", dict(message=message, tree=tree["sha"], parents=[plan["base"]]),
                         token, budget)
        current(plan)
        request("git/refs", dict(ref="refs/heads/"+branch, sha=commit["sha"]), token, budget)
        existing = commit["sha"]
    history = reconcile(plan, budget, history["known"], history)
    check(recover_branch(plan, budget, history) == existing, "head changed")
    check(not budget.api(f"pulls?state=open&base=master&head=lifei6671:{branch}"))
    current(plan)
    created = request("pulls", dict(base="master", head=branch, title=title, body=content, draft=True),
                      token, budget)
    check(created["user"]["id"] == int(os.environ["BOT_ID"]) and created["head"]["sha"] == existing)
    print("Submitted", created["number"], existing)


def validate_repair(pr, package, base, head, tree, tool, bot_id):
    rid = package.removeprefix("github:")
    check(bot_id and pr["user"]["type"] == "Bot" and pr["user"]["id"] == bot_id
          and pr["head"]["repo"]["id"] == int(SOURCE) and pr["head"]["ref"] == REPAIR_PREFIX+rid
          and git("show", "-s", "--format=%P", head) == base, "untrusted repair")
    ticket = details(git("show", "-s", "--format=%B", head))
    path = git("diff", "--name-only", base, head)
    check(re.fullmatch(PACKAGE, path) and Path(path).is_file() and ticket["base"] == base
          and ticket["package"] == package and digest(tree/path) == ticket["definition"])
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        budget = Budget()
        sha, previous, old = snapshot(tmp)
        binding = base_request(sha, previous, old)
        verified = evidence(budget.api, base, binding, int(time.time()), ticket["run"])
        run, state, choices = verified
        choice = {key: ticket[key] for key in ("package","profile","fingerprint")}
        check(choice in choices and ticket["catalog"] == sha)
        plan = build_plan(tmp, tool, binding, previous, state, choice, run, budget, parse((tree/path).read_bytes()))
        check(plan and stamp(plan) == ticket and path == plan["path"], "independent repair replay failed")
        current(plan)


if __name__ == "__main__":
    if sys.argv[1] == "submit":
        submit()
    else:
        check(sys.argv[1] in ("review","prepare"))
        with tempfile.TemporaryDirectory() as directory:
            review(Path(directory), sys.argv[1] == "prepare")
