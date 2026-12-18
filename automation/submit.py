"""Review and create a single new package. No force updates or branch deletion."""
import base64
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from candidates import enforce_active
from discover import WORK, binding, guard, known, recheck, snapshot, save, TEMP, MAX_REPORT, POLICY
from discovery_state import Budget, ledger, REPORT, PREFIX, STATE, MAX_AGE, epoch, unpack, OWNER
from model import encode
from policy import check, load, parse
from registry import REPO, LOCK, HEAD, CAT, SHA, PACKAGE, SOURCE, acquire, command, git, remote, digest

TICKET = TEMP / "proposal.json"
STAMP = "Discovery-v1 "
BOT = re.compile(r"bot/discover/([1-9][0-9]{0,18})")


def scope(policy, rid):
    cfg = policy["submission"]
    event = os.environ.get("GITHUB_EVENT_NAME")
    test_run = (event == "workflow_dispatch" and cfg["test_ids"] and
                os.environ.get("GITHUB_ACTOR_ID") == "3665700" and
                os.environ.get("GITHUB_WORKFLOW_REF") == REPO+"/.github/workflows/test-submission.yml@refs/heads/master")
    check(not cfg["dry_run"] and os.environ.get("DISCOVERY_WRITE") == "true" and
          (test_run or event == "schedule" and not cfg["test_ids"]) and
          int(os.environ.get("BOT_ID") or 0) > 0, "submission disabled")
    if cfg["test_ids"]:
        check(rid in cfg["test_ids"] and rid == os.environ.get("TEST_ID"), "outside selected test")
    else:
        check(not os.environ.get("TEST_ID"), "unexpected test id")


def validate_bot(pr, package, base, head, tree, tool, bot_id):
    from candidates import category
    from discover import cli
    check(bot_id and pr["user"]["type"] == "Bot" and pr["user"]["id"] == bot_id
          and pr["head"]["repo"]["id"] == int(SOURCE) and pr["head"]["ref"] == PREFIX+package.removeprefix("github:")
          and git("show", "-s", "--format=%P", head) == base, "untrusted bot submission")
    msg = git("show", "-s", "--format=%B", head).splitlines()[-1]
    check(msg.startswith(STAMP), "missing review evidence")
    evidence = parse(msg[len(STAMP):])
    verify_report(Budget().api, evidence, base)
    path = git("diff", "--name-only", base, head)
    check(re.fullmatch(PACKAGE, path))
    proposal = parse((tree/path).read_bytes())
    rid = proposal["repository"]["id"]
    check(not Path(path).exists() and evidence["id"] == rid and
          digest(tree/path) == evidence["definition"] and evidence["origin"] in ("model", "upstream"),
          "bot may only add a new definition")
    request = dict(version=1, mode="verify", repositories=[path[len("packages/"):-len(".json")]],
                   candidate=proposal, category_id=proposal["category_id"])
    policy = load()
    if evidence["origin"] == "model":
        check(policy["ai"]["enabled"], "model disabled")
        request["description"] = proposal["description"]
    result = cli(tool, request, Budget())
    check(result["status"] == "ready" and result["evidence"] == evidence["evidence"]
          and result["definition"] == evidence["definition"], "official evidence changed")
    cfg = policy["discovery"]
    sample = result["sample"]
    topics = sample.get("topics", [])
    mapped = category(cfg, topics)
    check(rid not in cfg["excluded"] and sample["license"] in cfg["licenses"] and
          (mapped == proposal["category_id"] or not any(t in cfg["categories"] for t in topics)
           and evidence["origin"] == "model"), "policy changed")


def prepare(tmp):
    guard()
    policy = load()
    report = parse((WORK/REPORT).read_bytes())
    sha, previous, old = snapshot(tmp)
    identity = binding(git("rev-parse", "HEAD"), old)
    check(report["identity"] == identity and report["catalog_sha"] == sha)
    check(0 < len(report["plans"]) <= policy["submission"]["max_new_prs_per_utc_day"])
    tool = acquire(tmp, parse(LOCK.read_bytes()))
    state = parse((WORK/STATE).read_bytes())
    check(all(state.get(k) == v for k, v in identity.items()) and state["catalog_sha"] == sha
          and state["history"]["complete"] and not report["counts"].get("incomplete"))
    budget = Budget(report["remaining"], report["deadline"])
    budget.cooldown = state["cooldown"]
    now = int(time.time())
    history = ledger(budget.api, known(old), state["history"], int(os.environ["BOT_ID"]), now)
    for plan in report["plans"]:
        rid = plan["id"]
        scope(policy, rid)
        enforce_active(policy, rid, history, now)
        recheck(tool, plan, previous, budget)
        body(plan)
        previous_head = find_branch(budget.api, identity["base"], PREFIX+rid, plan)
        check(not previous_head or not any(p["head"] == previous_head for p in history["records"].values()),
              "old branch retained")
    check(remote(HEAD) == identity["base"] and remote(CAT) == sha)
    check(budget.left >= 15 * len(report["plans"]) and time.time() < budget.deadline)
    report["remaining"] = budget.left
    report["history"] = history
    save(TICKET, report)


def clean(value):
    text = " ".join(value.split()).replace("@", "＠").replace("<", "＜").replace(">", "＞")
    return re.sub(r"([\\*#`\[\]()!_|~])", r"\\\1", text.replace("://", "：//"))


def body(plan):
    s, p = plan["sample"], parse(plan["package"])
    lines = [f"[{clean(plan['name'])}](https://github.com/{plan['name']})",
             f"仓库 ID {plan['id']}，许可 {clean(s['license'])}",
             "原简介 " + clean(s.get("description", "")),
             "建议 " + clean(p.get("description", "")),
             "分类 " + clean(p["category_id"]) + " / " + plan["category_source"],
             "中文待补" if plan["origin"] == "upstream" else "模型建议，需核对原文",
             "## 附件验证", "模板 | 组 | 版本 | 目标 | 实际命中 | 漏选 | 多选", "---|---|---|---|---|---|---"]
    for row in plan["reviews"]:
        lines.append(" | ".join(clean(x) or "无" for x in [row["id"], row.get("group") or "未入选", row["tag"],
                     *[", ".join(row.get(k) or []) for k in ("target", "hits", "missing", "extra")]]))
    lines += ["", "未覆盖或排除 " + clean(", ".join(plan.get("uncovered", [])))[:1500],
              "请核对产品归属、平台、许可和模板。历史命中不能保证后续版本或软件安全。",
              "样本摘要 " + plan["evidence"]]
    text = "\n".join(lines)
    check(len(text) <= 60000)
    return text


def attestation(plan):
    return {k: plan[k] for k in ("id", "definition", "evidence", "origin")}


def stamp(plan):
    return STAMP + encode(dict(attestation(plan), run=int(os.environ["GITHUB_RUN_ID"])))


def trusted_run(read, evidence, base):
    run = read("actions/runs/"+str(int(evidence["run"])))
    check(run["head_repository"]["id"] == int(SOURCE) and run["head_branch"] == "master"
          and run["head_sha"] == base and run["run_attempt"] == 1
          and (run["event"] != "workflow_dispatch" or run["actor"]["id"] == OWNER)
          and (run["path"], run["event"]) in (
              (".github/workflows/discover.yml", "schedule"),
              (".github/workflows/test-submission.yml", "workflow_dispatch"))
          and 0 <= time.time()-epoch(run["created_at"]) <= MAX_AGE, "expired or unrelated evidence")


def verify_report(read, evidence, base):
    trusted_run(read, evidence, base)
    rid = int(evidence["run"])
    items = read(f"actions/runs/{rid}/artifacts?name=discovery-report")["artifacts"]
    check(len(items) == 1)
    item = items[0]
    check(item["name"] == "discovery-report" and not item["expired"] and
          item["workflow_run"]["id"] == rid and item["size_in_bytes"] <= MAX_REPORT+65536)
    report = unpack(read(f"actions/artifacts/{item['id']}/zip", raw=True), REPORT, MAX_REPORT)
    identity = report["identity"]
    check(identity["repo"] == SOURCE and identity["run"] == rid and identity["attempt"] == 1
          and identity["base"] == base and identity["policy"] == digest(POLICY)
          and identity["tool"] == digest(LOCK) and not report["counts"].get("incomplete")
          and [attestation(p) for p in report["plans"] if p["id"] == evidence["id"]] == [attestation(evidence)],
          "missing attested candidate")


def request(path, data, token, budget):
    budget.charge()
    env = dict(os.environ, GH_TOKEN=token)
    env.pop("APP_TOKEN", None)
    return parse(command("gh", "api", "--method", "POST", f"repos/{REPO}/{path}",
                         "--input", "-", data=encode(data).encode(), env=env, timeout=30))


def find_branch(api, base, branch, plan):
    # Ask for one exact ref. The REST prefix listing has a long polling interval.
    check(BOT.fullmatch(branch))
    sha = remote("refs/heads/"+branch)
    if not sha:
        return None
    check(re.fullmatch(SHA, sha))
    commit = api("commits/"+sha)
    line = commit["commit"]["message"].splitlines()[-1]
    check(line.startswith(STAMP), "unrecognized submission")
    evidence = parse(line[len(STAMP):])
    verify_report(api, evidence, base)
    check([p["sha"] for p in commit["parents"]] == [base] and
          attestation(evidence) == attestation(plan) and
          (commit["author"] or {}).get("id") == int(os.environ["BOT_ID"]) and
          len(commit["files"]) == 1 and commit["files"][0]["filename"] == plan["path"] and
          commit["files"][0]["status"] == "added", "existing branch conflict")
    b = api("git/blobs/"+commit["files"][0]["sha"])
    check(base64.b64decode(b["content"]) == plan["package"].encode(), "branch differs")
    return sha


def send(plan, base, catalog_sha, budget, history, token):
    api = budget.api
    rid = plan["id"]
    branch = PREFIX+rid
    check(BOT.fullmatch(branch) and re.fullmatch(PACKAGE, plan["path"]))
    check(hashlib.sha256(plan["package"].encode()).hexdigest() == plan["definition"])
    title = "收录 " + plan["name"]
    content = body(plan)
    existing = find_branch(api, base, branch, plan)
    if existing:
        check(not any(p["branch"] == branch and p["head"] == existing for p in history["records"].values()),
              "old submission branch retained")
    else:
        parent = api("git/commits/"+base)["tree"]["sha"]
        tree = request("git/trees", dict(base_tree=parent, tree=[dict(path=plan["path"],
                       mode="100644", type="blob", content=plan["package"])]), token, budget)
        commit = request("git/commits", dict(message=title+"\n\n"+stamp(plan),
                         tree=tree["sha"], parents=[base]), token, budget)
        check(remote(HEAD) == base and remote(CAT) == catalog_sha)
        request("git/refs", dict(ref="refs/heads/"+branch, sha=commit["sha"]), token, budget)
        existing = commit["sha"]
    now = int(time.time())
    current = ledger(api, history["known"], history, int(os.environ["BOT_ID"]), now)
    enforce_active(load(), rid, current, now)
    check(find_branch(api, base, branch, plan) == existing, "head changed")
    check(not api(f"pulls?state=open&base=master&head=lifei6671:{branch}"), "PR already exists")
    check(remote(HEAD) == base and remote(CAT) == catalog_sha)
    created = request("pulls", dict(base="master", head=branch, title=title, body=content, draft=True), token, budget)
    check(created["user"]["id"] == int(os.environ["BOT_ID"]) and created["head"]["sha"] == existing)
    print("Submitted", created["number"], created["head"]["sha"])


def submit():
    guard()
    ticket = parse(TICKET.read_bytes())
    base = git("rev-parse", "HEAD")
    policy = load()
    check(ticket["identity"] == binding(base, parse(Path("catalog.source.json").read_bytes())))
    budget = Budget(ticket["remaining"], ticket["deadline"])
    for plan in ticket["plans"]:
        scope(policy, plan["id"])
        now = int(time.time())
        history = ledger(budget.api, ticket["history"]["known"], ticket["history"],
                         int(os.environ["BOT_ID"]), now)
        enforce_active(policy, plan["id"], history, now)
        send(plan, base, ticket["catalog_sha"], budget, history, os.environ["APP_TOKEN"])


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        with tempfile.TemporaryDirectory() as root:
            prepare(Path(root))
    elif sys.argv[1] == "submit":
        submit()
