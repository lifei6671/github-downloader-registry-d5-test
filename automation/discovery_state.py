"""Recover only published checkpoints and rebuild PR decisions from GitHub."""
import base64
import io
import re
import subprocess
import time
import zipfile
from datetime import datetime

from candidates import DAY
from policy import parse, check
from registry import REPO, SOURCE, STATE_LIMIT, PACKAGE, SHA, command

WORKFLOW = ".github/workflows/discover.yml"
TEST_WORKFLOW = ".github/workflows/test-submission.yml"
STATE = "discovery-state.json"
REPORT = "discovery-report.json"
MAX_AGE = 14 * DAY
PREFIX = "bot/discover/"
REPAIR_PREFIX = "bot/repair/"
REPAIR_STAMP = "Repair-v1 "
OWNER = 3665700
PAGE_SIZE = 100
WINDOW = 12
RECORD_VERSION = 1


def epoch(iso):
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


class Budget:
    def __init__(self, remaining=470, deadline=None):
        self.deadline = deadline or int(time.time()) + 900
        self.left = remaining
        self.started = time.monotonic()
        self.last = 0
        self.cooldown = 0

    def charge(self, requests=1):
        check(self.left >= requests and time.monotonic() - self.started < 780 and
              self.cooldown <= time.time() < self.deadline, "discovery budget reached")
        self.left -= requests
        time.sleep(max(0, self.last + 1 - time.monotonic()))
        self.last = time.monotonic()

    def api(self, path, raw=False):
        return self.get(f"repos/{REPO}/{path}", raw)

    def get(self, path, raw=False):
        self.charge()
        if raw:
            return command("gh", "api", path, timeout=30)
        result = subprocess.run(["gh", "api", "-i", path], capture_output=True, timeout=30)
        headers, _, body = result.stdout.replace(b"\r\n", b"\n").partition(b"\n\n")
        values = {}
        for line in headers.decode(errors="replace").splitlines():
            key, _, value = line.partition(":")
            if value.strip().isdecimal():
                values[key.lower()] = int(value)
        now = int(time.time())
        if "x-poll-interval" in values:
            self.cooldown = max(self.cooldown, now+values["x-poll-interval"])
        if values.get("x-ratelimit-remaining", 1)*5 <= values.get("x-ratelimit-limit", 0):
            self.cooldown = max(self.cooldown, values.get("x-ratelimit-reset", now+60))
        if result.returncode or "retry-after" in values:
            self.cooldown = max(self.cooldown, now+values.get("retry-after", 60))
        check(not result.returncode, "incomplete GitHub response")
        return parse(body)


def unpack(data, name, limit):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        check(z.namelist() == [name] and z.getinfo(name).file_size <= limit)
        with z.open(name) as f:
            body = f.read(limit + 1)
            check(len(body) <= limit)
            return parse(body)


def checkpoint(data, now, run, catalog_id):
    obj = unpack(data, STATE, STATE_LIMIT)
    check(obj["version"] == RECORD_VERSION and obj["repo"] == SOURCE and
          obj["catalog"] == catalog_id and obj["run"] == run["id"] and
          obj["base"] == run["head_sha"] and obj["attempt"] == run["run_attempt"] == 1 and
          0 <= now - obj["timestamp"] <= MAX_AGE and 0 <= obj["cooldown"] <= now+MAX_AGE)
    return obj


def restore(api, identity, now, current, include_test=False):
    result = dict(identity, queue=[], cursor=0, cooldown=0)
    runs = []
    workflows = [WORKFLOW, TEST_WORKFLOW] if include_test else [WORKFLOW]
    for path in workflows:
        name = path.split("/")[-1]
        page = api(f"actions/workflows/{name}/runs?branch=master&status=completed&per_page={WINDOW}")
        for run in page["workflow_runs"]:
            if run["path"] != path:
                continue
            if path == WORKFLOW and run["run_number"] >= current:
                continue
            if path == TEST_WORKFLOW and run["event"] != "workflow_dispatch":
                continue
            runs.append(run)
    for run in sorted(runs, key=lambda r: (r["created_at"], r["id"]), reverse=True):
        if not (run["run_attempt"] == 1 and run["conclusion"] in ("success", "failure") and
                (run["head_repository"] or {}).get("id") == int(SOURCE) and
                run["head_branch"] == "master" and run["status"] == "completed" and
                run["event"] in ("workflow_dispatch", "schedule") and
                0 <= now-epoch(run["created_at"]) <= MAX_AGE):
            continue
        items = api(f"actions/runs/{run['id']}/artifacts?name=discovery-state")["artifacts"]
        if len(items) != 1:
            continue
        a = items[0]
        if (a["expired"] or a["name"] != "discovery-state" or a["size_in_bytes"] > STATE_LIMIT+65536
                or a["workflow_run"]["id"] != run["id"]):
            continue
        data = api(f"actions/artifacts/{a['id']}/zip", raw=True)
        try:
            obj = checkpoint(data, now, run, identity["catalog"])
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile):
            continue
        result["cooldown"] = max(obj["cooldown"], result["cooldown"])
        if run["path"] == WORKFLOW and run["conclusion"] == "success" and obj["policy"] == identity["policy"] and obj["tool"] == identity["tool"]:
            for k in ("queue", "cursor", "history", "last_success", "cache", "evaluated"):
                if k in obj:
                    result[k] = obj[k]
            break
    return result


def record(api, pr, bot_id):
    number = pr["number"]
    base, head = pr["base"], pr["head"]
    check(base["repo"]["id"] == int(SOURCE) and base["ref"] == "master")
    bot = bool(bot_id and pr["user"]["id"] == bot_id and pr["user"]["type"] == "Bot")
    branch = head["ref"]
    files = []
    for page in range(1, 31):
        rows = api(f"pulls/{number}/files?per_page=100&page={page}")
        files.extend(rows)
        if len(rows) < PAGE_SIZE:
            break
    check(len(files) == pr["changed_files"] and re.fullmatch(SHA, head["sha"]), "PR diff incomplete")
    ids, invalid = [], []
    for f in files:
        if f["status"] == "removed" or not re.fullmatch(PACKAGE, f["filename"]):
            continue
        if pr["merged_at"] and not bot and len(files) > 1:
            # Current definitions and the reviewed withdrawal list cover merged maintenance trees.
            continue
        blob = api("git/blobs/" + f["sha"])
        check(blob["encoding"] == "base64" and blob["size"] <= 256*1024)
        data = base64.b64decode(blob["content"])
        check(blob["sha"] == f["sha"] and len(data) == blob["size"])
        try:
            rid = parse(data)["repository"]["id"]
            check(re.fullmatch(r"[1-9][0-9]{0,18}", rid))
            ids.append(rid)
        except (KeyError, TypeError, ValueError):
            check(not bot and pr["state"] == "closed" and not pr["merged_at"], "unresolved submission")
            invalid.append(f["filename"])
    if bot:
        check(head["repo"]["id"] == int(SOURCE) and len(ids) == len(files) == 1 and
              branch in (PREFIX+ids[0], REPAIR_PREFIX+ids[0]), "unexpected bot diff")
    fingerprint = ""
    if bot and branch.startswith(REPAIR_PREFIX):
        commit = api("commits/"+head["sha"])
        footer = commit["commit"]["message"].splitlines()[-1]
        check(commit["sha"] == head["sha"] and (commit["author"] or {}).get("id") == bot_id
              and footer.startswith(REPAIR_STAMP), "unverified repair decision")
        proof = parse(footer[len(REPAIR_STAMP):])
        fingerprint = proof["fingerprint"]
        check(proof["id"] == ids[0] and re.fullmatch(r"[a-f0-9]{64}", fingerprint))
    rejected = False
    if any(label["name"] == "rejected" for label in pr["labels"]):
        events = api(f"issues/{number}/events?per_page=100")
        check(len(events) < PAGE_SIZE, "label history incomplete")
        rejected = any(e["event"] == "labeled" and e["label"]["name"] == "rejected"
                       and e["actor"]["id"] == OWNER for e in events)
        check(rejected, "unconfirmed maintainer decision")
    return dict(fingerprint=fingerprint, ids=ids, invalid=invalid, number=number, bot=bot, author=pr["user"]["id"], branch=branch, base=base["sha"],
                head=head["sha"], paths=[x["filename"] for x in files],
                previous_paths=[x["previous_filename"] for x in files if "previous_filename" in x],
                blobs=[x["sha"] for x in files], created=epoch(pr["created_at"]),
                closed=epoch(pr["closed_at"]) if pr["closed_at"] else 0,
                open=pr["state"] == "open", merged=bool(pr["merged_at"]),
                rejected=rejected, updated=pr["updated_at"])


def ledger(api, known, previous, bot_id, now):
    if previous.get("bot_id") != bot_id:
        previous.clear()
    records = previous.setdefault("records", {})
    cutoff = min(previous.get("sync", 0), now-now % DAY)-1
    previous.update(bot_id=bot_id, complete=False, known=sorted(known))
    seen = set()
    for page in range(1, 31):
        rows = api(f"pulls?state=all&base=master&sort=updated&direction=desc&per_page=100&page={page}")
        for item in rows:
            key = str(item["number"])
            check(key not in seen, "unstable PR pagination")
            seen.add(key)
            if (key in records and records[key]["updated"] == item["updated_at"] and
                    records[key]["head"] == item["head"]["sha"] and not records[key]["open"] and
                    epoch(item["created_at"]) < now-now % DAY):
                continue
            pr = api("pulls/"+key)
            check(pr["updated_at"] == item["updated_at"] and pr["head"]["sha"] == item["head"]["sha"])
            records[key] = record(api, pr, bot_id)
        if len(rows) < PAGE_SIZE or epoch(rows[-1]["updated_at"]) < cutoff:
            break
    else:
        raise ValueError("incomplete review history")
    for key, item in records.items():
        if item["open"] and key not in seen:
            records[key] = record(api, api("pulls/"+key), bot_id)
    previous.update(complete=True, sync=now)
    return previous
