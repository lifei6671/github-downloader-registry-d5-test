"""Bounded topic rotation. Never write to the maintained tree."""
from datetime import datetime, timezone
import re

from policy import check

ORDERS = ("stars", "created", "updated")
PAGES = 2
LIMIT = 100
DAY = 86400
REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
QUEUE_LIMIT = 1500


def day(ts):
    return datetime.fromtimestamp(ts, timezone.utc).date().isoformat()


def query(config, cursor, now):
    topics = config["topics"]
    turn, slot = divmod(cursor, len(topics))
    order = ORDERS[turn % len(ORDERS)]
    item = dict(version=1, mode="search", topic=topics[slot], order=order,
                page=1 + turn // len(ORDERS) % PAGES)
    if order == "created":
        item["since"] = day(now - config["new_repo_days"] * DAY)
    return item


def category(config, topics):
    options = {config["categories"][key] for key in topics if key in config["categories"]}
    return next(iter(options)) if len(options) == 1 else None


def prioritize(config, candidate):
    topics = candidate.get("topics", [])
    return (bool(category(config, topics)), candidate.get("matched", False),
            candidate.get("complete", False), candidate.get("updated", ""),
            candidate.get("stars", 0) >= config["star_reference"], -int(candidate["id"]))


def rotate(config, state, search, blocked, counts, now):
    queue = {x["id"]: x for x in state.get("queue", []) if x["id"] not in blocked}
    state["evaluated"] = {k: due for k, due in state.get("evaluated", {}).items() if due > now}
    cursor = state.get("cursor", 0)
    visited = {}
    for _ in range(min(config["max_search_pages_per_run"], len(config["topics"]) * PAGES)):
        if len(queue) + LIMIT > QUEUE_LIMIT:
            break
        request = query(config, cursor, now)
        topic = request["topic"]
        if visited.get(topic, 0) >= PAGES:
            break
        report = search(request)
        if report.get("partial"):
            counts["incomplete_pages"] += 1
            break
        visited[topic] = visited.get(topic, 0) + 1
        for x in report.get("search", []):
            counts["searched"] += 1
            key = x["id"]
            check(key.isdecimal() and REPO_NAME.fullmatch(x["name"]))
            if key in blocked or key in config["excluded"]:
                counts["excluded"] += 1
            elif key in queue or key in state["evaluated"]:
                counts["duplicate"] += 1
            elif x.get("license") not in config["licenses"]:
                counts["license"] += 1
            else:
                queue[key] = x
        cursor = (cursor + 1) % (PAGES * len(ORDERS) * len(config["topics"]))
        state["cursor"] = cursor
        if report.get("cooldown"):
            break
    state["queue"] = sorted(queue.values(), key=lambda x: prioritize(config, x), reverse=True)
    due = (x for x in state["queue"] if x.get("due", 0) <= now)
    return list(due)[:config["max_candidates_per_run"]]


def eligible(policy, rid, now, history):
    cfg = policy["discovery"]
    if rid in cfg["excluded"]:
        return "excluded"
    if rid in history["known"]:
        return "already registered"
    for pr in history["records"].values():
        if rid not in pr["ids"]:
            continue
        if pr["open"]:
            return "open"
        if pr["merged"]:
            return "merged or removed"
        if pr["rejected"]:
            return "rejected"
        if now < pr["closed"] + policy["submission"]["retry_after_days"] * DAY:
            return "cooldown"
    return "eligible"


def remaining(cfg, history, now):
    if not history.get("complete"):
        return 0
    bot = [p for p in history["records"].values() if p["bot"]]
    opened = sum(p["open"] for p in bot)
    created = sum(day(p["created"]) == day(now) for p in bot)
    return max(0, min(cfg["max_open_bot_prs"] - opened, cfg["max_new_prs_per_utc_day"] - created))


def enforce_active(policy, rid, history, now):
    check(history["complete"] and eligible(policy, rid, now, history) == "eligible",
          "candidate no longer eligible")
    check(remaining(policy["submission"], history, now) > 0, "no submission slots")
