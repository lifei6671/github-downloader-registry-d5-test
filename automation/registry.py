"""Trusted workflow glue. Only the pinned CLI reads and resolves definitions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

MAIN = "lifei6671/github-downloader"
REPO = MAIN + "-registry-d5-test"
SOURCE = "1501858042"
LOCK = Path("automation/tool-version.json")
HEAD = "refs/heads/master"
CAT = "refs/heads/catalog"
SHA = r"[0-9a-f]{40}(?:[0-9a-f]{24})?"
PACKAGE = r"packages/[a-z0-9][a-z0-9-]*/[a-z0-9_.-]+\.json"
LIMIT = 8 << 20
STATE_LIMIT = 5 << 20
PLATFORM = "linux-amd64"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args, data=None, timeout=90, env=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True,
                          timeout=timeout, env=env).stdout


def git(*args, **kw):
    return command("git", *args, **kw).decode().strip()


def api(path):
    return json.loads(command("gh", "api", "repos/" + REPO + "/" + path))


def remote(ref):
    rows = git("ls-remote", "--refs", "origin", ref).splitlines()
    if not rows:
        return ""
    sha, name = rows[0].split()
    require(len(rows) == 1 and name == ref and re.fullmatch(SHA, sha), "ambiguous ref")
    return sha


def fetch(ref, expected, depth=1):
    require(re.fullmatch(SHA, expected), "invalid commit")
    git("fetch", "--no-tags", f"--depth={depth}", "--no-recurse-submodules", "origin", ref)
    require(git("rev-parse", "FETCH_HEAD^{commit}") == expected, "ref moved")


def verify_lock(lock):
    version = lock["version"]
    require(lock["repository"] == MAIN and lock["source"] == "release" and
            re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}", version) and
            lock["tag"] == "v" + version and re.fullmatch(SHA, lock["commit"]) and
            lock["schema_version"] == lock["match_version"] == 1, "invalid lock")
    platforms = {PLATFORM, "windows-amd64", "darwin-universal"}
    require(set(lock["artifacts"]) == platforms, "incomplete tool matrix")
    for platform, artifact in lock["artifacts"].items():
        name = f"github-downloader-registry-{version}-{platform}"
        if platform.startswith("windows-"):
            name += ".exe"
        require(artifact["name"] == name and re.fullmatch("[a-f0-9]{64}", artifact["sha256"]),
                "invalid attachment")


def acquire(directory, lock):
    verify_lock(lock)
    asset = lock["artifacts"][PLATFORM]
    tool = directory / asset["name"]
    if not tool.exists():
        command("gh", "run", "download", "50273033725", "--repo", REPO,
                "--name", "fixture-cli", "--dir", directory)
        (directory / "fixture").rename(tool)
    require(not tool.is_symlink() and digest(tool) == asset["sha256"], "tool SHA-256 mismatch")
    tool.chmod(0o700)
    version = json.loads(command(tool, "version"))
    require(version["platform"] == PLATFORM and all(version[k] == lock[k] for k in
            ("version", "commit", "schema_version", "match_version")), "incompatible binary")
    print(json.dumps(version), asset["sha256"], flush=True)
    return tool


def blob(rev, name, maximum):
    obj = f"{rev}:{name}"
    require(git("ls-tree", rev, "--", name).startswith("100644 blob "), "expected regular file")
    require(int(git("cat-file", "-s", obj)) <= maximum, "oversized blob")
    return command("git", "cat-file", "blob", obj)


def candidate(path, base, head):
    # Local tree diff covers every path, independent of REST pagination.
    changed = command("git", "diff-tree", "--no-commit-id", "-r", "--no-renames",
                      "--name-only", "-z", base, head).split(b"\0")
    require(len(changed) == 2 and not changed[-1], "expected exactly one changed file")
    name = changed[0].decode("ascii")
    require(re.fullmatch(PACKAGE, name), "only one package definition may change")
    content = blob(head, name, 256 << 10)
    path.mkdir()
    shutil.copyfile("catalog.source.json", path / "catalog.source.json")
    shutil.copytree("packages", path / "packages", symlinks=True)
    target = path / name
    require(target.resolve().is_relative_to(path.resolve()) and not target.is_symlink(), "invalid path")
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(content)
    print("checking", name, base, head)
    return json.loads(content)["id"]


def current_pr(pr):
    live = api(f"pulls/{int(pr['number'])}")
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    require(live["state"] == "open" and live["head"]["sha"] == head and
            live["base"]["sha"] == base and live["base"]["ref"] == "master" and
            live["changed_files"] == 1 and remote(HEAD) == base, "outdated or incomplete PR")
    return base, head


def run_cli(tool, tree, previous, directory, source, checking, state, budget=None):
    env = os.environ.copy()
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    rows, output = directory / "rows.json", directory / "catalog.json"
    env.update(REGISTRY_SOURCE_ID=SOURCE, REGISTRY_COMMIT=source,
               REGISTRY_UPDATED_AT=now, REGISTRY_NEXT_STATE=str(directory / "state.json"))
    if state:
        env["REGISTRY_STATE"] = str(state)

    def cli(*args):
        data = json.loads(command(tool, *args, timeout=800, env=env))
        print(args[0], json.dumps(data, ensure_ascii=True), flush=True)
        return data

    cli("validate", tree)
    if previous != "--init":
        cli("validate", previous)
    try:
        summary = cli("resolve", tree, previous, "--changes" if checking else "--rotate", rows)
    finally:
        state_file = directory / "state.json"
        if budget and state_file.is_file():
            progress = json.loads(state_file.read_bytes())
            budget.cooldown = max(budget.cooldown, progress.get("cooldown", 0))
            budget.last = time.monotonic()
    if budget:
        budget.left -= summary["requests"]
        require(budget.left >= 0, "request budget exhausted")
    require(summary["source_commit"] == source, "resolution commit mismatch")
    if checking:
        require(not summary["identity_changed"] and not summary["retry"], "upstream not confirmed")
    if previous == "--init":
        require(not summary["identity_changed"] and not summary["retry"], "incomplete initialization")
    report = cli("build", tree, previous, rows, now, output)
    require(report["sha256"] == digest(output), "candidate checksum mismatch")
    cli("validate", output)
    delta = cli("diff", previous, output)
    return report, delta


def validate_pr(tmp):
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    pr = event["pull_request"]
    base, head = current_pr(pr)
    require(git("rev-parse", "HEAD") == base, "wrong trusted checkout")
    fetch(f"refs/pull/{int(pr['number'])}/head", head, depth=2)
    tree = tmp / "source"
    package = candidate(tree, base, head)
    old = tmp / "old.json"
    prior = remote(CAT)
    fetch(CAT, prior)
    old.write_bytes(blob(prior, "catalog.json", LIMIT))
    tool = acquire(tmp, json.loads(LOCK.read_bytes()))
    branch = pr["head"]["ref"]
    bot_id = int(os.environ.get("BOT_ID") or 0)
    if branch.startswith("bot/repair/"):
        from repair import validate_repair
        validate_repair(pr, package, base, head, tree, tool, bot_id)
    elif branch.startswith("bot/discover/") or bot_id and pr["user"]["id"] == bot_id:
        from submit import validate_bot
        validate_bot(pr, package, base, head, tree, tool, bot_id)
    _, delta = run_cli(tool, tree, old, tmp, head, True, None)
    require(delta["definitions"] == [package] and not delta["removed"], "not one package")
    catalog = json.loads((tmp / "catalog.json").read_bytes())
    row = next(item for item in catalog["display"] if item["package_id"] == package)
    print("official preview", json.dumps(row, ensure_ascii=True)[:8192])
    current_pr(pr)
    require(remote(CAT) == prior, "publication changed, rerun validation")


if __name__ == "__main__":
    require(os.environ["GITHUB_REPOSITORY"] == REPO, "unexpected repository")
    with tempfile.TemporaryDirectory() as directory:
        validate_pr(Path(directory))
