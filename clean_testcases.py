import json
import os
from concurrent.futures import ProcessPoolExecutor
from subprocess import check_output, CalledProcessError, DEVNULL

from rich import print as rprint
from rich.progress import track

CACHE = {}


def build_cache(ctx):
    try:
        cmd = ["git", "-C", f"../repos/{ctx}.git", "log", "--all", "--format=%H\x1e%cs"]
        commits = {}
        for z in check_output(cmd, text=True, errors="ignore", stderr=DEVNULL).strip().split("\n"):
            if z.strip():
                x, y = z.strip().split('\x1e')
                commits[x] = y
        return ctx.lower(), commits
    except CalledProcessError:
        return ctx.lower(), set()


def exists(git_owner, git_repo, git_sha):
    key = f"{git_owner}__{git_repo}".lower()

    if "jonathanpetersonn__oracle-lag-sniper" == key:  # cannot clone this repo
        return False, git_sha, None

    if key not in CACHE or not CACHE[key]:
        return False, git_sha, None

    if len(git_sha) == len(next(iter(CACHE[key]))):  # SHA-1 or SHA-256 whatever Git uses
        if git_sha in CACHE[key]:
            return True, git_sha, CACHE[key][git_sha]
        else:
            return False, git_sha, None

    for h in CACHE[key]:
        if h.startswith(git_sha):
            return True, h, CACHE[key][h]
    return False, git_sha, None


if __name__ == "__main__":
    print("Building commit caches across CPU cores...")
    repos = list(map(lambda x: x.removesuffix(".git"), os.listdir("../repos/")))
    with ProcessPoolExecutor(max_workers=os.cpu_count()) as ex:
        results = ex.map(build_cache, repos)
        for ctx_key, commit_set in results:
            if commit_set:
                CACHE[ctx_key] = commit_set
    print("Clean tests...")
    with (open("PyPI_test_cases.json") as f, open("PyPI_test_cases_cleaned.json", "w") as q):
        tests = json.load(f)
        finalized = {}
        for pkg in track(tests, f"Total progress . . . "):
            for tc in track(tests[pkg], f"Reading {pkg}"):
                parts = tc['full_commit'].split("/")
                owner, repo = parts[3:5]
                sha = parts[-1]
                flag, fixed_sha, commit_date = exists(owner, repo, sha)

                if flag:
                    tc['fix'] = fixed_sha
                    tc['full_commit'] = "/".join(parts[:-1] + [fixed_sha])
                    tc['fixed_on'] = commit_date

                    if pkg not in finalized:
                        finalized[pkg] = []
                    finalized[pkg].append(tc)
        json.dump(finalized, q)
