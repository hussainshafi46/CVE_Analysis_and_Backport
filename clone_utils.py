import asyncio
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from rich.console import Console
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

BATCH_SIZE = 25
REPO_ROOT = Path("../repos")

console = Console()


async def clone_repo(repo_url: str, progress: Progress, task_id: int):
    path = urlparse(repo_url).path.strip("/")
    owner, repo = path.split("/")[:2]
    if repo.endswith(".git"):
        repo = repo[:-4]
    # use owner + repo name for forks. Some commits are available only in the forks
    # AjAnubolu__vllm.git
    # vllm - project__vllm.git
    # example: https://nvd.nist.gov/vuln/detail/CVE-2026-7141
    repo_name = f"{owner}__{repo}"

    target = REPO_ROOT / f"{repo_name}.git"
    if target.exists():
        progress.update(task_id, advance=1, description=f"[yellow]Skipping[/yellow] {repo_name}")
        return

    cmd = ["git", "clone", "--bare", repo_url, str(target)]
    if int(os.environ.get("DEBUG", "0")):
        cmd = ["echo"] + [f'\"{" ".join(cmd)}\"']

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await proc.communicate()

    if proc.returncode == 0:
        progress.update(task_id, advance=1, description=f"[green]Cloned[/green] {repo_name}")
    else:
        progress.update(task_id, advance=1, description=f"[red]Failed[/red] {repo_name}")

        console.print(f"\n[red]{repo_name} failed:[/red]")
        console.print(stderr.decode(errors="ignore")[:500])


async def clone_batch(batch_num: int, repos: list[str]):
    console.print(f"\n[bold cyan]Starting batch {batch_num}[/bold cyan]")

    for r in repos:
        console.print(f"  • {r}")

    with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
    ) as progress:
        task_id = progress.add_task(f"[cyan]Batch {batch_num}", total=len(repos))
        tasks = [clone_repo(repo, progress, task_id) for repo in repos]
        await asyncio.gather(*tasks)


def chunked(lst, size):
    for i in range(0, len(lst), size):
        yield lst[i:i + size]


async def main(repo_urls: list[str]):
    REPO_ROOT.mkdir(parents=True, exist_ok=True)

    batches = list(chunked(repo_urls, BATCH_SIZE))

    console.print(f"[bold green]Total repos:[/bold green] {len(repo_urls)}")
    console.print(f"[bold green]Total batches:[/bold green] {len(batches)}")

    for idx, batch in enumerate(batches, start=1):
        await clone_batch(idx, batch)

    console.print("\n[bold green]All batches complete.[/bold green]")


if __name__ == "__main__":
    test_cases_file = f"{sys.argv[1]}_test_cases.json"
    with open(test_cases_file) as f: data = json.load(f)

    # lowercase repo urls to avoid cloning same repo with different casing:
    # https://github.com/SiCKRAGE/SiCKRAGE
    # https://github.com/SickRage/SickRage
    repos = list(
        sorted(
            set(
            "/".join(ent['full_commit'].split("/")[:-2]).lower() for vuln in data.values() for ent in vuln
            )
        )
    )

    asyncio.run(main(repos))
