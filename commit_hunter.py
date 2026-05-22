import os
import re
import sys
import json
import logging
import warnings
import subprocess
from datetime import datetime, timedelta
from concurrent.futures import as_completed, ProcessPoolExecutor
from urllib.parse import urlparse

import bm25s
import Stemmer
import transformers
from git import Repo
from pydriller import Git, Repository, Commit
from transformers import AutoModel, AutoTokenizer, pipeline
from rich.live import Live
from rich.table import Table
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn

warnings.filterwarnings(
    "ignore",
    category=UserWarning,
    message=".*Tokenizer does not support real words.*"
)
logging.getLogger("huggingface_hub").setLevel(logging.ERROR)
transformers.utils.logging.set_verbosity_error()
transformers.utils.logging.disable_progress_bar()

# BERT based model to extract named entities from CVE description
MODEL_NAME = "cisco-ai/SecureBERT2.0-NER"
ner_pipe = pipeline("ner", model=MODEL_NAME, aggregation_strategy="average")

# Tiny LLM Model
# MODEL_PATH = "/home/shafi/Downloads/Qwen3-0.6B-Q8_0.gguf"
# llm = Llama(model_path=MODEL_PATH, n_ctx=32768, n_threads=os.cpu_count())

COMMIT_DELIM = "\x1e\x1f"  # Record Separator and Unit Separator
# COMMIT_FMT_STR = f"{COMMIT_DELIM}COMMIT_HASH: %H%nCOMMIT_TAG: %d%nCOMMIT_MSG: %B%nFILES_UNTOUCHED:"
# # COMMIT_FMT_STR = f"{COMMIT_DELIM}%H%%d%n%B%nFILES_UNTOUCHED:"
# COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-.]+/[\w\-.]+/commit/([0-9a-fA-F]{7,64})")
# SIGN_OFF_PATTERN = re.compile(r"(Signed-off-by|Co-authored-by):[^n]+")
COMMIT_DELIM = "||KAYAK||"
COMMIT_FMT_STR = f"{COMMIT_DELIM}COMMIT_HASH: %H%nCOMMIT_TAG: %d%nCOMMIT_MSG: %B%nFILES_TOUCHED:"
#COMMIT_FMT_STR = f"{COMMIT_DELIM}%H%n%d%n%B%nFILES_TOUCHED:"
EXCLUDE_PATTERN = re.compile(
    r"("
    r".*\.(md|min\.js|lock)$|"                                   # Extensions: .md, .min.js, .lock
    r".*(test|spec|lock).*|"                                     # Keywords: test, spec, lock anywhere in name
    r"(^|/)(docs|dist|build)/|"                                  # Directories: docs, dist, build at root or nested
    r"(^|/)(\.github|\.circleci|\.buildkite|\.tekton)/|"         # CI/CD Directories
    r"^(\.gitlab-ci\.yml|\.travis\.yml|appveyor\.yml|go\.sum)$|" # Specific CI/CD & Sum files
    r"^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$|"        # Package manager locks
    r"^(LICENSE|CONTRIBUTING.*|README.*)$|"                      # Legal and guides
    r".*\.txt$"                                                  # All .txt files (should I keep requirements.txt?)
    r")",
    re.IGNORECASE
)
COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-\.]+/[ \w\-\.]+/commit/([0-9a-fA-F]{7,64})")

SIGN_OFF_PATTERN = re.compile(r"(Signed-off-by|Co-authored-by):[^\n]+")
GIT_LOG_CMD = ["log", f"--format={COMMIT_FMT_STR}", "--no-color", "--name-only", "--all"]

PL_STOPWORDS = {
    "include", "import", "from", "if", "then", "else", "do", "while", "def", "define",
    "elif", "elsif", "fun", "func", "int", "float", "char", "string", "case", "match", "self",
    "return", "try", "finally", "fi", "ifdef", "end", "ifndef", "goto", "continue", "break"
}
USELESS_MARKDOWN_SECTIONS = ['Credit', 'Reference', 'Acknowledgment', 'Reporter', 'Thanks']

TINY_LLM_PROMPT = """Determine if this chunk is useful for retrieving vulnerability-fixing commits.
Answer ONLY:
KEEP
or
DROP
"""

stemmer = Stemmer.Stemmer("english")


def run_git(args, context_dir="."):
    try:
        # return subprocess.check_output(["git", "-C", context_dir] + args, text=True).strip()
        return subprocess.check_output(["git", "-C", context_dir] + args, encoding="utf-8", errors="replace").strip()
    except subprocess.CalledProcessError:
        return None


def expand_commit_with_important_diff(repo, chunk):
    batch_hashes, batch_documents = [], []
    for commit_msg in chunk:
        # clean sign-off and co-author
        commit_msg = SIGN_OFF_PATTERN.sub("", commit_msg)
        files_touched = commit_msg.split("FILES_TOUCHED:")[1].split("\n")
        commit_hash = commit_msg.split("\n")[0].split()[-1]
        commit: Commit = repo.get_commit(commit_hash)
        functions_modified = set()
        context_tokens = set()
        for modified_file in commit.modified_files:
            for func in modified_file.changed_methods:
                functions_modified.add(f"{modified_file.filename} -> `{func.long_name}`")
            if modified_file.filename.endswith((".yml", ".yaml", ".json", ".toml")):
                for line_no, line_content in modified_file.diff_parsed["added"]:
                    # version numbers are interesting tokens to keep
                    # many bugs are often fixed by just bumping transitive dependencies
                    versions = re.findall(r'\"([\d.]+)\"', line_content)
                    for v in versions:
                        if len(v) > 2:  # ignore single digit noise
                            context_tokens.add(v)
                    # extract key identifiers
                    words = re.findall(r"\b([a-zA-Z_][\w_\-]*)\b", line_content)
                    for word in words:
                        if len(word) > 2 and word not in PL_STOPWORDS:
                            context_tokens.add(word)
        if functions_modified:
            commit_msg = f"{commit_msg}\nFUNCTIONS_MODIFIED:\n{'\n'.join(functions_modified)}"
        if context_tokens:
            commit_msg = f"{commit_msg}\nCONTEXT_TOKENS:\n{'\n'.join(context_tokens)}"

        batch_hashes.append(commit_hash)
        batch_documents.append(commit_msg)
    return batch_hashes, batch_documents


def fetch_commits(repo_path, target_date=None, max_workers=os.cpu_count(), threads_per_worker=4, extras=""):
    abs_repo_path = os.path.abspath(repo_path)

    augment_git_log = []
    if target_date:
        # If a CVE is published & fixed, it must've been fixed in the past 365 days
        until_date = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(
            days=1)  # because git counts until date only till 00:00:00 (12AM)
        # since_date = until_date - timedelta(days=365)
        since_date = datetime(year=until_date.year - 1, month=1, day=1)
        since_str = since_date.strftime("%Y-%m-%d")
        until_str = until_date.strftime("%Y-%m-%d")
        augment_git_log.extend([f"--since={since_str}", f"--until={until_str}"])

    commits = run_git(GIT_LOG_CMD + augment_git_log, context_dir=abs_repo_path).split(COMMIT_DELIM)[1:]
    print(f"Total Commits: {len(commits)}")

    total_commits = len(commits)
    chunk_size = max(1, total_commits // (max_workers * threads_per_worker))
    chunks = [commits[i:i + chunk_size] for i in range(0, total_commits, chunk_size)]

    repo = Git(abs_repo_path)
    final_hashes = []
    final_documents = []
    with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            transient=True
    ) as progress:
        task_id = progress.add_task(f"Analyzing Diffs & Functions {extras}", total=total_commits)
        with ProcessPoolExecutor(max_workers=max_workers) as executor:
            future_to_chunk = {
                executor.submit(expand_commit_with_important_diff, repo, chunk): chunk
                for chunk in chunks
            }
            for future in as_completed(future_to_chunk):
                batch_hashes, batch_documents = future.result()
                final_hashes.extend(batch_hashes)
                final_documents.extend(batch_documents)
                progress.advance(task_id, advance=len(future_to_chunk[future]))
    return final_hashes, final_documents


def search_index_old(retriever, query, k=500, ground_truth=None):
    query_tokens = bm25s.tokenize(query, stopwords="en", stemmer=stemmer, show_progress=False)
    results, scores = retriever.retrieve(query_tokens, k=k)
    ret = {results[0, i]: (i + 1, f"{scores[0, i]:.2f}") for i in range(results.shape[1])}
    print("-" * 32)
    if ground_truth and ground_truth in ret:
        rank, score = ret.get(ground_truth)
        print("RANK:", rank)
        print("SCORE:", score)
    else:
        print(f"DID NOT FIND IN TOP {k} DOCUMENTS")
    print("-" * 32)


def search_index(retriever, query, k=500, ground_truth=None):
    query_tokens = bm25s.tokenize(query, stopwords="en", stemmer=stemmer, show_progress=False)
    results, scores = retriever.retrieve(query_tokens, k=k, show_progress=False)
    ret = {results[0, i]: (i + 1, f"{scores[0, i]:.2f}") for i in range(results.shape[1])}

    if ground_truth and ground_truth in ret:
        rank, score = ret.get(ground_truth)
        return rank, score
    return f"Not Found (> {k})", "0.00"


# def llm_chunk_validation(chunk):
#     prompt = f"""{TINY_LLM_PROMPT}
#
# TEXT:
# {chunk}
#
# RELEVANT:
# """
#     output = llm(prompt, max_tokens=256, temperature=0, top_p=1, repeat_penalty=1.0, stop=["</s>"])
#     return output["choices"][0]["text"].strip()


def patch_query_with_document(query, repo_name=None):
    matches = COMMIT_REGEX.search(query)
    if not matches:
        return query

    # artificially boost BM25 scores by stitching that exact commit as document
    # assumption (for TESTING) - repo is cloned under repos/<PKG_NAME>
    commit = matches.group(0)
    pkg_name = commit.split("/")[4]
    if repo_name and pkg_name != repo_name:  # example vllm cve referencing cpython commits
        return query
    commit_sha = commit.split("/")[-1]
    repo = Git(f'repos/{pkg_name}')
    commit_obj = repo.get_commit(commit_sha)

    functions_modified = set()
    context_tokens = set()
    for modified_file in commit_obj.modified_files:
        for func in modified_file.changed_methods:
            functions_modified.add(f"{modified_file.filename} -> `{func.long_name}`")
            if modified_file.filename.endswith(('.yml', '.yaml', '.json', '.toml')):
                for line_no, line_content in modified_file.diff_parsed['added']:
                    # version numbers are interesting tokens to keep
                    # many bugs are often fixed by just bumping transitive dependencies
                    versions = re.findall(r'\"([\d\.]+)\"', line_content)
                    for v in versions:
                        if len(v) > 2:  # Ignore simple single digits like "1"
                            context_tokens.add(f"version_{v}")
                    # Extract key identifiers
                    # This captures words uppercase/lowercase but ignores structure symbols
                    words = re.findall(r'\b([a-zA-Z_][\w_\-]*)\b', line_content)
                    for word in words:
                        if len(word) > 2 and word not in PL_STOPWORDS:
                            context_tokens.add(word)

        if functions_modified:
            query = f"{query}\nFUNCTIONS_MODIFIED:\n{'\n'.join(functions_modified)}"
        if context_tokens:
            query = f"{query}\nCONTEXT_TOKENS:\n{'\n'.join(context_tokens)}"
    return query


def augment_query(query):
    entities = ner_pipe(query.replace('`', ''))
    keywords = set()
    for res in entities:
        extracted_kw = res['word'].strip()
        if len(extracted_kw) > 2:  # skip noise
            keywords.add(extracted_kw)  # boost keyword weight with repetition
    # Query Expansion -> Explore LLM augmented query and/knowledge graphs
    #     new_query = f"""{query}
    # {'\n'.join(f"{kw}"for kw in keywords)}"""
    new_query = f"{query} {' '.join(keywords)}"
    return new_query


def clean_vulnerability_description(text):
    for header in USELESS_MARKDOWN_SECTIONS:
        text = re.split(rf'#+\s*{header}', text, flags=re.IGNORECASE)[0]

    # Remove remaining Markdown headers but keep their text (Should I do this?)
    # This turns "## Vulnerability Summary" into "Vulnerability Summary"
    text = re.sub(r'#+\s+', '', text)

    text = re.sub(r'\n+', ' ', text)
    return text.strip()


def markdown_cleanup(query):
    chunks = re.split(r'#+\s+[^\n]+', query)
    if len(chunks) <= 1:
        return query
    chunks = chunks[1:]
    heads = re.findall(r'#+\s+[^\n]+', query)
    if len(heads) != len(chunks):
        return query
    chunks_to_keep = []
    for head, body in zip(heads, chunks):
        if head.lstrip('#').strip() not in USELESS_MARKDOWN_SECTIONS:
            chunks_to_keep.append(f"{head}\n{body}")
    return "".join(chunks_to_keep)


if __name__ == "__main__":
    ECOSYSTEM = sys.argv[1]
    TARGET = sys.argv[2]

    with open(f"{ECOSYSTEM}_test_cases.json") as f:
        tests = json.load(f)

    total_available_targets = len(tests)
    total_test_cases = len(tests[TARGET])

    # print(total_available_targets, total_test_cases)

    # print(run_git(GIT_LOG_CMD, context_dir="../repos/vllm-project__vllm.git"))
    # print(run_git(GIT_LOG_CMD, context_dir="../repos/pyca__cryptography.git"))

    console = Console()

    table = Table(
        title="\n[bold white]BM25S Vulnerability Retrieval Performance[/bold white]",
        expand=True,
        show_lines=False
    )
    table.add_column("Date", justify="center", style="cyan", no_wrap=True, width=12)
    table.add_column("Type", justify="center", style="magenta", width=12)
    table.add_column("Query Description", justify="left", style="green", overflow="ellipsis")
    table.add_column("Rank", justify="center", style="bold yellow", width=12)
    table.add_column("Score", justify="right", style="bold blue", width=10)

    with Live(table, console=console, refresh_per_second=4):
        for idx, test in enumerate(tests[TARGET], 1):
            path = urlparse(test['full_commit']).path.strip("/")
            owner, repo = path.split("/")[:2]
            if repo.endswith(".git"):
                repo = repo[:-4]
            repo = f"../repos/{owner}__{repo}.git"
            print(repo)
            # Fetch commits and build the temporal BM25S index
            hashes, documents = fetch_commits(repo, target_date=test['date'], extras=f"[{idx}/{total_test_cases}]")
            corpus_tokens = bm25s.tokenize(documents, stopwords="en", stemmer=stemmer, show_progress=False)

            # print(len(hashes), "Documents found")
            # print(documents[hashes.index('78f67d51965db11cb1ed0003f1eb7926458b5c2c')])

            retriever = bm25s.BM25(corpus=hashes)
            retriever.index(corpus_tokens, show_progress=False)

            # Evaluate Raw Query
            query = test['desc']
            rank_raw, score_raw = search_index(retriever, query, ground_truth=test['fix'], k=min(500, len(hashes)))

            # Apply a green highlight if the rank falls within an excellent window (e.g., Top 5)
            rank_raw_str = f"[bold green]#{rank_raw}[/bold green]" if str(rank_raw).isdigit() and int(
                rank_raw) <= 5 else str(rank_raw)

            # Append Raw Metrics
            table.add_row(
                test['date'],
                "Raw",
                query.strip(),
                rank_raw_str,
                str(score_raw)
            )

            # Evaluate Augmented Query
            aug_query = patch_query_with_document(augment_query(markdown_cleanup(query)))  # augment_query(query)
            rank_aug, score_aug = search_index(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)))

            rank_aug_str = f"[bold green]#{rank_aug}(of {len(hashes)})[/bold green]" if str(rank_aug).isdigit() and int(
                rank_aug) <= 5 else f"{rank_aug}/{len(hashes)}"

            # Append Augmented Metrics and complete the section group
            table.add_row(
                "",
                "Augmented",
                aug_query.strip(),
                rank_aug_str,
                str(score_aug),
                end_section=True  # Draws a clean horizontal separator below each CVE pair
            )
