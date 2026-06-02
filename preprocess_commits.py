import os
import re
import sys
import json
import struct
import logging
import warnings
import subprocess
from urllib.parse import urlparse
from mmap import mmap, ACCESS_READ
from datetime import datetime, timedelta, date

import bm25s
from Stemmer import Stemmer

import transformers
from rich.progress import track
from transformers import pipeline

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

# stemmer = Stemmer("english")
stemmer = None

PL_STOPWORDS = {
    "include", "import", "from", "if", "then", "else", "do", "while", "def", "define",
    "elif", "elsif", "fun", "func", "int", "float", "char", "string", "case", "match", "self",
    "return", "try", "finally", "fi", "ifdef", "end", "ifndef", "goto", "continue", "break"
}
USELESS_MARKDOWN_SECTIONS = {'Credit', 'Reference', 'Acknowledgment', 'Reporter', 'Thanks'}

# to extract tokens from hunk additions (ignores structure, filter keywords)
TOKEN_PATTERN = re.compile(r"\b([a-zA-Z_][\w_\-]*\b)")
# git hunk headers (to find modified functions/classes)
# HUNK_HEADER_PATTERN = re.compile(r"^@@\s+-]d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@\s*(.*)$")
HUNK_HEADER_PATTERN = re.compile(
    r"^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@\s*(.*)$"
)
COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-\.]+/[ \w\-\.]+/commit/([0-9a-fA-F]{7,64})")
INDEX_STRUCT = struct.Struct(">Q20sQQ")
INDEX_ROW_SIZE = INDEX_STRUCT.size


def preprocess_repository(repo_dir, output_prefix="git_bm25_cache", force=False):
    idx_path = f"{output_prefix}.idx"
    dat_path = f"{output_prefix}.dat"

    if not force and os.path.exists(idx_path) and os.path.exists(dat_path):
        # print("Binary index files exist. Skipping recreation. [Set kwargs force=True to recreate]")
        return

    git_format = "COMMIT:%H|%cd|%D"
    git_cmd = [
        "git", "-C", repo_dir, "log", "--all",
        f"--format={git_format}", "-p", "--unified=0", "--show-linear-break",
        "--date=format:%Y-%m-%d"
    ]

    # print(f"Baking index from {repo_dir}... Please wait.")

    raw_index_records = []

    process = subprocess.Popen(git_cmd, stdout=subprocess.PIPE, encoding="utf-8", errors="replace")

    current_hash = None
    current_ts = None
    current_tags = ""
    current_diff_payload = []

    with open(dat_path, "wb") as f_dat:
        for line in track(process.stdout, "Reading `git log` output"):
            if line.startswith("COMMIT:"):
                # print(line)
                if current_hash:
                    # new commit
                    payload_bytes = "\n".join(current_diff_payload).encode("utf-8")
                    if payload_bytes:
                        offset = f_dat.tell()
                        size = len(payload_bytes)
                        f_dat.write(payload_bytes)

                        bin_hash = bytes.fromhex(current_hash)
                        raw_index_records.append((current_ts, bin_hash, offset, size))
                # reset counters & parse data
                meta = line.strip().split("|")
                current_hash = meta[0].replace("COMMIT:", "")
                current_ts = int(datetime.strptime(meta[1], "%Y-%m-%d").timestamp())  # int(meta[1])
                current_tags = meta[2].lstrip("tags: ") if len(meta) > 2 else ""

                current_diff_payload = []
                if current_tags:
                    current_diff_payload.append(f"TAGS: {current_tags}")

            elif line.startswith("diff --git"):
                parts = line.strip().split(" ")
                if len(parts) >= 4:
                    file_path = parts[3][2:]
                    current_diff_payload.append(f"FILE: {file_path}")

            elif line.startswith("@@") and \
                    not current_diff_payload[-1].endswith((".rst", ".md", ".html", ".js")):  # skip junk file diffs
                hunk = HUNK_HEADER_PATTERN.match(line)
                if hunk and hunk.group(1):
                    func_ctx = hunk.group(1).strip()
                    if func_ctx:
                        func_ctx = " ".join(token.group(0) for token in TOKEN_PATTERN.finditer(func_ctx)
                                            if token.group(0) not in PL_STOPWORDS)
                        current_diff_payload.append(f"FUNCTION: {func_ctx}")

            elif line.startswith("+") and not line.startswith("+++") \
                    and not current_diff_payload[-1].endswith((".rst", ".md", ".html", ".js")):  # skip junk file diffs
                clean_line_tokens = []

                versions = re.findall(r"\"([\d.]+)\"", line)
                for v in versions:
                    if len(v) > 2:
                        clean_line_tokens.append(v)

                words = TOKEN_PATTERN.findall(line)
                for word in words:
                    if len(word) > 2 and word.lower() not in PL_STOPWORDS:
                        clean_line_tokens.append(word)

                if clean_line_tokens:
                    current_diff_payload.append(" ".join(clean_line_tokens))

        if current_hash and current_diff_payload:
            payload_bytes = "\n".join(current_diff_payload).encode("utf-8")
            offset = f_dat.tell()
            size = len(payload_bytes)
            f_dat.write(payload_bytes)
            bin_hash = bytes.fromhex(current_hash)
            raw_index_records.append((current_ts, bin_hash, offset, size))
            # raw_index_records.append([current_ts, bin_hash, offset, size, meta[1]])

    process.wait()

    raw_index_records.sort(key=lambda x: x[0])

    with open(idx_path, "wb") as f_idx:
        for record in raw_index_records:
            f_idx.write(INDEX_STRUCT.pack(*record))

    # print(f"Baking completed! Generated {idx_path} and {dat_path}")


def _binary_search_index(m_idx, target_ts, total_rows, find_start=True):
    low = 0
    high = total_rows - 1
    result_idx = -1

    # print(f"Binary search: {total_rows} rows... (TARGET TS: {target_ts})")

    while low <= high:
        mid = (low + high) // 2
        # print("LOW:", low, "|", "MID:", mid, "|", "HIGH:", high)
        m_idx.seek(mid * INDEX_ROW_SIZE)
        row_bytes = m_idx.read(INDEX_ROW_SIZE)
        ts, _, _, _ = INDEX_STRUCT.unpack(row_bytes)

        if find_start:
            if ts >= target_ts:
                result_idx = mid
                high = mid - 1
            else:
                low = mid + 1
        else:
            if ts < target_ts:
                result_idx = mid
                low = mid + 1
            else:
                high = mid - 1
    return result_idx


def query_and_build_bm25(since_date, until_date, cache_prefix="git_bm25_cache"):
    idx_path = f"{cache_prefix}.idx"
    dat_path = f"{cache_prefix}.dat"

    if not os.path.exists(idx_path) or not os.path.exists(dat_path):
        raise FileNotFoundError("Binary index data files not found. Run preprocessor first!")

    # since_ts = int(datetime.strptime(since_date, "%Y-%m-%d").timestamp())
    # until_ts = int(datetime.strptime(until_date, "%Y-%m-%d").timestamp())
    since_dt = datetime.strptime(since_date, "%Y-%m-%d")
    until_dt = datetime.strptime(until_date, "%Y-%m-%d") + timedelta(days=1)

    since_ts = int(since_dt.timestamp())
    until_ts = int(until_dt.timestamp())

    document_hashes, document_bodies = [], []

    with open(idx_path, "rb") as f_idx, open(dat_path, "rb") as f_dat:
        size_idx = os.path.getsize(idx_path)
        total_rows = size_idx // INDEX_ROW_SIZE

        if total_rows == 0:
            # print("Index file is empty")
            return None, None

        m_idx = mmap(f_idx.fileno(), 0, access=ACCESS_READ)
        m_dat = mmap(f_dat.fileno(), 0, access=ACCESS_READ)

        try:
            start_row = _binary_search_index(m_idx, since_ts, total_rows, find_start=True)
            end_row = _binary_search_index(m_idx, until_ts, total_rows, find_start=False)

            if start_row == -1 or end_row == -1 or start_row > end_row:
                print(f"No commits found inside temporal scope: {since_date} -> {until_date}")
                return None, None

            print(f"Slicing rows {start_row} to {end_row} ({end_row - start_row + 1} commits found)")

            for row in range(start_row, end_row + 1):
                m_idx.seek(row * INDEX_ROW_SIZE)
                commit_ts, bin_hash, offset, size = INDEX_STRUCT.unpack(m_idx.read(INDEX_ROW_SIZE))

                hex_hash = bin_hash.hex()

                m_dat.seek(offset)
                raw_payload = m_dat.read(size).decode("utf-8")

                document_hashes.append(hex_hash)
                # document_bodies.append(f"COMMIT_HASH: {hex_hash}\nCOMMIT_DATE: {datetime.fromtimestamp(commit_ts).strftime("%Y-%m-%d")}\n{raw_payload}")
                # document_bodies.append(f"COMMIT_HASH: {hex_hash}\n{raw_payload}")
                document_bodies.append(f"{hex_hash}\n{raw_payload}")
        finally:
            m_idx.close()
            m_dat.close()

    # print("Tokenizing corpus slices...")
    corpus_tokens = bm25s.tokenize(document_bodies, stopwords="en", stemmer=stemmer, show_progress=True)

    # print("Building dynamic BM25 Matrix")
    ret = bm25s.BM25(corpus=document_hashes)
    ret.index(corpus_tokens, show_progress=True)

    # for h, doc in zip(document_hashes, document_bodies):
    #     # print(h, doc.split("\n")[0:2])
    #     print(doc)

    return ret, document_hashes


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


def patch_query_with_document(query, repo_name=None):
    matches = COMMIT_REGEX.search(query)
    if not matches:
        return query

    # artificially boost BM25 scores by stitching that exact commit as document
    # assumption (for TESTING) - repo is cloned under repos/<PKG_NAME>
    commit = matches.group(0)

    # TODO()
    return query


def search_index(retriever, query, k=500, ground_truth=None):
    query_tokens = bm25s.tokenize(query, stopwords="en", stemmer=stemmer, show_progress=False)
    results, scores = retriever.retrieve(query_tokens, k=k, show_progress=False)
    ret = {results[0, i]: (i + 1, f"{scores[0, i]:.2f}") for i in range(results.shape[1])}

    if ground_truth and ground_truth in ret:
        rank, score = ret.get(ground_truth)
        return rank, score
    return f"Not Found (> {k})", "0.00"


if __name__ == "__main__":
    # import time
    #
    # s = time.monotonic_ns()
    # # preprocess_repository("../repos/pytorch__pytorch.git", "pytorch_bm25_cache")
    # preprocess_repository("../repos/pyeve__eve.git", "eve_bm25_cache")
    # e = time.monotonic_ns()
    # print((e - s) / 1e+9, "nano seconds")
    #
    # # ret, hashes = query_and_build_bm25("2026-05-18", "2026-05-19", "pytorch_bm25_cache")
    # ret, hashes = query_and_build_bm25("2026-03-10", "2026-03-20", "eve_bm25_cache")
    # print(len(hashes))

    ECOSYSTEM = sys.argv[1]
    TARGET = sys.argv[2]

    with open(f"{ECOSYSTEM}_test_cases.json") as f:
        tests = json.load(f)

    for idx, test in enumerate(tests[TARGET], 1):
        path = urlparse(test['full_commit']).path.strip("/")
        owner, r = path.split("/")[:2]
        if r.endswith(".git"):
            r = r[:-4]
        repo = f"../repos/{owner}__{r}.git"

        CACHE_FILE = f"{owner}__{r}_bm25_cache"

        preprocess_repository(f"../repos/{repo}", CACHE_FILE)

        since_str = date.today().isoformat()
        until_str = date.today().isoformat()
        target_date = test['date']
        if target_date:
            # If a CVE is published & fixed, it must've been fixed in the past 365 days
            until_date = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(
                days=1)  # because git counts until date only till 00:00:00 (12AM)
            # since_date = until_date - timedelta(days=365)
            since_date = datetime(year=until_date.year - 1, month=1, day=1)
            since_str = since_date.strftime("%Y-%m-%d")
            until_str = until_date.strftime("%Y-%m-%d")

        retriever, hashes = query_and_build_bm25(since_str, until_str, CACHE_FILE)

        query = test['desc']
        rank_raw, score_raw = search_index(retriever, query, ground_truth=test['fix'], k=min(500, len(hashes)))

        print(f"RAW QUERY: #{rank_raw} ({score_raw})")

        aug_query = patch_query_with_document(augment_query(markdown_cleanup(query)))  # augment_query(query)
        rank_aug, score_aug = search_index(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)))

        print(f"AUGMENTED QUERY: #{rank_aug} ({score_aug})")
