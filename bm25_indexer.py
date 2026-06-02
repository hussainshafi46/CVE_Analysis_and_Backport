import glob
from concurrent.futures import ProcessPoolExecutor, as_completed, ThreadPoolExecutor
from io import BytesIO
import json
import logging
import os
import re
import struct
from subprocess import Popen, PIPE, DEVNULL
import sys
import warnings
from datetime import datetime, timedelta, date
from mmap import mmap, ACCESS_READ
from typing import BinaryIO
from urllib.parse import urlparse
from time import perf_counter_ns, perf_counter
import bm25s
import torch
import transformers
from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification

sys.stdout.reconfigure(encoding="utf-8")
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

stemmer = None

PL_STOPWORDS = {
    b"include", b"import", b"from", b"if", b"then", b"else", b"do",
    b"while", b"def", b"define", b"elif", b"elsif", b"fun", b"func",
    b"int", b"float", b"char", b"string", b"case", b"match", b"self",
    b"return", b"try", b"finally", b"fi", b"ifdef", b"end", b"ifndef",
    b"goto", b"continue", b"break", b"True", b"False", b"true", b"false",
    b"None", b"null", b"NULL", b"return", b"and", b"or",
    b"not", b"in"
}

USELESS_EXTENSIONS = (
    b".rst",
    b".md",
    b".html",
    b".js",
)

INDEX_STRUCT = struct.Struct(">Q20sQQ")
INDEX_ROW_SIZE = INDEX_STRUCT.size

INDEX_STRUCT = struct.Struct(">Q20sQQ")
INDEX_ROW_SIZE = INDEX_STRUCT.size


########### UTILITY  FUNCTIONS ############
# Avoid using regex for faster processing #
###########################################

# def extract_tokens(line: bytes):
#     tokens = []
#     token = bytearray()
#     for c in line:
#         if (
#                 65 <= c <= 90 or  # A-Z
#                 97 <= c <= 122 or  # a-z
#                 48 <= c <= 57 or  # 0-9
#                 c == 95 or  # _
#                 c == 45  # -
#         ):
#             token.append(c)
#         else:
#             if len(token) > 2:
#                 t = bytes(token)
#                 if t not in PL_STOPWORDS:
#                     tokens.append(t)
#             token.clear()
#     # flush tail token
#     if len(token) > 2:
#         t = bytes(token)
#         if t not in PL_STOPWORDS:
#             tokens.append(t)
#     return tokens

def extract_tokens(line):
    tokens = []
    start = None

    for i, c in enumerate(line):
        if (
            65 <= c <= 90 or
            97 <= c <= 122 or
            48 <= c <= 57 or
            c == 95 or
            c == 45
        ):
            if start is None:
                start = i
        else:
            if start is not None and i - start > 2:
                tok = line[start:i]
                if tok not in PL_STOPWORDS:
                    tokens.append(tok)
            start = None

    if start is not None and len(line) - start > 2:
        tok = line[start:]
        if tok not in PL_STOPWORDS:
            tokens.append(tok)

    return tokens

def extract_versions(line: bytes):
    versions = []
    in_quote = False
    current = bytearray()
    for c in line:
        # ASSUMPTION: no ` inside a "" and no " inside `` and likewise
        if (
                c == 34 or  # "
                c == 39 or  # '
                c == 96  # `
        ):
            if in_quote:
                if len(current) > 2 and b"." in current:
                    versions.append(bytes(current))
                current.clear()
            in_quote = not in_quote
        elif in_quote:
            # TODO(): should I consider 'v' for the versions? eg: v2.10.1
            if (
                    48 <= c <= 57 or  # 0-9
                    c == 46  # .
            ):
                current.append(c)
    return versions


def clean_commit_line(line: bytes):
    stripped = line.strip()
    if not stripped:
        return b""
    # # TODO(): No need to lowercase
    # lower = stripped.lower()
    # if lower.startswith(b"signed-off-by:"):
    #     return b""
    # if lower.startswith(b"co-authored-by:"):
    #     return b""
    if stripped.startswith(b"Signed-off-by:"):
        return b""
    if stripped.startswith(b"Co-authored-by:"):
        return b""
    return stripped


def flush_commit(f_dat: BinaryIO, payload_buffer: BytesIO,
                 current_hash: bytes | None, current_ts: int | None,
                 raw_index_records: list):
    if current_hash is None:
        return

    # payload_bytes = payload_buffer.getvalue()
    payload_bytes = payload_buffer.getbuffer()
    # print("=" * 50)
    # print("* TS:", current_ts)
    # print("* HS:", current_hash.decode())
    # print(payload_bytes.decode())
    # print("=" * 50)
    if len(payload_bytes) == 0:
        return

    offset = f_dat.tell()
    size = len(payload_bytes)

    f_dat.write(payload_bytes)
    bin_hash = bytes.fromhex(current_hash.decode())
    raw_index_records.append((current_ts, bin_hash, offset, size))


def preprocess_repository(repo_dir: str, output_prefix: str = "git_bm25_cache", force: bool = False):
    idx_path = f"{output_prefix}.idx"
    dat_path = f"{output_prefix}.dat"

    if (
            not force and
            os.path.exists(idx_path) and
            os.path.exists(dat_path)
    ):
        # print(
        #     "Binary index files exist. "
        #     "Skipping recreation. "
        #     "[Set force=True to recreate]"
        # )
        return

    # FIELD SEP  = \x1f  (Unit Separator)
    # RECORD SEP = \x1e  (Record Separator)
    # GROUP SEP  = \x1d  (Group Separator)
    git_format = (
        "%x1e"  # Commit Starts
        "%H%x1f"  # Commit Hash (full) %H
        "%ct%x1f"  # Commit Timestamp %ct
        "%D%x1f"  # Decorators (gets commit tags if any)
        "%B"  # Commit Message (full)
        # "%x1d"  # Commit Message Ends
    )

    # TODO(): The worst possible pain point.
    #  Git traverses each and every commit and uses only a single core & one thread
    #  Need to think of ways to improve this performance (Still manageable ~1-15mins per repo on my system)
    git_cmd = [
        "git",
        "-C",
        repo_dir,
        "log",
        "--all",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        f"--format={git_format}",
        "-p",
        "--unified=0",
    ]

    raw_index_records: list = []
    process = Popen(
        git_cmd,
        stdout=PIPE,
        stderr=DEVNULL,
        bufsize=1024 * 1024,
    )

    current_hash: bytes | None = None
    current_ts: int | None = None

    skip_current_file: bool = False
    inside_commit_message: bool = False

    payload_buffer: BytesIO = BytesIO()

    with open(dat_path, "wb", buffering=1024 * 1024) as f_dat:
        for raw_line in process.stdout:
            # New Commit Starts
            if raw_line.startswith(b"\x1e"):
                # flush older commits
                flush_commit(f_dat, payload_buffer, current_hash, current_ts, raw_index_records)

                # start afresh
                payload_buffer = BytesIO()

                skip_current_file = False
                inside_commit_message = True

                # parse metadata
                meta = raw_line[1:].rstrip(b"\n").split(
                    b"\x1f",
                    3
                )

                current_hash = meta[0]
                current_ts = int(meta[1])
                current_tags = meta[2].strip()

                # payload_buffer.write(b"HASH: ")  # TODO(): Should I keep these useless separators?
                payload_buffer.write(current_hash)
                payload_buffer.write(b"\n\n")

                # Tags associated with this commit
                if current_tags:
                    # payload_buffer.write(b"TAGS: ")  # TODO(): Should I keep these useless separators?
                    payload_buffer.write(current_tags)
                    payload_buffer.write(b"\n")

                # First Line of Commit Message
                initial_msg = clean_commit_line(meta[3])

                if initial_msg:
                    # payload_buffer.write(b"COMMIT_MSG: ")  # TODO(): Should I keep these useless separators?
                    payload_buffer.write(initial_msg)
                    payload_buffer.write(b"\n")
                continue

            # Multiline Commit Message
            if inside_commit_message:
                if raw_line.startswith(b"diff --git "):
                    inside_commit_message = False
                else:
                    cleaned = clean_commit_line(
                        raw_line.rstrip(b"\n")
                    )
                    if cleaned:
                        payload_buffer.write(cleaned)
                        payload_buffer.write(b"\n")
                    continue

            # File Header
            if raw_line.startswith(b"diff --git "):
                parts = raw_line.strip().split(b" ")
                if len(parts) >= 4:
                    file_path = parts[3][2:]

                    skip_current_file = file_path.endswith(USELESS_EXTENSIONS)
                    if not skip_current_file:
                        # payload_buffer.write(b"FILE: ")  # TODO(): Should I keep these useless separators?
                        payload_buffer.write(file_path)
                        payload_buffer.write(b"\n")
                continue

            # Skip junk files
            if skip_current_file:
                continue

            # Hunk Header
            if raw_line.startswith(b"@@"):
                second = raw_line.find(b"@@", 2)

                if second != -1:
                    ctx = raw_line[second + 2:].strip()
                    if ctx:
                        # payload_buffer.write(b"FUNCTION: ")  # TODO(): Should I keep these useless separators?
                        payload_buffer.write(ctx)
                        payload_buffer.write(b"\n")
                continue

            # Track lines "added" (not deleted)
            if (
                    raw_line.startswith(b"+") and
                    not raw_line.startswith(b"+++")
            ):
                clean_tokens = []

                # versions
                clean_tokens.extend(extract_versions(raw_line))
                # identifiers
                clean_tokens.extend(extract_tokens(raw_line))

                if clean_tokens:
                    payload_buffer.write(b" ".join(clean_tokens))
                    payload_buffer.write(b"\n")

        # Flush commit
        flush_commit(f_dat, payload_buffer, current_hash, current_ts, raw_index_records)

    process.wait()

    # CHRONOLOGICAL SORT (IMPORTANT - this will let me search for commits for a given date range)
    raw_index_records.sort(key=lambda x: x[0])

    with open(idx_path, "wb") as f_idx:
        for record in raw_index_records:
            f_idx.write(INDEX_STRUCT.pack(*record))


###############################################################

# BM25 Utilities
COMMIT_REGEX = re.compile(
    r"https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,64})",
    re.IGNORECASE,
)

USELESS_MARKDOWN_SECTIONS = {
    'Credit', 'Credits',
    'Reference', 'References',
    'Acknowledgment', 'Acknowledgments',
    'Reporter',
    'Thanks'
}

USELESS_SECTION_RE = re.compile(
    rf"^#+\s*(?:{'|'.join(map(re.escape, USELESS_MARKDOWN_SECTIONS))})\b",
    re.IGNORECASE | re.MULTILINE,
)
HEADER_RE = re.compile(r"(?m)^(#+)\s+(.+?)\s*$")

CVE_RE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9-]+\b", re.IGNORECASE)


def _binary_search_index(m_idx, target_ts, total_rows, find_start=True):
    low = 0
    high = total_rows - 1
    result_idx = -1

    while low <= high:
        mid = (low + high) // 2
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


def query_and_build_bm25(since_date, until_date, cache_prefix="git_bm25_cache",
                         tokenization_progress: bool = False,
                         indexing_progress: bool = False):
    idx_path = f"{cache_prefix}.idx"
    dat_path = f"{cache_prefix}.dat"

    if not os.path.exists(idx_path) or not os.path.exists(dat_path):
        raise FileNotFoundError("Binary index data files not found. Run preprocessor first!")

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

        # Memory mapping files (since the index + date files would be significantly small to fit in RAM
        # Reading raw bytes from memory mapped files would give us great speedups
        m_idx = mmap(f_idx.fileno(), 0, access=ACCESS_READ)
        m_dat = mmap(f_dat.fileno(), 0, access=ACCESS_READ)
        try:
            start_row = _binary_search_index(m_idx, since_ts, total_rows, find_start=True)
            end_row = _binary_search_index(m_idx, until_ts, total_rows, find_start=False)

            if start_row == -1 or end_row == -1 or start_row > end_row:
                # print(f"No commits found inside temporal scope: {since_date} -> {until_date}")
                return None, None

            # print(f"Slicing rows {start_row} to {end_row} ({end_row - start_row + 1} commits found)")

            for row in range(start_row, end_row + 1):
                m_idx.seek(row * INDEX_ROW_SIZE)
                commit_ts, bin_hash, offset, size = INDEX_STRUCT.unpack(m_idx.read(INDEX_ROW_SIZE))

                hex_hash = bin_hash.hex()

                m_dat.seek(offset)
                raw_payload = m_dat.read(size).decode("utf-8")

                document_hashes.append(hex_hash)
                document_bodies.append(f"{hex_hash}\n{raw_payload}")
        finally:
            m_idx.close()
            m_dat.close()

    corpus_tokens = bm25s.tokenize(document_bodies, stopwords="en",
                                   stemmer=stemmer, show_progress=tokenization_progress)

    ret = bm25s.BM25(corpus=document_hashes)
    ret.index(corpus_tokens, show_progress=indexing_progress)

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

    expanded_terms = []
    # Strong BM25 boosts for security identifiers
    for pattern in (CVE_RE, CWE_RE, GHSA_RE):
        for m in pattern.findall(query):
            expanded_terms.extend([m, m, m])  # repeated patterns to increase term-frequency

    new_query = f"{query}\n{' '.join(keywords)}\n\n{' '.join(expanded_terms)}"
    return new_query


def clean_vulnerability_description(text):
    m = USELESS_SECTION_RE.search(text)
    if m:
        text = text[:m.start()]
    lines = []
    for line in text.splitlines():
        header_match = HEADER_RE.match(line)
        if header_match:
            header_text = header_match.group(2).strip()

            # duplicate headers to boost BM25 weighting
            lines.append(header_text)
            lines.append(header_text)
        else:
            lines.append(line)
    text = "\n".join(lines)

    # collapse excessive whitespace but keep paragraphs
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def markdown_cleanup(text):
    lines = []
    skip_section = False
    for line in text.splitlines():
        header_match = HEADER_RE.match(line)
        if header_match:
            header_name = header_match.group(2).strip().lower()
            skip_section = header_name in USELESS_MARKDOWN_SECTIONS
        if not skip_section:
            lines.append(line)
    return "\n".join(lines)


def patch_query_with_document(query, repo_name=None):
    # matches = COMMIT_REGEX.search(query)
    # if not matches:
    #     return query

    # artificially boost BM25 scores by stitching that exact commit as document
    # assumption (for TESTING) - repo is cloned under repos/<PKG_NAME>
    # commit = matches.group(0)
    # owner, repo, commit_hash = match.groups()
    for owner, repo, commit_hash in (m.groups() for m in COMMIT_REGEX.finditer(query)):
        if repo != repo_name:
            continue
        ctx = f"../repos/{owner}__{repo}.git"
        if not os.path.exists(ctx):
            continue

        # FIELD SEP  = \x1f  (Unit Separator)
        # RECORD SEP = \x1e  (Record Separator)
        # GROUP SEP  = \x1d  (Group Separator)
        git_format = (
            "%x1e"  # Commit Starts
            "%H%x1f"  # Commit Hash (full) %H
            "%ct%x1f"  # Commit Timestamp %ct
            "%D%x1f"  # Decorators (gets commit tags if any)
            "%B"  # Commit Message (full)
            # "%x1d"  # Commit Message Ends
        )
        git_cmd = [
            "git",
            "-C",
            ctx,
            "show",
            "--all",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            f"--format={git_format}",
            "-p",
            "--unified=0",
            commit_hash
        ]

        payload_buffer = BytesIO()
        inside_commit_message = False
        skip_current_file = False

        process = Popen(
            git_cmd,
            stdout=PIPE,
            stderr=DEVNULL,
            bufsize=1024 * 1024,
        )
        for raw_line in process.stdout:
            # New Commit Starts
            if raw_line.startswith(b"\x1e"):
                if len(payload_buffer) > 3:
                    query = f"{query}\n\n{payload_buffer.getvalue().decode()}"

                # start afresh
                payload_buffer = BytesIO()

                skip_current_file = False
                inside_commit_message = True

                # parse metadata
                meta = raw_line[1:].rstrip(b"\n").split(
                    b"\x1f",
                    3
                )

                current_hash = meta[0]
                current_ts = int(meta[1])
                current_tags = meta[2].strip()

                payload_buffer.write(current_hash)
                payload_buffer.write(b"\n\n")

                # Tags associated with this commit
                if current_tags:
                    # payload_buffer.write(b"TAGS: ")  # TODO(): Should I keep these useless separators?
                    payload_buffer.write(current_tags)
                    payload_buffer.write(b"\n")

                # First Line of Commit Message
                initial_msg = clean_commit_line(meta[3])

                if initial_msg:
                    # payload_buffer.write(b"COMMIT_MSG: ")  # TODO(): Should I keep these useless separators?
                    payload_buffer.write(initial_msg)
                    payload_buffer.write(b"\n")
                continue

            # Multiline Commit Message
            if inside_commit_message:
                if raw_line.startswith(b"diff --git "):
                    inside_commit_message = False
                else:
                    cleaned = clean_commit_line(
                        raw_line.rstrip(b"\n")
                    )
                    if cleaned:
                        payload_buffer.write(cleaned)
                        payload_buffer.write(b"\n")
                    continue

            # File Header
            if raw_line.startswith(b"diff --git "):
                parts = raw_line.strip().split(b" ")
                if len(parts) >= 4:
                    file_path = parts[3][2:]

                    skip_current_file = file_path.endswith(USELESS_EXTENSIONS)
                    if not skip_current_file:
                        # payload_buffer.write(b"FILE: ")  # TODO(): Should I keep these useless separators?
                        payload_buffer.write(file_path)
                        payload_buffer.write(b"\n")
                continue

            # Skip junk files
            if skip_current_file:
                continue

            # Hunk Header
            if raw_line.startswith(b"@@"):
                second = raw_line.find(b"@@", 2)

                if second != -1:
                    ctx = raw_line[second + 2:].strip()
                    if ctx:
                        # payload_buffer.write(b"FUNCTION: ")  # TODO(): Should I keep these useless separators?
                        payload_buffer.write(ctx)
                        payload_buffer.write(b"\n")
                continue

            # Track lines "added" (not deleted)
            if (
                    raw_line.startswith(b"+") and
                    not raw_line.startswith(b"+++")
            ):
                clean_tokens = []

                # versions
                clean_tokens.extend(extract_versions(raw_line))
                # identifiers
                clean_tokens.extend(extract_tokens(raw_line))

                if clean_tokens:
                    payload_buffer.write(b" ".join(clean_tokens))
                    payload_buffer.write(b"\n")

        process.wait()
        if len(payload_buffer) > 3:
            query = f"{query}\n\n{payload_buffer.getvalue().decode()}"
    return query


def search_index(retriever, query, k=500, ground_truth=None):
    query_tokens = bm25s.tokenize(
        query,
        stopwords="en",
        stemmer=stemmer,
        show_progress=False,
    )
    results, scores = retriever.retrieve(query_tokens, k=k, show_progress=False)
    if ground_truth:
        for rank, docid in enumerate(results[0], start=1):
            if docid == ground_truth:
                return rank, f"{scores[0, rank - 1]:.2f}"
        return f"Not Found (> {k})", "0.00"
    return {results[0, i]: (i + 1, f"{scores[0, i]:.2f}",) for i in range(results.shape[1])}


def search_index_rr(retriever, query, cache_prefix="git_bm25_cache", k=500, top_n=10, ground_truth=None):
    query_tokens = bm25s.tokenize(query, stopwords="en", stemmer=stemmer, show_progress=False)
    bm25_results, _ = retriever.retrieve(query_tokens, k=k, show_progress=False)

    if bm25_results.shape[1] == 0:
        return ("Not Found (0 hits)", "0.00") if ground_truth else {}

    candidate_hashes = bm25_results[0].tolist()

    # We restrict computationally expensive deep-learning inference to top_n blocks
    rerank_pool = candidate_hashes[:top_n]
    remainder_pool = candidate_hashes[top_n:]

    # Map hash to its position to read raw payload strings back out from .dat mmap
    idx_path = f"{cache_prefix}.idx"
    dat_path = f"{cache_prefix}.dat"

    code_snippets = []
    hash_to_snippet = {}

    with open(idx_path, "rb") as f_idx, open(dat_path, "rb") as f_dat:
        total_rows = os.path.getsize(idx_path) // INDEX_ROW_SIZE
        m_idx = mmap(f_idx.fileno(), 0, access=ACCESS_READ)
        m_dat = mmap(f_dat.fileno(), 0, access=ACCESS_READ)

        try:
            # Locate file payload details for each targeted hash candidate
            for row in range(total_rows):
                m_idx.seek(row * INDEX_ROW_SIZE)
                _, bin_hash, offset, size = INDEX_STRUCT.unpack(m_idx.read(INDEX_ROW_SIZE))
                hex_hash = bin_hash.hex()

                if hex_hash in rerank_pool:
                    m_dat.seek(offset)
                    raw_payload = m_dat.read(size).decode("utf-8")
                    full_document = f"{hex_hash}\n{raw_payload}"
                    hash_to_snippet[hex_hash] = full_document
        finally:
            m_idx.close()
            m_dat.close()

    # Preserve absolute order matching the rerank_pool array slice
    ordered_snippets = [(h, hash_to_snippet[h]) for h in rerank_pool if h in hash_to_snippet]

    # 3. Process slices using CodeBERT cross-encoder evaluation
    model_name = "microsoft/codebert-base"
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=1)
    model.eval()

    reranked_pool = []
    reranked_scores = []
    for h, snippet in ordered_snippets:
        inputs = tokenizer(
            query,
            snippet,
            padding=True,
            truncation=True,
            max_length=512,
            return_tensors="pt"
        )
        with torch.no_grad():
            outputs = model(**inputs)
            reranked_scores.append(outputs.logits.item())
            reranked_pool.append(h)

    # Sort targeted subset by neural model confidence
    # zip maps out: (Score, Hash)
    neural_rankings = sorted(zip(reranked_scores, reranked_pool), key=lambda x: x[0], reverse=True)

    # 4. Construct final hybrid timeline list
    # Merges the highly focused re-ranked slice with the un-evaluated low-priority tails
    final_ranked_hashes = [item[1] for item in neural_rankings] + remainder_pool

    # Map cross-encoder scores to their structural hashes (or supply dummy score for tails)
    score_lookup = {h: f"{s:.2f}" for s, h in neural_rankings}

    # 5. Output response handling format matching the original search_index layout
    if ground_truth:
        for rank, docid in enumerate(final_ranked_hashes, start=1):
            if docid == ground_truth:
                final_score = score_lookup.get(docid, "0.00 (BM25 Tail)")
                return rank, final_score
        return f"Not Found (> {k})", "0.00"

    return {docid: (i + 1, score_lookup.get(docid, "0.00 (BM25 Tail)"))
            for i, docid in enumerate(final_ranked_hashes)}


# if __name__ == "__main__":
#     ECOSYSTEM = sys.argv[1]
#     TARGET = sys.argv[2]
#
#     with open(f"{ECOSYSTEM}_test_cases.json") as f:
#         tests = json.load(f)
#
#     for idx, test in enumerate(tests[TARGET], 1):
#         path = urlparse(test['full_commit']).path.strip("/")
#         owner, r = path.split("/")[:2]
#         if r.endswith(".git"):
#             r = r[:-4]
#
#         repo = f"../repos/{owner}__{r}.git"
#         CACHE_FILE = f"{owner}__{r}_bm25_cache"
#
#         s = perf_counter_ns()
#         preprocess_repository(repo_dir=repo, output_prefix=CACHE_FILE)
#         e = perf_counter_ns()
#
#         print((e - s) * 1e-9, "seconds to process repository")
#
#         since_str = date.today().isoformat()
#         until_str = date.today().isoformat()
#         target_date = test['date']
#         if target_date:
#             # If a CVE is published & fixed, it must've been fixed in the past 365 days
#             until_date = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(
#                 days=1)  # because git counts until date only till 00:00:00 (12AM)
#             # since_date = until_date - timedelta(days=365)
#             since_date = datetime(year=until_date.year - 1, month=1, day=1)
#             since_str = since_date.strftime("%Y-%m-%d")
#             until_str = until_date.strftime("%Y-%m-%d")
#
#         retriever, hashes = query_and_build_bm25(since_str, until_str, CACHE_FILE)
#
#         query = test['desc']
#         rank_raw, score_raw = search_index(retriever, query, ground_truth=test['fix'], k=min(500, len(hashes)))
#
#         aug_query = patch_query_with_document(augment_query(markdown_cleanup(query)))  # augment_query(query)
#         rank_aug, score_aug = search_index(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)))
#
#         rank_rr_aug, score_rr_aug = search_index_rr(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)), cache_prefix=CACHE_FILE)
#
#         print("=" * 52)
#         # print("RAW_QUERY:", query)
#         # print("-" * 52)
#         # print("AUG_QUERY:", aug_query)
#         # print("-" * 52)
#         print(f"RAW QUERY: #{rank_raw} ({score_raw})")
#         print(f"AUGMENTED QUERY: #{rank_aug} ({score_aug})")
#         print(f"RERANKED QUERY: #{rank_rr_aug} ({score_rr_aug})")


if __name__ == "__main__":
    REPO_ROOT = "../repos"

    SMALL_LIMIT = 250 * 1024 * 1024      # < 250 MiB
    LARGE_LIMIT = 1024 * 1024 * 1024     # > 1 GiB

    small_repos = []
    medium_repos = []
    large_repos = []

    for rp in os.listdir(REPO_ROOT):
        repo_path = os.path.join(REPO_ROOT, rp)

        try:
            repo_size = os.path.getsize(repo_path)
        except OSError:
            continue

        if os.path.exists(f"{rp.removesuffix('.git')}_bm25_cache.idx"):
            continue

        item = (
            repo_size,
            repo_path,
            f"{rp.removesuffix('.git')}_bm25_cache",
        )

        if repo_size < SMALL_LIMIT:
            small_repos.append(item)
        elif repo_size < LARGE_LIMIT:
            medium_repos.append(item)
        else:
            large_repos.append(item)

    # Largest first within each bucket
    small_repos.sort(reverse=True)
    medium_repos.sort(reverse=True)
    large_repos.sort(reverse=True)

    futures = []

    # GIL won't block since most of the work is IO bound and git subprocess is the one calculating diff-patches
    with (
        ThreadPoolExecutor(max_workers=4) as large_pool,
        ThreadPoolExecutor(max_workers=6) as medium_pool,
        ThreadPoolExecutor(max_workers=8) as small_pool,
    ):
        for _, repo_path, cache_file in large_repos:
            futures.append(large_pool.submit(preprocess_repository, repo_path, cache_file,))

        for _, repo_path, cache_file in medium_repos:
            futures.append(medium_pool.submit(preprocess_repository, repo_path, cache_file,))

        for _, repo_path, cache_file in small_repos:
            futures.append(
                small_pool.submit(preprocess_repository, repo_path, cache_file,))

        total = len(futures)
        completed = 0

        for future in as_completed(futures):
            completed += 1

            try:
                future.result()
                print(f"[{completed}/{total}] Completed")
            except Exception as e:
                print(f"[{completed}/{total}] Failed: {e}")

# if __name__ == "__main__":
#     with open("PyPI_test_cases.json") as f:
#         tc = json.load(f)
#     print("Delete bad files")
#     for dat in glob.glob("*.dat"):
#         if os.path.getsize(dat) == 0:
#             os.remove(dat)
#             if os.path.exists(f"{dat.removesuffix('.dat')}.idx"):
#                 os.remove(f"{dat.removesuffix('.dat')}.idx")
#     print("Build SHA DB")
#     sha_set = {}
#     for idx in glob.glob("*.idx"):
#         sha_set[idx] = set()
#         with open(idx, 'rb') as f:
#             total_rows = os.path.getsize(idx) // INDEX_ROW_SIZE
#             for row in range(total_rows):
#                 f.seek(row * INDEX_ROW_SIZE)
#                 _, bin_hash, offset, size = INDEX_STRUCT.unpack(f.read(INDEX_ROW_SIZE))
#                 hex_hash = bin_hash.hex()
#                 sha_set[idx].add(hex_hash)
#
#     print("Cleanup testcases")
#     rc = {}
#     for idx, repo in enumerate(tc.keys(), 1):
#         print("REPO:", repo, f"[{idx}/{len(tc)}]")
#         for tidx, test in enumerate(tc[repo], 1):
#             print(f"\t --> [{tidx}/{len(tc[repo])}] Test Progress")
#             CACHE_FILE = f'{"__".join(test['full_commit'].lower().split("/")[3:5])}_bm25_cache'
#             IDX_FILE = f'{CACHE_FILE}.idx'
#             if os.path.exists(IDX_FILE):
#                 sha = test["full_commit"].split("/")[-1]
#                 if sha not in sha_set[IDX_FILE]:
#                     continue
#                 if repo not in rc:
#                     rc[repo] = []
#                 rc[repo].append(test)
#     print("BEGIN")
#     for idx, repo in enumerate(rc.keys(), 1):
#         print("REPO:", repo, f"[{idx}/{len(rc)}]")
#         for tidx, test in enumerate(rc[repo], 1):
#             print(f"\t --> [{tidx}/{len(rc[repo])}] Test Progress")
#             CACHE_FILE = f'{"__".join(test['full_commit'].lower().split("/")[3:5])}_bm25_cache'
#             if os.path.exists(f'{CACHE_FILE}.idx'):
#                 since_str = date.today().isoformat()
#                 until_str = date.today().isoformat()
#                 target_date = test['date']
#                 if target_date:
#                     # If a CVE is published & fixed, it must've been fixed in the past 365 days
#                     until_date = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(
#                         days=1)  # because git counts until date only till 00:00:00 (12AM)
#                     # since_date = until_date - timedelta(days=365)
#                     since_date = datetime(year=until_date.year - 1, month=1, day=1)
#                     since_str = since_date.strftime("%Y-%m-%d")
#                     until_str = until_date.strftime("%Y-%m-%d")
#
#                 retriever, hashes = query_and_build_bm25(since_str, until_str, CACHE_FILE)
#
#                 query = test['desc']
#                 # rank_raw, score_raw = search_index(retriever, query, ground_truth=test['fix'], k=min(500, len(hashes)))
#                 rank_raw, score_raw = search_index(retriever, query, ground_truth=test['full_commit'].split("/")[-1], k=min(500, len(hashes)))
#
#                 aug_query = patch_query_with_document(augment_query(markdown_cleanup(query)))  # augment_query(query)
#                 # rank_aug, score_aug = search_index(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)))
#                 rank_aug, score_aug = search_index(retriever, aug_query, ground_truth=test['full_commit'].split("/")[-1], k=min(500, len(hashes)))
#
#                 # rank_rr_aug, score_rr_aug = search_index_rr(retriever, aug_query, ground_truth=test['fix'], k=min(500, len(hashes)), cache_prefix=CACHE_FILE)
#
#                 print("=" * 52)
#                 # print("RAW_QUERY:", query)
#                 # print("-" * 52)
#                 # print("AUG_QUERY:", aug_query)
#                 # print("-" * 52)
#                 print(f"RAW QUERY: #{rank_raw} ({score_raw})")
#                 print(f"AUGMENTED QUERY: #{rank_aug} ({score_aug})")
#                 # print(f"RERANKED QUERY: #{rank_rr_aug} ({score_rr_aug})")


