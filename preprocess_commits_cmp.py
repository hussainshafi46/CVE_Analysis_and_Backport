import json
import logging
import os
import re
import struct
import sys
import warnings
from datetime import datetime, timedelta, date
from mmap import mmap, ACCESS_READ
from urllib.parse import urlparse

import bm25s
import transformers
from transformers import pipeline

from preprocess_commits_eff import preprocess_repository as preprocess_repository_eff
from preprocess_commits_ineff import preprocess_repository as preprocess_repository_ineff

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

        preprocess_repository_eff(f"../repos/{repo}", CACHE_FILE)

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
