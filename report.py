import os
# os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"
import glob
import json
from mmap import mmap, ACCESS_READ
from datetime import datetime, date, timedelta
from concurrent.futures import ProcessPoolExecutor, as_completed

import bm25s
from rich.progress import track

from bm25_indexer import INDEX_ROW_SIZE, INDEX_STRUCT, markdown_cleanup, patch_query_with_document, \
    augment_query


def search_index(retriever, query, k=500, ground_truth=None, stemmer=None):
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
                return rank, float(scores[0, rank - 1])
        return -1, 0.0
    return {results[0, i]: (i + 1, f"{scores[0, i]:.2f}",) for i in range(results.shape[1])}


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


def analyse_test(file, test_cases, stemmer=None, tokenization_progress=False, indexing_progress=False):
    idx_path = f"{file}.idx"
    dat_path = f"{file}.dat"

    with open(idx_path, "rb") as f_idx, open(dat_path, "rb") as f_dat:
        size_idx = os.path.getsize(idx_path)
        total_rows = size_idx // INDEX_ROW_SIZE

        m_idx = mmap(f_idx.fileno(), 0, access=ACCESS_READ)
        m_dat = mmap(f_dat.fileno(), 0, access=ACCESS_READ)
        try:
            raw_ranks, aug_ranks = [], []
            raw_scores, aug_scores = [], []
            for tc in track(test_cases, f"Running tests for {file}"):
                since_str = date.today().isoformat()
                until_str = date.today().isoformat()
                target_date = tc['date']
                if target_date:
                    until_date = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(days=1)
                    since_date = datetime(year=until_date.year - 1, month=1, day=1)
                    since_str = since_date.strftime("%Y-%m-%d")
                    until_str = until_date.strftime("%Y-%m-%d")

                since_dt = datetime.strptime(since_str, "%Y-%m-%d")
                until_dt = datetime.strptime(until_str, "%Y-%m-%d") + timedelta(days=1)
                since_ts = int(since_dt.timestamp())
                until_ts = int(until_dt.timestamp())

                start_row = _binary_search_index(m_idx, since_ts, total_rows, find_start=True)
                end_row = _binary_search_index(m_idx, until_ts, total_rows, find_start=False)

                if start_row == -1 or end_row == -1 or start_row > end_row:
                    continue

                document_hashes, document_bodies = [], []
                for row in range(start_row, end_row + 1):
                    m_idx.seek(row * INDEX_ROW_SIZE)
                    commit_ts, bin_hash, offset, size = INDEX_STRUCT.unpack(m_idx.read(INDEX_ROW_SIZE))

                    hex_hash = bin_hash.hex()

                    m_dat.seek(offset)
                    raw_payload = m_dat.read(size).decode("utf-8")

                    document_hashes.append(hex_hash)
                    document_bodies.append(f"{hex_hash}\n{raw_payload}")

                corpus_tokens = bm25s.tokenize(document_bodies, stopwords="en",
                                               stemmer=stemmer, show_progress=tokenization_progress)

                retriever = bm25s.BM25(corpus=document_hashes)
                retriever.index(corpus_tokens, show_progress=indexing_progress)

                query = tc['desc']
                rank_raw, score_raw = search_index(retriever, query, ground_truth=tc['full_commit'].split("/")[-1],
                                                   k=min(500, len(document_hashes)))

                aug_query = patch_query_with_document(augment_query(markdown_cleanup(query)))
                rank_aug, score_aug = search_index(retriever, aug_query,
                                                   ground_truth=tc['full_commit'].split("/")[-1],
                                                   k=min(500, len(document_hashes)))

                raw_ranks.append(rank_raw)
                aug_ranks.append(rank_aug)
                raw_scores.append(score_raw)
                aug_scores.append(score_aug)
            return {file: [raw_ranks, aug_ranks, raw_scores, aug_scores]}
        finally:
            m_idx.close()
            m_dat.close()


if __name__ == "__main__":
    with open("PyPI_test_cases.json") as f:
        tc = json.load(f)
    # print("Delete bad files")
    # for dat in glob.glob("*.dat"):
    #     if os.path.getsize(dat) == 0:
    #         os.remove(dat)
    #         if os.path.exists(f"{dat.removesuffix('.dat')}.idx"):
    #             os.remove(f"{dat.removesuffix('.dat')}.idx")
    print("Build SHA DB")
    sha_set = {}
    for idx in glob.glob("*.idx"):
        if os.path.exists(idx) and os.path.getsize(f"{idx.removesuffix('.idx')}.dat") > 0:
            sha_set[idx] = set()
            with open(idx, 'rb') as f:
                total_rows = os.path.getsize(idx) // INDEX_ROW_SIZE
                for row in range(total_rows):
                    f.seek(row * INDEX_ROW_SIZE)
                    _, bin_hash, offset, size = INDEX_STRUCT.unpack(f.read(INDEX_ROW_SIZE))
                    hex_hash = bin_hash.hex()
                    sha_set[idx].add(hex_hash)
    print("Cleanup testcases")
    rc = {}
    cf = {}
    for idx, repo in enumerate(tc.keys(), 1):
        print("REPO:", repo, f"[{idx}/{len(tc)}]")
        for tidx, test in enumerate(tc[repo], 1):
            print(f"\t --> [{tidx}/{len(tc[repo])}] Test Progress")
            CACHE_FILE = f'{"__".join(test["full_commit"].lower().split("/")[3:5])}_bm25_cache'
            IDX_FILE = f'{CACHE_FILE}.idx'
            if os.path.exists(IDX_FILE):
                sha = test["full_commit"].split("/")[-1]
                if sha not in sha_set[IDX_FILE]:
                    continue
                if repo not in rc:
                    rc[repo] = []
                if CACHE_FILE not in cf:
                    cf[CACHE_FILE] = []
                cf[CACHE_FILE].append(test)
                rc[repo].append(test)

    os.system('cls' if os.name == 'nt' else 'clear')

    # --- SMART LOAD BALANCING LOGIC ---
    heavy_tasks = {}
    light_tasks = {}

    # 2GB Threshold in bytes
    SIZE_THRESHOLD = 0.5 * 1024 * 1024 * 1024

    for c, t in cf.items():
        dat_path = f"{c}.dat"
        if os.path.exists(dat_path) and os.path.getsize(dat_path) >= SIZE_THRESHOLD:
            heavy_tasks[c] = t
        else:
            light_tasks[c] = t

    print(f"Dividing work: {len(heavy_tasks)} heavy tasks (>=2GB), {len(light_tasks)} light tasks.")

    done = {}

    # 1. Process Heavy Tasks Sequentially (Safe for RAM & VRAM)
    # if heavy_tasks:
    #     print("\n--- Phase 1: Processing Heavy Repositories (1 at a time) ---")
    #     with ProcessPoolExecutor(max_workers=1) as heavy_executor:
    #         futures = {heavy_executor.submit(analyse_test, c, t): c for c, t in heavy_tasks.items()}
    #         total_heavy = len(futures)
    #         completed = 0
    #         for future in as_completed(futures):
    #             completed += 1
    #             c = futures[future]
    #             try:
    #                 result = future.result()
    #                 if result:
    #                     done.update(result)
    #                 print(f"[Heavy {completed}/{total_heavy}] Completed: {c}")
    #             except Exception as e:
    #                 print(f"[Heavy {completed}/{total_heavy}] Failed {c}: {e}")
    #
    #             # Incremental progress save
    #             with open("final_report.json", "w") as f:
    #                 json.dump(done, f)

    # 2. Process Light Tasks Aggressively in Parallel
    if light_tasks:
        print("\n--- Phase 2: Processing Light Repositories (Parallel) RANDOM 300 ***** ---")
        # 8 workers is a sweet spot for 32GB RAM when files are under 2GB
        with ProcessPoolExecutor(max_workers=os.cpu_count()) as light_executor:
            futures = {light_executor.submit(analyse_test, c, t): c for c, t in light_tasks.items()}
            total_light = len(futures)
            completed = 0
            for future in track(as_completed(futures), "Repos completed..."):
                completed += 1
                c = futures[future]
                try:
                    result = future.result()
                    if result:
                        done.update(result)
                    print(f"[Light {completed}/{total_light}] Completed: {c}")
                except Exception as e:
                    print(f"[Light {completed}/{total_light}] Failed {c}: {e}")

                # Incremental progress save
                with open("final_report.json", "w") as f:
                    json.dump(done, f)

    print("\nAll tasks complete! Final report updated.")
