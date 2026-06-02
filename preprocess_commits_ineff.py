import cProfile
import os
import pstats
import re
import struct
import subprocess
from datetime import datetime

PL_STOPWORDS = {
    "include", "import", "from", "if", "then", "else", "do", "while", "def", "define",
    "elif", "elsif", "fun", "func", "int", "float", "char", "string", "case", "match", "self",
    "return", "try", "finally", "fi", "ifdef", "end", "ifndef", "goto", "continue", "break"
}
USELESS_MARKDOWN_SECTIONS = {'Credit', 'Reference', 'Acknowledgment', 'Reporter', 'Thanks'}

# to extract tokens from hunk additions (ignores structure, filter keywords)
TOKEN_PATTERN = re.compile(r"\b([a-zA-Z_][\w_\-]*\b)")
HUNK_HEADER_PATTERN = re.compile(
    r"^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@\s*(.*)$"
)
COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-\.]+/[ \w\-\.]+/commit/([0-9a-fA-F]{7,64})")
INDEX_STRUCT = struct.Struct(">Q20sQQ")
INDEX_ROW_SIZE = INDEX_STRUCT.size

SIGN_OFF_PATTERN = re.compile(r"(Signed-off-by|Co-authored-by):[^\n]+")


def preprocess_repository(repo_dir, output_prefix="git_bm25_cache", force=False):
    idx_path = f"{output_prefix}.idx"
    dat_path = f"{output_prefix}.dat"

    if not force and os.path.exists(idx_path) and os.path.exists(dat_path):
        # print("Binary index files exist. Skipping recreation. [Set kwargs force=True to recreate]")
        return

    git_format = "COMMIT:%H|%cd|%D|%B%n|COMMIT_END"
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
    current_diff_payload = []
    commit_msg = []
    is_comm_msg = False

    with open(dat_path, "wb") as f_dat:
        for line in process.stdout:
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

                commit_msg.append(meta[3])
                is_comm_msg = True

            elif line.startswith("|COMMIT_END"):
                is_comm_msg = False
                msg = "\n".join(commit_msg)
                msg = SIGN_OFF_PATTERN.sub("", msg)
                current_diff_payload.append(f"COMMIT_MSG: {msg}")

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
            elif is_comm_msg:
                commit_msg.append(line)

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


if __name__ == "__main__":
    owner, r = "vllm-project", "vllm"
    repo = f"../repos/{owner}__{r}.git"
    CACHE_FILE = f"{owner}__{r}_bm25_cache"
    os.remove("vllm-project__vllm_bm25_cache.dat")
    os.remove("vllm-project__vllm_bm25_cache.idx")
    with cProfile.Profile() as profile:
        preprocess_repository(f"../repos/{repo}", output_prefix=CACHE_FILE)
    results = pstats.Stats(profile)
    results.sort_stats(pstats.SortKey.TIME)
    results.print_stats()
