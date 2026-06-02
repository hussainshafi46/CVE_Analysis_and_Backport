import cProfile
import io
import os
import pstats
import struct
import subprocess


PL_STOPWORDS = {
    b"include", b"import", b"from", b"if", b"then", b"else", b"do",
    b"while", b"def", b"define", b"elif", b"elsif", b"fun", b"func",
    b"int", b"float", b"char", b"string", b"case", b"match", b"self",
    b"return", b"try", b"finally", b"fi", b"ifdef", b"end", b"ifndef",
    b"goto", b"continue", b"break"
}

USELESS_EXTENSIONS = (
    b".rst",
    b".md",
    b".html",
    b".js",
)

INDEX_STRUCT = struct.Struct(">Q20sQQ")
INDEX_ROW_SIZE = INDEX_STRUCT.size


# -----------------------------------------------------------------------------
# FAST TOKENIZER (NO REGEX)
# -----------------------------------------------------------------------------
def extract_tokens(line: bytes):
    tokens = []

    token = bytearray()

    for c in line:

        if (
            65 <= c <= 90 or      # A-Z
            97 <= c <= 122 or     # a-z
            48 <= c <= 57 or      # 0-9
            c == 95 or            # _
            c == 45               # -
        ):

            # lowercase ASCII uppercase chars
            if 65 <= c <= 90:
                c += 32

            token.append(c)

        else:
            if len(token) > 2:
                t = bytes(token)

                if t not in PL_STOPWORDS:
                    tokens.append(t)

            token.clear()

    # flush tail token
    if len(token) > 2:
        t = bytes(token)

        if t not in PL_STOPWORDS:
            tokens.append(t)

    return tokens


# -----------------------------------------------------------------------------
# VERSION EXTRACTION (NO REGEX)
# -----------------------------------------------------------------------------
def extract_versions(line: bytes):
    versions = []

    in_quote = False
    current = bytearray()

    for c in line:

        if c == 34:  # "

            if in_quote:
                if len(current) > 2 and b"." in current:
                    versions.append(bytes(current))

                current.clear()

            in_quote = not in_quote

        elif in_quote:

            if (
                48 <= c <= 57 or  # 0-9
                c == 46           # .
            ):
                current.append(c)

    return versions


# -----------------------------------------------------------------------------
# CLEAN COMMIT MESSAGE
# -----------------------------------------------------------------------------
def clean_commit_line(line: bytes):

    stripped = line.strip()

    if not stripped:
        return b""

    lower = stripped.lower()

    if lower.startswith(b"signed-off-by:"):
        return b""

    if lower.startswith(b"co-authored-by:"):
        return b""

    return stripped


# -----------------------------------------------------------------------------
# FLUSH COMMIT
# -----------------------------------------------------------------------------
def flush_commit(
    f_dat,
    payload_buffer,
    current_hash,
    current_ts,
    raw_index_records
):

    if current_hash is None:
        return

    payload_bytes = payload_buffer.getvalue()

    if not payload_bytes:
        return

    offset = f_dat.tell()
    size = len(payload_bytes)

    f_dat.write(payload_bytes)

    bin_hash = bytes.fromhex(current_hash.decode())

    raw_index_records.append(
        (
            current_ts,
            bin_hash,
            offset,
            size
        )
    )


# -----------------------------------------------------------------------------
# MAIN
# -----------------------------------------------------------------------------
def preprocess_repository(
    repo_dir,
    output_prefix="git_bm25_cache",
    force=False
):

    idx_path = f"{output_prefix}.idx"
    dat_path = f"{output_prefix}.dat"

    if (
        not force and
        os.path.exists(idx_path) and
        os.path.exists(dat_path)
    ):
        print(
            "Binary index files exist. "
            "Skipping recreation. "
            "[Set force=True to recreate]"
        )
        return

    #
    # FIELD SEP = \x1f
    # RECORD SEP = \x1e
    #
    git_format = (
        "%x1e"
        "%H%x1f"
        "%ct%x1f"
        "%D%x1f"
        "%B"
    )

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

    # print(f"Baking index from {repo_dir}... Please wait.")

    raw_index_records = []

    process = subprocess.Popen(
        git_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=1024 * 1024,
    )

    current_hash = None
    current_ts = None

    skip_current_file = False
    inside_commit_message = False

    payload_buffer = io.BytesIO()

    with open(dat_path, "wb", buffering=1024 * 1024) as f_dat:

        for raw_line in process.stdout:

            #
            # NEW COMMIT
            #
            if raw_line.startswith(b"\x1e"):

                flush_commit(
                    f_dat,
                    payload_buffer,
                    current_hash,
                    current_ts,
                    raw_index_records
                )

                payload_buffer = io.BytesIO()

                skip_current_file = False
                inside_commit_message = True

                #
                # Parse metadata
                #
                meta = raw_line[1:].rstrip(b"\n").split(
                    b"\x1f",
                    3
                )

                current_hash = meta[0]

                current_ts = int(meta[1])

                current_tags = meta[2].strip()

                #
                # TAGS
                #
                if current_tags:
                    payload_buffer.write(b"TAGS: ")
                    payload_buffer.write(current_tags)
                    payload_buffer.write(b"\n")

                #
                # INITIAL COMMIT MESSAGE CHUNK
                #
                initial_msg = clean_commit_line(meta[3])

                if initial_msg:
                    payload_buffer.write(b"COMMIT_MSG: ")
                    payload_buffer.write(initial_msg)
                    payload_buffer.write(b"\n")

                continue

            #
            # MULTILINE COMMIT MESSAGE
            #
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

            #
            # FILE HEADER
            #
            if raw_line.startswith(b"diff --git "):

                parts = raw_line.strip().split(b" ")

                if len(parts) >= 4:

                    file_path = parts[3][2:]

                    skip_current_file = file_path.endswith(
                        USELESS_EXTENSIONS
                    )

                    if not skip_current_file:
                        payload_buffer.write(b"FILE: ")
                        payload_buffer.write(file_path)
                        payload_buffer.write(b"\n")

                continue

            #
            # SKIP JUNK FILES
            #
            if skip_current_file:
                continue

            #
            # HUNK HEADER
            #
            if raw_line.startswith(b"@@"):

                second = raw_line.find(b"@@", 2)

                if second != -1:

                    ctx = raw_line[second + 2:].strip()

                    if ctx:
                        payload_buffer.write(b"FUNCTION: ")
                        payload_buffer.write(ctx)
                        payload_buffer.write(b"\n")

                continue

            #
            # ADDITIONS ONLY
            #
            if (
                raw_line.startswith(b"+") and
                not raw_line.startswith(b"+++")
            ):

                clean_tokens = []

                #
                # versions
                #
                clean_tokens.extend(
                    extract_versions(raw_line)
                )

                #
                # identifiers
                #
                clean_tokens.extend(
                    extract_tokens(raw_line)
                )

                if clean_tokens:
                    payload_buffer.write(
                        b" ".join(clean_tokens)
                    )
                    payload_buffer.write(b"\n")

        #
        # FINAL FLUSH
        #
        flush_commit(
            f_dat,
            payload_buffer,
            current_hash,
            current_ts,
            raw_index_records
        )

    process.wait()

    #
    # CHRONOLOGICAL SORT
    #
    raw_index_records.sort(key=lambda x: x[0])

    with open(idx_path, "wb") as f_idx:

        for record in raw_index_records:
            f_idx.write(
                INDEX_STRUCT.pack(*record)
            )

    # print(
    #     f"Baking completed! "
    #     f"Generated {idx_path} and {dat_path}"
    # )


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
