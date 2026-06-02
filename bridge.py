import ctypes
import os
import sys

# Define fixed-size lengths mirroring the C struct configurations perfectly
MAX_REFS = 512
MAX_MSG = 4096
MAX_PATCH = 16384


# Replicate the tight `#pragma pack(push, 1)` layout structure perfectly
class GitCommitRecord(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("commit_hash", ctypes.c_char * 40),
        ("timestamp", ctypes.c_uint64),
        ("refs", ctypes.c_char * MAX_REFS),
        ("message", ctypes.c_char * MAX_MSG),
        ("patch", ctypes.c_char * MAX_PATCH)
    ]


# Define the prototype for the callback function pointer
COMMIT_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(GitCommitRecord))


def python_commit_receiver(record_ptr):
    """
    Invoked instantly by C whenever a commit is resolved inside the stream.
    """
    if not record_ptr:
        return

    record = record_ptr.contents

    # Safely convert fixed byte buffers to Python strings
    commit_sha = record.commit_hash.decode('utf-8', errors='ignore')
    timestamp = record.timestamp
    refs = record.refs.decode('utf-8', errors='ignore')
    message = record.message.decode('utf-8', errors='ignore')
    patch = record.patch.decode('utf-8', errors='ignore')

    # Print streaming output diagnostics to terminal
    print(f"--- [Commit parsed by C: {commit_sha[:7]}] ---")
    print(f"Timestamp: {timestamp}")
    print(f"Refs     : {refs.strip()}")
    print(f"Message  : {message.splitlines()[0] if message else ''}")
    print(f"Patch Lines: {len(patch.splitlines())}\n")


def call_c_preprocess(repo_dir: str, output_prefix: str, force_index: bool):
    # Determine OS platform dynamic library extension rules
    lib_name = "./libgitparser.so" if sys.platform != "win32" else "./libgitparser.dll"
    lib_path = os.path.abspath(lib_name)

    # Windows explicit path security resolution fixes
    if sys.platform == "win32":
        os.add_dll_directory(os.path.dirname(lib_path))
        git_lib = ctypes.CDLL(lib_path, winmode=0)
    else:
        git_lib = ctypes.CDLL(lib_path)

    # Set argument and return type definitions safely
    git_lib.preprocess_repository.argtypes = [
        ctypes.c_char_p,  # repo_dir
        ctypes.c_char_p,  # output_prefix
        ctypes.c_bool,  # force_index
        COMMIT_CALLBACK  # callback function pointer
    ]
    git_lib.preprocess_repository.restype = ctypes.c_int

    # Cast parameters to proper types
    c_repo_dir = repo_dir.encode('utf-8')
    c_output_prefix = output_prefix.encode('utf-8')
    c_force_index = ctypes.c_bool(force_index)
    c_callback = COMMIT_CALLBACK(python_commit_receiver)

    # Trigger high-speed processing
    result = git_lib.preprocess_repository(c_repo_dir, c_output_prefix, c_force_index, c_callback)
    if result != 0:
        print(f"Execution completed with status code: {result}")

if __name__ == "__main__":
    # Test call targeting execution paths
    call_c_preprocess(
        repo_dir="../repos/vllm-project__vllm.git",
        output_prefix="vllm-project__vllm_bm25_cache",
        force_index=True
    )
