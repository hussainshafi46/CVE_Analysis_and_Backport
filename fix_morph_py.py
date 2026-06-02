import os.path
from subprocess import Popen, PIPE, check_output

from tree_sitter import Language, Parser
import tree_sitter_python as tspy
import tree_sitter_c as tsc

# from llama_cpp import Llama
#
# # Load model. Verbose=False keeps pipeline logs clean.
# # For CPU execution, set n_gpu_layers=0. For 16GB VRAM, set n_gpu_layers=-1 to offload entirely.
# llm = Llama(
#     model_path="./models/deepseek-coder-7b-instruct-v1.5.Q4_K_M.gguf",
#     n_ctx=4096,
#     n_gpu_layers=-1
# )
#
# def llm_backport_fallback(old_code, patch_diff, language_context):
#     prompt = f"""<｜begin of sentence｜>You are an expert automated software engineering agent specializing in patch backporting.
# Task: Port the following patch into the older version of the code provided below. Maintain safety and language semantics.
#
# Language Context: {language_context}
#
# --- PATCH DIFF TO APPLY ---
# {patch_diff}
#
# --- OLD CODE BASE TARGET ---
# {old_code}
#
# --- BACKPORTED CODE ---
# Respond with ONLY the fully updated, valid source code block. Do not write explanations.
# """
#     response = llm(prompt, max_tokens=2048, stop=["<｜end of sentence｜>"], temperature=0.1)
#     return response['choices'][0]['text']


PY_LANG = Language(tspy.language())
C_LANG = Language(tsc.language())

SUPPORTED_EXT = {
    ".py", ".c"
}


def get_parser(ext):
    match ext:
        case ".py":
            return Parser(PY_LANG)
        case ".c":
            return Parser(C_LANG)
    return None


def get_change(commit_sha, file, repo_ctx="."):
    git_cmd = [
        "git", "-C", repo_ctx, "show",
        f"{commit_sha}:{file}"
    ]
    content_now = check_output(git_cmd, text=True, errors="ignore")
    git_cmd = [
        "git", "-C", repo_ctx, "show",
        f"{commit_sha}~1:{file}"
    ]
    content_before = check_output(git_cmd, text=True, errors="ignore")
    return content_now, content_before


def get_files_changed(commit_sha, repo_ctx="."):
    git_cmd = [
        "git", "-C", repo_ctx, "show",
        # "--all",
        "--format=", "--name-only",
        commit_sha
    ]
    files = check_output(git_cmd, text=True, errors="ignore").strip().split("\n")
    diff = [file for file in files if os.path.splitext(file)[1] in SUPPORTED_EXT]
    nodiff = [file for file in files if os.path.splitext(file)[1] not in SUPPORTED_EXT]
    files_changed = {"diff": {}, "nodiff": []}
    files_changed["nodiff"].extend(nodiff)
    for file in diff:
        files_changed["diff"][file] = get_change(commit_sha, file, repo_ctx=repo_ctx)
    return files_changed


if __name__ == "__main__":
    test_sha = "bfff9bcd1d185df794843a9a87aa784da0778baf"
    repo = "../repos/vllm-project__vllm.git"
    from rich import print

    z = get_files_changed(test_sha, repo)
    print(z["nodiff"])
    for i, (j, k) in z["diff"].items():
        print(i)
        print("+" * 50)
        print(j)
        print("+" * 50)
        print(k)
        print("=" * 50)

        ext = os.path.splitext(i)[1]
        parser = get_parser(ext)
        before = parser.parse(k.encode('utf-8'))
        after = parser.parse(j.encode('utf-8'))

        print(before)
        print("-"*50)
        print(after)
        print("_"*50)

        difference = before.changed_ranges(after)
        print(difference)
