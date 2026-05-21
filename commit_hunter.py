import os
import re
import sys
import json
import logging
import warnings
import subprocess
from datetime import datetime, timedelta
from concurrent.futures import as_completed, ProcessPoolExecutor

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

print("DONE")

