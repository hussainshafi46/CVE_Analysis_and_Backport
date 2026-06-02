import os
import re
import subprocess
import sys
import json
from zipfile import ZipFile
from datetime import datetime
from concurrent.futures import ProcessPoolExecutor

import requests
import pandas as pd
import seaborn as sns
from rich.progress import track
from matplotlib import pyplot as plt

SIMPLE_DATE_FORMAT = "%Y-%m-%d"
COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-.]+/[\w\-.]+/commit/([0-9a-fA-F]{7,64})")
OSV_ENDPOINT = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
MAPPING_FILE = "repo_mappings.json"
MAX_CONCURRENT_REQUESTS = 50
HEADERS = {
    "User-Agent": "Mozilla/5.0",
}

COLUMNS = [
    "alias",  # can be null
    "package",  # not null (target affected package)
    "description",  # can be null, not all files have a desc
    "date",  # earliest "possible" date of this vulnerability publication (refer: get_anchor_date())
    "vfcs",  # vulnerability fixing commits,
    # joined by a "|" (incase there are multiple) - the commit MUST be of the `package`
]


def iso2simple(iso_date):
    return datetime.fromisoformat(iso_date).strftime(SIMPLE_DATE_FORMAT)


def get_anchor_date(osv_dict):
    # try to get NVD date from GitHub-specific metadata
    db_spec = osv_dict.get('database_specific', {})
    nvd_date = db_spec.get('nvd_published_at')
    if nvd_date:
        return iso2simple(nvd_date)
    # fallback to standard OSV published date
    published = osv_dict.get('published')
    if published:
        # if it is a GHSA published in 2022 but aliases 2016/2017 CVE,
        # the 'published' date is likely an import date
        year = int(published.split("-")[0])
        if any(alias.startswith("CVE-") for alias in osv_dict.get("aliases", [])):
            # could be an import date. Fallback to CVE years
            cve_aliases = list(sorted(alias for alias in osv_dict.get("aliases") if alias.startswith("CVE-")))
            cve_alias_year = int(cve_aliases[0].split("-")[1])  # extract CVE year
            if cve_alias_year < year:  # referencing an older CVE
                return f"{cve_alias_year}-12-31"  # last date of that year
        return iso2simple(published)
    return None


def find_commit_date(repo_key, commits):
    """
    Probably the most inefficient block of code I have written, but I'm too tired to optimize.
    Anyways, it's a one time job. Meh
    """
    if not os.path.exists(repo_key) or not commits:
        return {}

    r1 = {}
    r2 = {}
    # Chunk commits to avoid OS command line limits (ARG_MAX)
    chunk_size = 200
    for i in range(0, len(commits), chunk_size):
        chunk = commits[i:i + chunk_size]
        try:
            # Force standard git date format style via --date=default
            cmd = ["git", "-C", repo_key, "log", "--all", "--format=%H|%cd", "--date=short"]
            logs = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()

            if not logs:
                continue

            for line in track(logs.splitlines(), f"Extracting for repo {repo_key}"):
                if "|" not in line:
                    continue
                sh, ts = line.split("|", 1)
                # dt_obj = datetime.strptime(ts.rstrip(), "%a %b %d %H:%M:%S %Y %z")

                # Reconstruct original repository URL accurately
                parts = os.path.basename(repo_key).replace(".git", "").split("__")
                own, repo = parts[0], parts[1]
                r1[sh] = f"https://github.com/{own}/{repo}/commit/{sh}"
                # r2[sh] = dt_obj.strftime(SIMPLE_DATE_FORMAT)
                r2[sh] = ts
        except subprocess.CalledProcessError:
            continue
    results = {}
    bad_comm = set()
    for comm in commits:
        if comm not in r1:
            bad_comm.add(comm)
            continue
        results[r1[comm]] = r2[comm]
    for comm in bad_comm:
        for k in r1:
            if k.startswith(comm):  # 7 digit sha maybe?
                z = r1[k].split("/")
                z.pop()
                z.append(comm)
                results["/".join(z)] = r2[k]
    return results


def resolve_repo(owner, repo):
    '''
    I have my repos cloned as: owner__repo.git
    I have no way to map older names which redirect to the newer ones
    example:
    https://github.com/pytorchlightning/pytorch-lightning -> https://github.com/Lightning-AI/pytorch-lightning
    https://github.com/mindsdb/mindsdb -> https://github.com/mindsdb/minds-platform

    I need to build a mapping for missing links
    '''
    url = f"https://github.com/{owner}/{repo}"

    try:
        r = requests.head(
            url,
            allow_redirects=True,
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"},
        )

        if r.status_code == 200:
            parts = r.url.rstrip("/").split("/")
            return parts[-2].lower(), parts[-1].lower()

    except requests.RequestException:
        # some repos are gone!! Lost in the abyss
        # maybe only God can bring it back. I'm no God
        # example: https://github.com/kiorky/SOAPpy
        return None, None

    return owner.lower(), repo.lower()


if __name__ == "__main__":
    ECOSYSTEM = sys.argv[1]
    osv_zipfile = f"{ECOSYSTEM}.zip"

    df1_rows = []
    df2_rows = []

    if not os.path.exists(osv_zipfile):
        print("Downloading CVE dump...")
        with requests.get(OSV_ENDPOINT.format(ECOSYSTEM), stream=True) as r:
            r.raise_for_status()
            with open(osv_zipfile, 'wb') as f:
                for chunk in r.iter_content(chunk_size=8192):
                    f.write(chunk)

    batch_find_urls = []

    with ZipFile(osv_zipfile, "r") as z:
        for file in track(z.namelist(), description="Iterating vulnerability entries..."):
            with z.open(file) as f:
                data = json.load(f)
                cve_details = data.get('details')

                disclosure_date = get_anchor_date(data)
                # target package affected
                pkg = data['affected'][0]['package']['name']
                # include 'filename' with other aliases. keep sorted for duplicate filtering
                aliases = "/".join(sorted(data.get('aliases', []) + [os.path.basename(file)]))

                best_matches = []
                references = data.get('references', [])
                for ref in references:
                    url = ref.get('url', '')
                    if "github.com" in url and "/commit/" in url:
                        if COMMIT_REGEX.search(url):
                            # safety check...just in case multiple URLs stitched together
                            for commit_url in COMMIT_REGEX.finditer(url):
                                if commit_url.group(0).split("/")[4].lower() \
                                        == pkg.lower():  # skip generic cpython fixes
                                    best_matches.append(commit_url.group(0))
                if not best_matches and cve_details:
                    for commit_url in COMMIT_REGEX.finditer(cve_details):
                        if commit_url.group(0).split("/")[4].lower() == pkg.lower():  # skip generic cpython fixes
                            best_matches.append(commit_url.group(0))

                df1_rows.append({
                    "alias": aliases,
                    "package": pkg,
                    "description": cve_details,
                    "date": disclosure_date,
                    "vfcs": "|".join(best_matches)
                })

                if best_matches:
                    for url in best_matches:
                        df2_rows.append({
                            "alias": aliases,
                            "package": pkg,
                            "description": cve_details,
                            "date": disclosure_date,
                            "vfcs": url,
                        })
                        batch_find_urls.append(url)
                else:
                    df2_rows.append({
                        "alias": aliases,
                        "package": pkg,
                        "description": cve_details,
                        "date": disclosure_date,
                        "vfcs": None
                    })
    df1 = pd.DataFrame(df1_rows, columns=COLUMNS)
    # df2 = pd.DataFrame(df2_rows, columns=COLUMNS)
    df1.to_csv("compact_vuln_dataset.csv", index=False)
    # df2.to_csv("expanded_vuln_dataset.csv", index=False)

    bp = {}
    for url in track(set(batch_find_urls), "Grouping URLs for batch search"):
        url_parts = url.split("/")
        if len(url_parts) < 5:
            continue
        own, repo = url_parts[3], url_parts[4]
        key = f"{own}__{repo}".lower()
        ctx = f"../repos/{key}.git"
        if ctx not in bp:
            bp[ctx] = []
        bp[ctx].append(url_parts[-1])

    processed = {}
    with ProcessPoolExecutor(max_workers=os.cpu_count()) as ex:
        fut = {ex.submit(find_commit_date, k, bp[k]): k for k in bp}
        for f in track(fut, description="Extracting Git commit dates..."):
            try:
                processed.update(f.result())
            except Exception as e:
                print(f"Error processing a repo worker: {e}")

    # for k, v in processed.items():
    #     print(v, k)
    rows_to_nuke = []
    for i, j in enumerate(df2_rows):
        if not j['vfcs']:
            df2_rows[i]['commit_date'] = None
        else:
            comm = j['vfcs'].rstrip("/").lower()
            df2_rows[i]['commit_date'] = processed.get(comm)
            if processed.get(comm) is None:
                # print(i + 1, j['vfcs'])
                rows_to_nuke.append((i, j['vfcs']))
    rows_indices = set()
    mapping = {}
    if os.path.exists(MAPPING_FILE):
        with open(MAPPING_FILE) as f:
            mapping = json.load(f)
    for i, j in rows_to_nuke:
        owner, repo = j.split("/")[3:5]
        if not mapping.get(f"{owner}__{repo}.git".lower()):
            redirect_owner, redirect_repo = resolve_repo(owner, repo)
        else:
            redirect_owner, redirect_repo = mapping.get(f"{owner}__{repo}.git".lower()).rstrip(".git").split("__")
        if not redirect_owner or not redirect_repo:
            # kaboom this row
            rows_indices.add(i)
        else:
            mapping[f"{owner}__{repo}.git".lower()] = f"{redirect_owner}__{redirect_repo}.git".lower()
            lookup = j.replace(f"{owner}/{repo}", f"{redirect_owner}/{redirect_repo}")
            if not processed.get(lookup):
                rows_indices.add(i)
            else:
                df2_rows[i]['commit_date'] = processed.get(lookup)
    for x in rows_indices:
        print(x, df2_rows[x]['vfcs'])
    with open(MAPPING_FILE, "w") as f:
        json.dump(mapping, f)

    # nuke those indices
    # df2_rows = [row for i, row in enumerate(df1_rows) if i not in rows_indices]
    for row in df2_rows:
        print("->", row['commit_date'])
    df2 = pd.DataFrame(df2_rows, columns=COLUMNS + ['commit_date'])
    df2.to_csv("expanded_vuln_dataset.csv", index=False)
