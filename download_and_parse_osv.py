import os
import re
import sys
import json
import asyncio
from zipfile import ZipFile
from datetime import datetime
from concurrent.futures import ProcessPoolExecutor

import aiohttp
import requests
from rich.progress import track
from bs4 import BeautifulSoup

SIMPLE_DATE_FORMAT = "%Y-%m-%d"
COMMIT_REGEX = re.compile(r"https://github\.com/[\w\-.]+/[\w\-.]+/commit/([0-9a-fA-F]{7,64})")
OSV_ENDPOINT = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"

MAX_CONCURRENT_REQUESTS = 50
HEADERS = {
    "User-Agent": "Mozilla/5.0",
}


def iso2simple(iso_date):
    return datetime.fromisoformat(iso_date).strftime(SIMPLE_DATE_FORMAT)


# def validate_commit(package, entries):
#     valid_entries = []
#     with requests.Session() as session:
#         for entry in entries:
#             if session.head(entry['full_commit']).status_code == 200:
#                 valid_entries.append(entry)
#     return package, valid_entries
def extract_commit_date(html):
    soup = BeautifulSoup(html, "html.parser")
    tag = soup.find("relative-time")
    if not tag:
        return None
    dt = tag.get("datetime")
    if not dt:
        return None
    return iso2simple(dt)
async def validate_commit(session, semaphore, commit_url):
    async with semaphore:
        try:
            async with session.get(
                    commit_url,
                    allow_redirects=False,
                    timeout=15
            ) as resp:

                if resp.status != 200:
                    return commit_url, None

                html = await resp.text()

                commit_date = extract_commit_date(html)

                return commit_url, {
                    "exists": True,
                    "commit_date": commit_date,
                }

        except Exception:
            return commit_url, None

async def resolve_all_commits(commit_urls):
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
    connector = aiohttp.TCPConnector(
        limit=MAX_CONCURRENT_REQUESTS
    )

    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = [validate_commit(session, semaphore, url) for url in commit_urls]
        results = {}
        completed = 0
        total = len(tasks)
        for coro in asyncio.as_completed(tasks):
            url, metadata = await coro
            results[url] = metadata
            completed += 1
            if completed % 100 == 0:
                print(f"Validated {completed}/{total}")

        return results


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


if __name__ == "__main__":
    ECOSYSTEM = sys.argv[1]
    osv_zipfile = f"{ECOSYSTEM}.zip"

    if not os.path.exists(osv_zipfile):
        print("Downloading CVE dump...")
        with requests.get(OSV_ENDPOINT.format(ECOSYSTEM), stream=True) as r:
            r.raise_for_status()
            with open(osv_zipfile, 'wb') as f:
                for chunk in r.iter_content(chunk_size=8192):
                    f.write(chunk)

    results = {}
    all_commit_urls = set()

    with ZipFile(osv_zipfile, "r") as z:
        for file in track(z.namelist(), description="Iterating vulnerability entries..."):
            with z.open(file) as f:
                data = json.load(f)
                cve_details = data.get('details')

                # if no details available, we have nothing to search for. Skip
                if not cve_details: continue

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
                                best_matches.append(commit_url.group(0))
                if not best_matches and cve_details:
                    for commit_url in COMMIT_REGEX.finditer(cve_details):
                        best_matches.append(commit_url.group(0))

                # found some linked commit urls
                if best_matches:
                    for commit_url in best_matches:
                        # NoT all commits actually exist:
                        # eg: https://osv.dev/vulnerability/PYSEC-2021-91
                        # (https://github.com/Flask-Middleware/flask-security/commit/61d313150b5f620d0b800896c4f2199005e84b1f)
                        # if requests.head(m).status_code != 200:
                        #     continue
                        all_commit_urls.add(commit_url)
                        target = commit_url.split("/")[
                            4]  # may not be same as  the pkg name - eg. cve-2024-45399 indico/indico and indico/flask-multipass
                        fixed_on = "Unknown"
                        if target not in results:
                            results[target] = []
                        results[target].append({
                            "date": disclosure_date,
                            "fix": commit_url.split("/")[-1],
                            "full_commit": commit_url,
                            # NoT all commits actually exist: eg: https://osv.dev/vulnerability/PYSEC-2021-91 (https://github.com/Flask-Middleware/flask-security/commit/61d313150b5f620d0b800896c4f2199005e84b1f)
                            "desc": cve_details,
                            "fixed_on": fixed_on,  # fix this later
                            "aliases": aliases
                        })

    # Second pass. Filter out bad commits
    print(f"Resolving {len(all_commit_urls)} unique commits...")
    metadata_cache = asyncio.run(resolve_all_commits(all_commit_urls))

    filtered_results = {}
    for pkg, entries in results.items():
        valid_entries = []
        for entry in entries:
            metadata = metadata_cache.get(entry["full_commit"])
            if not metadata:
                continue
            entry["fixed_on"] = metadata["commit_date"]
            valid_entries.append(entry)
        if valid_entries:
            filtered_results[pkg] = valid_entries

    # generate test cases
    with open(f"{ECOSYSTEM}_test_cases.json", "w") as t:
        json.dump(filtered_results, t)
    print("DONE!")
