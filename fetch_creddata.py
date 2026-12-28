"""Fetch only the CredData files that have labels, then let CredData's own code obfuscate them."""
import csv, hashlib, json, os, pathlib, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

root = pathlib.Path(__file__).parent / "corpora" / "CredData"
os.chdir(root)
sys.path.insert(0, str(root))
import download_data as cred
from obfuscate_creds import obfuscate_creds

ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}

def git(cwd, *args, **kw):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, env=ENV, check=True,
                          capture_output=True, timeout=600, **kw).stdout

def fetch(item):
    repo_id, url = item
    dest = root / "tmp" / repo_id
    if (dest / ".done").exists():
        return None
    try:
        rows = csv.DictReader(open(f"meta/{cred.get_new_repo_id(repo_id)}.csv"))
        wanted = {row["FileID"] for row in rows}
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q")
        git(dest, "fetch", "-q", "--depth", "1", "--filter=blob:none", url, repo_id[:40])
        git(dest, "config", "remote.origin.url", url)
        git(dest, "config", "remote.origin.promisor", "true")
        paths = git(dest, "ls-tree", "-r", "-z", "--name-only", repo_id[:40]).split(b"\0")
        keep = [p for p in paths if p and hashlib.sha256(p).hexdigest()[:8] in wanted]
        if keep:
            git(dest, "checkout", "-q", repo_id[:40], "--pathspec-from-file=-", "--pathspec-file-nul",
                input=b"\0".join(b":(literal)" + p for p in keep))
        (dest / ".done").touch()
    except Exception as error:
        return f"{url}: {getattr(error, 'stderr', b'') or error}"

if __name__ == "__main__":
    snapshot = json.load(open("snapshot.json"))
    (root / "tmp").mkdir(exist_ok=True)
    with ThreadPoolExecutor(12) as pool:
        errors = [e for e in pool.map(fetch, snapshot.items()) if e]
    print("fetch errors", len(errors), *[str(e)[:200] for e in errors], sep="\n")
    missing = cred.move_files(snapshot, "data")
    print("repos dropped", len(missing), missing)
    obfuscate_creds("meta", "data", 0)
    shutil.move("data", root.parent / "labelled")
    shutil.rmtree("tmp")
    print("DONE")
