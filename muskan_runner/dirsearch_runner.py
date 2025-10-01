# muskan_runner/dirsearch_runner.py
import shutil, subprocess
from pathlib import Path

def run_dirsearch(target: str, outdir: str, threads: int = 8):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    out_file = out / "dirsearch.txt"
    if shutil.which("dirsearch"):
        cmd = ["dirsearch", "-u", target, "-e", "*", "-t", str(threads), "-o", str(out_file)]
    elif shutil.which("gobuster"):
        wordlist = "/usr/share/wordlists/dirb/common.txt"
        cmd = ["gobuster", "dir", "-u", target, "-w", wordlist, "-t", str(threads), "-o", str(out_file)]
    elif shutil.which("ffuf"):
        # basic ffuf fallback (needs a wordlist)
        wordlist = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
        cmd = ["ffuf", "-u", f"{target}/FUZZ", "-w", wordlist, "-o", str(out_file)]
    else:
        return {"error":"no dirsearch/gobuster/ffuf found"}
    try:
        subprocess.run(cmd, check=False, timeout=600)
        return {"out": str(out_file)}
    except Exception as e:
        return {"error": str(e)}
