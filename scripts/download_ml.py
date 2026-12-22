#!/usr/bin/env python3
"""Download the pinned corrected CICIDS2017 archive into ignored runtime data."""
import hashlib
from pathlib import Path
import sys
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ml.data import DATASET_URL

SIZE=343_549_013
SHA256='97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883'


def verify(path):
    if path.stat().st_size!=SIZE:return False
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()==SHA256


def main():
    target=ROOT/'data/ml/CICIDS2017_improved.zip';target.parent.mkdir(parents=True,exist_ok=True)
    if target.exists():
        if not verify(target):raise SystemExit('Existing ZIP does not match the pinned release. Preserve it separately before downloading.')
        print(f'Using verified local dataset: {target}');return
    partial=target.with_suffix('.zip.part');offset=partial.stat().st_size if partial.exists() else 0
    if offset==SIZE and verify(partial):partial.rename(target);print(target);return
    if offset>=SIZE:raise SystemExit('Partial file does not match release; move it separately before retry.')
    request=urllib.request.Request(DATASET_URL,headers={'Range':f'bytes={offset}-'} if offset else {})
    with urllib.request.urlopen(request,timeout=45) as response:
        resumed=offset>0 and response.status==206 and response.headers.get('Content-Range','').startswith(f'bytes {offset}-')
        if offset and not resumed:raise SystemExit('Server did not accept the resume range; preserve partial file before restarting.')
        with partial.open('ab' if resumed else 'wb') as handle:
            total=offset;next_report=((total//(32*1024*1024))+1)*32*1024*1024
            while True:
                chunk=response.read(1024*1024)
                if not chunk:break
                total+=len(chunk)
                if total>SIZE:raise ValueError('Download exceeds expected release size.')
                handle.write(chunk)
                if total>=next_report:
                    print(f'{total:,}/{SIZE:,} bytes',flush=True);next_report+=32*1024*1024
    if not verify(partial):raise SystemExit('Downloaded ZIP is incomplete or has a different SHA-256.')
    partial.rename(target);print(f'Verified: {target}')


if __name__=='__main__':main()
