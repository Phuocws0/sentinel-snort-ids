#!/usr/bin/env python3
"""Register a small, local PCAP with the matching Snort JSONL in a dataset."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.packets import MAX_CAPTURE, read_pcap, sha256
from backend.parsers import parse_jsonl
from backend.store import Store


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap',type=Path)
    parser.add_argument('alerts',type=Path)
    parser.add_argument('--dataset',default='lab')
    parser.add_argument('--year',type=int,required=True)
    parser.add_argument('--offset',required=True)
    parser.add_argument('--db',default=os.environ.get('SENTINEL_DB',str(ROOT/'data/sentinel.sqlite3')))
    args=parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,40}',args.dataset) or args.dataset=='demo':
        parser.error('Dataset phải hợp lệ và khác demo.')
    if args.pcap.stat().st_size>MAX_CAPTURE or args.alerts.stat().st_size>5_000_000:
        parser.error('PCAP tối đa 8 MiB; JSONL tối đa 5 MB.')
    try:
        data=args.pcap.read_bytes();raw=args.alerts.read_bytes()
        total,packets=read_pcap(data)
        rows,errors=parse_jsonl(raw.decode(),'snort',args.year,args.offset)
        if errors or not rows or not packets:
            raise ValueError(f'PCAP hoặc JSONL không đủ dữ liệu hợp lệ: {errors[:3]}')
        digest=sha256(data)
        Store(args.db).register_capture(args.dataset,digest,args.pcap.name,data,sha256(raw),rows)
    except (ValueError,OSError) as exc:
        parser.exit(2,f'{exc}\n')
    print(json.dumps(dict(dataset=args.dataset,pcap_sha256=digest,packets=total,alert_links=len(rows)),ensure_ascii=False))


if __name__=='__main__':main()
