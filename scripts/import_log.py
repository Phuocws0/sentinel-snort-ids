#!/usr/bin/env python3
"""Import a local file into the loopback Sentinel API. No shell execution."""
import argparse
import json
import urllib.request
from pathlib import Path


def send(text,kind,dataset,year,offset,url):
    data=json.dumps({'text':text,'kind':kind,'dataset':dataset,'year':year,'offset':offset}).encode()
    request=urllib.request.Request(url.rstrip('/')+'/api/import',data=data,headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(request,timeout=30) as response:return json.load(response)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('file',type=Path)
    p.add_argument('--kind',choices=['snort','evaluation'],default='snort');p.add_argument('--dataset',default='lab')
    p.add_argument('--year',type=int,default=2026);p.add_argument('--offset',default='+07:00');p.add_argument('--url',default='http://127.0.0.1:8765')
    args=p.parse_args()
    result=send(args.file.read_text(),args.kind,args.dataset,args.year,args.offset,args.url)
    print(json.dumps(result,ensure_ascii=False,indent=2))
    if result.get('rejected'):raise SystemExit(2)


if __name__=='__main__':main()
