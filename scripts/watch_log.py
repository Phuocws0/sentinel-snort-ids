#!/usr/bin/env python3
"""Follow complete JSONL lines with rotation/truncation handling and durable cursor."""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from import_log import send


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('file',type=Path)
    p.add_argument('--dataset',default='lab');p.add_argument('--year',type=int,default=2026);p.add_argument('--offset',default='+07:00')
    p.add_argument('--url',default='http://127.0.0.1:8765');p.add_argument('--once',action='store_true')
    p.add_argument('--cursor',type=Path,default=Path('data/inbox/watch-cursor.json'));args=p.parse_args()
    sensor_id='file-watcher-'+args.dataset[:25]
    def heartbeat(state,message):
        payload=json.dumps(dict(sensor_id=sensor_id,dataset=args.dataset,reported_state=state,mode='file-watcher',message=message)).encode()
        request=urllib.request.Request(args.url.rstrip('/')+'/api/sensors/heartbeat',data=payload,headers={'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(request,timeout=5):pass
        except urllib.error.URLError as exc:print(f'Heartbeat chưa gửi: {exc}',flush=True)
    args.cursor.parent.mkdir(parents=True,exist_ok=True)
    cursor=json.loads(args.cursor.read_text()) if args.cursor.exists() else {}
    signature={'file':str(args.file.resolve()),'dataset':args.dataset,'year':args.year,'offset':args.offset,'url':args.url}
    if cursor.get('signature')!=signature:cursor={}
    try:
        last_heartbeat=0
        while True:
            if time.monotonic()-last_heartbeat>=5:
                heartbeat('watching','Theo dõi file log; heartbeat không chứng minh tiến trình Snort đang chạy.')
                last_heartbeat=time.monotonic()
            if args.file.exists():
                stat=args.file.stat();identity=[stat.st_dev,stat.st_ino]
                offset=cursor.get('position',0) if cursor.get('identity')==identity and stat.st_size>=cursor.get('position',0) else 0
                with args.file.open('rb') as f:
                    f.seek(offset);chunk=f.read(1_000_000)
                end=chunk.rfind(b'\n')+1
                if end:
                    try:
                        text=chunk[:end].decode('utf-8')
                        result=send(text,'snort',args.dataset,args.year,args.offset,args.url)
                        print(json.dumps(result,ensure_ascii=False),flush=True)
                        cursor={'signature':signature,'identity':identity,'position':offset+end}
                        pending=args.cursor.with_suffix('.tmp');pending.write_text(json.dumps(cursor));os.replace(pending,args.cursor)
                    except (urllib.error.URLError,UnicodeError) as exc:
                        print(f'Chưa tăng cursor: {exc}',flush=True)
                        if args.once:raise SystemExit(1)
                elif len(chunk)==1_000_000:
                    raise SystemExit('Dòng quá dài hoặc file không phải JSONL; chưa tăng cursor.')
            if args.once:break
            time.sleep(2)
    except KeyboardInterrupt:pass
    finally:heartbeat('stopped','Watcher đã dừng; cursor được giữ để tiếp tục.')


if __name__=='__main__':main()
