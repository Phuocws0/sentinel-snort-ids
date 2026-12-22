"""Exercise the real watcher process against an isolated temporary API."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request

ROOT=Path(__file__).resolve().parents[1]


def test_watcher_preserves_partial_lines_and_recovers_rotation(tmp_path):
    rows=(ROOT/'samples/snort-alerts.jsonl').read_text().splitlines()
    source=tmp_path/'alerts.jsonl';cursor=tmp_path/'cursor.json'
    source.write_text(rows[0]+'\n'+rows[1])
    listener=socket.socket();listener.bind(('127.0.0.1',0));port=listener.getsockname()[1];listener.close()
    base=f'http://127.0.0.1:{port}'
    env={**os.environ,'SENTINEL_DB':str(tmp_path/'watcher.sqlite3')}
    server=subprocess.Popen([sys.executable,'-m','uvicorn','backend.main:app','--host','127.0.0.1','--port',str(port)],
                            cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)

    def request(path):
        with urllib.request.urlopen(base+path,timeout=2) as response:return json.load(response)

    def watch_once():
        result=subprocess.run([sys.executable,'scripts/watch_log.py',str(source),'--dataset','watcherqa',
                               '--year','2026','--offset','+00:00','--url',base,'--once','--cursor',str(cursor)],
                              cwd=ROOT,capture_output=True,text=True,timeout=15)
        assert result.returncode==0,result.stdout+result.stderr
        payloads=[json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
        return payloads[-1] if payloads else None

    try:
        for _ in range(100):
            try:
                if request('/api/health')['status']=='ok':break
            except OSError:time.sleep(.05)
        else:raise AssertionError('Temporary API failed to start.')

        first=watch_once()
        assert first['accepted']==1
        assert json.loads(cursor.read_text())['position']==len((rows[0]+'\n').encode())
        with source.open('a') as handle:handle.write('\n')
        assert watch_once()['accepted']==1

        replacement=tmp_path/'rotated.jsonl';replacement.write_text(rows[2]+'\n');os.replace(replacement,source)
        assert watch_once()['accepted']==1
        assert watch_once() is None  # Idle poll does not re-send already consumed lines.

        snapshot=request('/api/snapshot?dataset=watcherqa')
        assert snapshot['stats']['alerts']==3
        sensor=snapshot['sensors'][0]
        assert sensor['mode']=='file-watcher' and sensor['reported_state']=='stopped' and sensor['fresh']
    finally:
        server.terminate();server.wait(timeout=10)
