#!/usr/bin/env python3
"""Run a harmless HTTP target, packet capture and Snort inside one isolated container."""
import json
import os
import signal
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime,timezone
from http.server import HTTPServer
from pathlib import Path
from target_server import Handler

out=Path('/results');out.mkdir(exist_ok=True)
stop=threading.Event();counter={'packets':0};process=None


def capture():
    sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));sock.bind(('eth0',0));sock.settimeout(.5)
    with (out/'live-capture.pcap').open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1));f.flush()
        while not stop.is_set():
            try:frame=sock.recv(65535)
            except socket.timeout:continue
            now=time.time();sec=int(now);usec=int((now-sec)*1e6)
            f.write(struct.pack('<IIII',sec,usec,len(frame),len(frame))+frame);counter['packets']+=1
        f.flush()
    sock.close()


def shutdown(*_):stop.set()


signal.signal(signal.SIGTERM,shutdown);signal.signal(signal.SIGINT,shutdown)
thread=threading.Thread(target=capture);thread.start()
http=HTTPServer(('0.0.0.0',8080),Handler)
http_thread=threading.Thread(target=http.serve_forever,daemon=True);http_thread.start()
env=dict(os.environ,SNORT_LUA_PATH='/home/snorty/snort3/etc/snort')
with (out/'snort-live.log').open('w') as log:
    command=['/home/snorty/snort3/bin/snort','-c','/work/sensor/snort.lua','-R','/work/sensor/local.rules','-i','eth0','--daq','pcap','--daq-var','no_promiscuous','-k','none','-A','alert_json','-l','/results','-m','022','-U']
    process=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,env=env)
    time.sleep(2)
    if process.poll() is not None:
        stop.set();thread.join();raise SystemExit('Snort exited before readiness; inspect snort-live.log')
    ready={'ready_utc':datetime.now(timezone.utc).isoformat(),'sensor_pid':process.pid,'interface':'eth0','capture':'live-capture.pcap','checksum_mode':'none (container offload; lab only)'}
    (out/'ready.json').write_text(json.dumps(ready,indent=2))
    while not stop.wait(.5):
        if process.poll() is not None:break
    process.send_signal(signal.SIGINT)
    try:process.wait(timeout=8)
    except subprocess.TimeoutExpired:process.kill();process.wait()
http.shutdown();thread.join(timeout=3)
(out/'capture-summary.json').write_text(json.dumps(dict(counter,snort_exit=process.returncode),indent=2))
