#!/usr/bin/env python3
"""Fixed HTTP target, filtered Ethernet capture and passive Snort C in the mixed lab."""
import html
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import threading
import time

from mixed_workload import cases, TARGET, utc_now
from target_server import Handler

OUT=Path('/results')
SOURCES={socket.inet_aton(c['source_ip']) for c in cases()}
TARGET_BYTES=socket.inet_aton(TARGET)
MAX_CAPTURE=8*1024*1024


class MixedHandler(Handler):
    def do_POST(self):
        try:length=int(self.headers.get('Content-Length','0'))
        except ValueError:length=-1
        if not 0<=length<=8192:
            self.send_error(413);return
        value=self.rfile.read(length).decode('utf-8','replace')
        body=f'<!doctype html><title>Sentinel lab</title><p>{html.escape(value)}</p>'.encode()
        self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)));self.send_header('Content-Security-Policy',"default-src 'none'")
        self.end_headers();self.wfile.write(body)


def wanted(frame):
    # The owned bridge may carry host multicast. Retain only IPv4 frames between
    # the fixed lab target and one of the declared client sources.
    if len(frame)<34 or frame[12:14]!=b'\x08\x00':return False
    source,dest=frame[26:30],frame[30:34]
    return (source in SOURCES and dest==TARGET_BYTES) or (source==TARGET_BYTES and dest in SOURCES)


def capture(stop,ready,summary):
    try:
        with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024*1024)
            # Linux SO_TIMESTAMPNS, provided by the kernel even on Python builds
            # that do not expose the constant. Fall back to receive time if unavailable.
            timestamp_option=getattr(socket,'SO_TIMESTAMPNS',35)
            try:sock.setsockopt(socket.SOL_SOCKET,timestamp_option,1);kernel_time=True
            except OSError:kernel_time=False
            sock.bind(('eth0',0));sock.settimeout(.25)
            with (OUT/'mixed-capture.pcap').open('wb') as handle:
                handle.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1));handle.flush();ready.set()
                packets=0;ignored=0;kernel_frames=0
                while not stop.is_set():
                    try:frame,anc,_,_=sock.recvmsg(65535,128)
                    except socket.timeout:continue
                    if not wanted(frame):ignored+=1;continue
                    now=time.time_ns()
                    if kernel_time:
                        for level,kind,value in anc:
                            if level==socket.SOL_SOCKET and kind==timestamp_option and len(value)>=struct.calcsize('@ll'):
                                sec,nsec=struct.unpack_from('@ll',value);now=sec*1_000_000_000+nsec;kernel_frames+=1;break
                    if handle.tell()+16+len(frame)>MAX_CAPTURE:raise RuntimeError('Capture exceeded 8 MiB.')
                    sec,nsec=divmod(now,1_000_000_000)
                    handle.write(struct.pack('<IIII',sec,nsec//1000,len(frame),len(frame))+frame);packets+=1
                try:_,drops=struct.unpack('II',sock.getsockopt(263,6,8))
                except OSError:drops=None
                summary.update(packets=packets,ignored_frames=ignored,kernel_timestamp_frames=kernel_frames,socket_drops=drops)
    except Exception as exc:
        summary['error']=str(exc);stop.set();ready.set()


def sample(pid):
    stat=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
    ticks=int(stat[11])+int(stat[12])
    rss=next(int(line.split()[1]) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if line.startswith('VmRSS:'))
    return dict(epoch=time.time(),utc=utc_now(),cpu_seconds=ticks/os.sysconf('SC_CLK_TCK'),rss_kib=rss)


def main():
    os.umask(0o022)
    stop=threading.Event();ready=threading.Event();summary={};samples=[]
    def shutdown(*_):stop.set()
    signal.signal(signal.SIGINT,shutdown);signal.signal(signal.SIGTERM,shutdown)
    thread=threading.Thread(target=capture,args=(stop,ready,summary));thread.start()
    if not ready.wait(4) or summary.get('error'):raise RuntimeError(f'Capture failed: {summary}')
    http=ThreadingHTTPServer(('0.0.0.0',8080),MixedHandler)
    http_thread=threading.Thread(target=http.serve_forever,daemon=True);http_thread.start()
    env=dict(os.environ,SNORT_LUA_PATH='/home/snorty/snort3/etc/snort')
    command=['/home/snorty/snort3/bin/snort','-c','/work/sensor/snort-c.lua','-R','/work/sensor/improved.rules',
             '-i','eth0','--daq','pcap','--daq-var','no_promiscuous','-k','none','-A','alert_json','-l','/results','-m','022','-U']
    try:
        with (OUT/'snort-live.log').open('w') as log:
            process=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,env=env)
            try:
                time.sleep(2)
                if process.poll() is not None:raise RuntimeError('Snort exited before readiness.')
                (OUT/'ready.json').write_text(json.dumps(dict(ready_utc=utc_now(),sensor_pid=process.pid,interface='eth0')))
                started=time.monotonic()
                while not stop.is_set() and time.monotonic()-started<120:
                    if process.poll() is not None:raise RuntimeError('Snort exited before workload ended.')
                    samples.append(sample(process.pid));stop.wait(.25)
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    try:process.wait(timeout=8)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
                summary['snort_exit']=process.returncode
        if summary.get('error') or process.returncode!=0:raise RuntimeError(f'Mixed target failed: {summary}')
    finally:
        stop.set();http.shutdown();http.server_close();thread.join(timeout=4)
        (OUT/'resource-samples.json').write_text(json.dumps(samples,indent=2)+'\n')
        (OUT/'capture-summary.json').write_text(json.dumps(summary,indent=2)+'\n')


if __name__=='__main__':main()
