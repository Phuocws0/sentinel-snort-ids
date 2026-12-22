#!/usr/bin/env python3
"""Harmless local HTTP target; reflects escaped text and never runs SQL or JS."""
import argparse
import html
from http.server import BaseHTTPRequestHandler,HTTPServer
from urllib.parse import urlparse,parse_qs


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed=urlparse(self.path)
        term=parse_qs(parsed.query).get('q',[''])[0]
        body=f'<!doctype html><html lang="vi"><meta charset="utf-8"><title>Sentinel Lab Target</title><h1>Snort IDS · Lab target</h1><p>HTTP target lành tính, chỉ chạy trong lab.</p><form action="/search"><label>Tìm kiếm <input name="q"></label><button>Tìm</button></form><p>{html.escape(term)}</p><a href="/lab-marker">Kiểm tra marker</a></html>'.encode()
        self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)));self.send_header('Content-Security-Policy',"default-src 'none'; form-action 'self'; base-uri 'none'");self.end_headers();self.wfile.write(body)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bind',default='127.0.0.1');p.add_argument('--port',type=int,default=8080)
    args=p.parse_args();print(f'Lab target http://{args.bind}:{args.port}',flush=True)
    HTTPServer((args.bind,args.port),Handler).serve_forever()
