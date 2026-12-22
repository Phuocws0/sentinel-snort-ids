#!/usr/bin/env python3
"""Single-source task state and generated Markdown status. Standard library only."""
import argparse
import fcntl
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
STATE=ROOT/'docs/project-state.json'


def validate(state):
    tasks=state['tasks']; ids=[t['id'] for t in tasks]
    if len(ids)!=len(set(ids)):raise ValueError('Task ID trùng')
    by_id={t['id']:t for t in tasks}
    for t in tasks:
        if t['status'] not in {'TODO','IN_PROGRESS','BLOCKED','DONE'}:raise ValueError('Status không hợp lệ')
        if any(d not in ids for d in t['depends_on']):raise ValueError('Dependency không tồn tại')
        if t['status']=='DONE' and (not t['evidence'] or any(by_id[d]['status']!='DONE' for d in t['depends_on'])):
            raise ValueError(f"{t['id']}: DONE thiếu evidence hoặc dependency")
        if t['status']=='BLOCKED' and not t.get('blocker'):raise ValueError('BLOCKED cần blocker')
        if t['status']=='IN_PROGRESS' and not t.get('owner'):raise ValueError('IN_PROGRESS cần owner')
    def visit(key,path):
        if key in path:raise ValueError('Dependency có chu kỳ')
        for dep in by_id[key]['depends_on']:visit(dep,path|{key})
    for key in ids:visit(key,set())


def render(state):
    completed=sum(t['status']=='DONE' for t in state['tasks'])
    lines=['# Tiến độ Sentinel', '', '<!-- GENERATED: python3 scripts/status.py render -->', '',
           f"Cập nhật UTC: **{state['updated_at']}**. Phạm vi: **{state['scope']}**.", '',
           f"**{completed}/{len(state['tasks'])} task hoàn tất** — đây là số task có nghiệm thu, không phải phần trăm chất lượng.", '',
           '| Task | Công việc | Trạng thái | Owner |', '|---|---|---|---|']
    for t in state['tasks']:lines.append(f"| {t['id']} | {t['title']} | {t['status']} | {t['owner'] or '—'} |")
    lines+=['','## Bằng chứng và blocker','']
    for t in state['tasks']:
        for e in t['evidence']:lines.append(f"- **{t['id']}**: {e}")
        if t.get('blocker'):lines.append(f"- **{t['id']} BLOCKED**: {t['blocker']}")
    lines+=['','Task definitions: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).',
            'Tiếp tục: [docs/HANDOFF.md](docs/HANDOFF.md).',
            'Nguồn trạng thái: [docs/project-state.json](docs/project-state.json).','']
    (ROOT/'STATUS.md').write_text('\n'.join(lines))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',nargs='?',default='show',choices=['show','validate','render','start','done','blocked'])
    p.add_argument('task',nargs='?');p.add_argument('--owner');p.add_argument('--evidence');p.add_argument('--reason')
    args=p.parse_args()
    with (ROOT/'.state.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        state=json.loads(STATE.read_text());validate(state)
        if args.action in {'start','done','blocked'}:
            task=next((t for t in state['tasks'] if t['id']==args.task),None)
            if not task:p.error('Task không tồn tại')
            if args.action=='start':
                if not args.owner:p.error('--owner bắt buộc')
                if task['status']=='DONE':p.error('Task đã DONE; tạo task sửa lỗi riêng hoặc điều chỉnh có giải thích')
                if task['status']=='IN_PROGRESS' and task['owner']!=args.owner:p.error('Task có owner khác')
                if any(next(t for t in state['tasks'] if t['id']==d)['status']!='DONE' for d in task['depends_on']):p.error('Dependency chưa DONE')
                task.update(status='IN_PROGRESS',owner=args.owner,blocker=None)
            elif args.action=='done':
                if not args.evidence:p.error('--evidence bắt buộc; ghi lệnh và kết quả thật')
                if task['status']!='IN_PROGRESS':p.error('Cần nhận task bằng start trước')
                task.update(status='DONE',blocker=None);task['evidence'].append(args.evidence)
            else:
                if not args.reason:p.error('--reason bắt buộc')
                task.update(status='BLOCKED',blocker=args.reason)
            state['updated_at']=datetime.now(timezone.utc).isoformat(timespec='seconds')
            validate(state)
            pending=STATE.with_suffix('.tmp');pending.write_text(json.dumps(state,ensure_ascii=False,indent=2)+'\n');os.replace(pending,STATE)
        if args.action!='validate':render(state)
        for t in state['tasks']:print(f"{t['id']:8} {t['status']:12} {t['owner'] or '-':12} {t['title']}")


if __name__=='__main__':main()
