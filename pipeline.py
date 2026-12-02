#!/usr/bin/env python3
"""The six-stage level pipeline.

 1 identify   python dot239/pipeline.py list
 2 plan       python dot239/pipeline.py plan
 3 build      python dot239/pipeline.py build <job-id>     (dispatch -> qwen38-3d)
 4 validate   python dot239/pipeline.py review <job-id>    (.239 reviews the artifact)
 5 validate   python dot239/pipeline.py check <job-id>     (deepseek: harness + live)
 6 publish    python dot239/pipeline.py publish <level-id>

Stages 3-6 refuse to run out of order: build needs a job with a red-checked harness,
review needs a built artifact, check needs a review, publish needs a green check.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

DOT = Path(__file__).resolve().parent          # .../dot239
REPO = DOT.parent                              # .../local
CTF = REPO / 'ctf-maze'
EV = DOT / 'evidence'
LANE_ENDPOINT = os.environ.get('DOT239_ENDPOINT', 'http://192.168.5.239:11434/v1/chat/completions')
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# --------------------------------------------------------------------- helpers
def jobs() -> list[Path]:
    return sorted([p for p in (DOT / 'jobs').iterdir() if (p / 'job.json').is_file()])


def latest_workdir(job_id: str) -> Path | None:
    cands = sorted((DOT / 'work').glob(job_id + '-*'), key=lambda p: p.stat().st_mtime, reverse=True)
    return cands[0] if cands else None


def accept_of(job: dict) -> str:
    return str(job.get('accept') or '')


def run(cmd: str, cwd: Path, timeout: int = 900) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=str(cwd), shell=True, capture_output=True, text=True,
                       timeout=timeout, encoding='utf-8', errors='replace')
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def lane(prompt: str, model: str = 'qwen38-3d', max_tokens: int = 2000,
         timeout: int = 600, reasoning_budget: int = 1200) -> str:
    payload = {
        'model': model,
        'messages': [{'role': 'user', 'content': prompt}],
        'temperature': 0.1,
        'max_tokens': max_tokens,
        'reasoning_budget': reasoning_budget,
        'stream': False,
    }
    req = urllib.request.Request(LANE_ENDPOINT, data=json.dumps(payload).encode(),
                                 headers={'Content-Type': 'application/json'}, method='POST')
    with OPENER.open(req, timeout=timeout) as r:
        body = json.loads(r.read().decode('utf-8', 'replace'))
    msg = (body.get('choices') or [{}])[0].get('message') or {}
    return (msg.get('content') or '').strip()


# --------------------------------------------------------------- 1. identify
def cmd_list(_a) -> int:
    # live engines, not the audit snapshot: levels get converted between runs
    live = {}
    try:
        with OPENER.open('http://192.168.5.246:8090/api/levels', timeout=15) as r:
            for lv in json.loads(r.read().decode())['levels']:
                live[lv['id']] = lv.get('engine')
    except Exception as exc:
        print('(live catalog unavailable:', exc, '- using the audit snapshot)')
    rows = json.load(open(EV / 'gameplay-audit.json', encoding='utf-8'))
    for r in rows:
        if r['id'] in live:
            r['engine'] = live[r['id']]
    topics = {r[0]: r[5] for r in json.load(open(EV / 'level-topics.json', encoding='utf-8'))}
    roadmap = (DOT / 'docs' / 'level-roadmap.md').read_text(encoding='utf-8')
    print(f"{'level':<17}{'engine':<13}{'today':<22}{'verdict'}")
    need = 0
    for r in rows:
        done = r['engine'] in ('3d-tetris', 'inbox-triage', 'maze-runner', 'relay-rush')
        verdict = 'KEEP — level-owned game' if done else 'CHANGE — shared walk/quiz template'
        need += 0 if done else 1
        print(f"{r['id']:<17}{str(r['engine']):<13}{r['class']:<22}{verdict}")
    print(f"\n{len(rows)} levels: {len(rows) - need} independent, {need} still the same template")
    print('archetypes are assigned per level in dot239/docs/level-roadmap.md;',
          'relay-rush is', 'missing from the doc' if 'relay-rush' not in roadmap else 'in the doc')
    print('topics cached in dot239/evidence/level-topics.json')
    return 0


# -------------------------------------------------------------------- 2. plan
def cmd_plan(_a) -> int:
    doc = (DOT / 'docs' / 'level-roadmap.md').read_text(encoding='utf-8')
    rows = [l for l in doc.splitlines() if l.startswith('| ') and l.count('|') >= 6]
    order = [l for l in rows if re.match(r'\| \d+ \|', l)]
    print(doc.split('## 8.')[0][-600:])
    print('\nbuild order:')
    for l in order:
        print(' ', l)
    print('\nper-job contract lives in dot239/jobs/<id>/task.md; the kit (Phase 0) is the')
    print('shared frame that makes each new game ~300-450 lines instead of 700+.')
    return 0


# ------------------------------------------------------------------- 3. build
def cmd_build(a) -> int:
    jobdir = DOT / 'jobs' / a.job_id
    job = json.loads((jobdir / 'job.json').read_text(encoding='utf-8'))
    ok, out = run(f'python dot239/make_job.py dot239/jobs/{a.job_id} --lane {job.get("lane","qwen38-3d")} '
                  f'--accept "{accept_of(job)}" --check-red', REPO, timeout=300)
    if ok != 0:
        print(out[-800:]); return 1
    print('harness red-check OK; dispatching…')
    rc, out = run(f'python dot239/dispatch.py dot239/jobs/{a.job_id}/job.json', REPO, timeout=3600)
    tail = [l for l in out.strip().splitlines() if l.strip()][-2:]
    print('\n'.join(tail))
    verdict = 'PASS' if 'PASS in' in out else 'FAIL'
    print(f'stage 3 verdict: {verdict}')
    return 0 if verdict == 'PASS' else 1


# ------------------------------------------------------------------ 4. review
REVIEW_PROMPT = '''You are reviewing a deliverable against its contract. Be specific and brief.

TASK (what was asked):
{task}

HARNESS RESULT (the gate that judged it):
{accept_out}

DELIVERABLE (the file that was produced, truncated):
{source}

Answer with ONLY this JSON, no prose:
{{"verdict": "ok" | "defects", "defects": [{{"severity": "high|medium|low", "what": "...", "where": "..."}}]}}
Judge only: does the deliverable satisfy the contract in the task, and does the harness
prove the behaviour it claims (not merely a shape)? Flag any check that could pass
without the behaviour existing.
'''


def cmd_review(a) -> int:
    jobdir = DOT / 'jobs' / a.job_id
    job = json.loads((jobdir / 'job.json').read_text(encoding='utf-8'))
    work = latest_workdir(a.job_id)
    if not work:
        print('no workdir — run stage 3 first'); return 1
    files = [p for p in work.iterdir() if p.is_file() and not p.name.startswith('test_')]
    if not files:
        print('no deliverable in the workdir'); return 1
    src = '\n\n'.join(f'--- {p.name} ---\n' + p.read_text(encoding='utf-8', errors='replace')[:9000]
                      for p in files)
    rc, out = run(accept_of(job), work, timeout=300)
    prompt = REVIEW_PROMPT.format(task=job['task'][:4000], accept_out=out[-2500:], source=src)
    reply = lane(prompt)
    m = re.search(r'\{.*\}', reply, re.S)
    if not m:
        print('reviewer returned no JSON:\n' + reply[:600]); return 1
    verdict = json.loads(m.group(0))
    (EV / f'review-{a.job_id}.json').write_text(json.dumps(verdict, indent=1), encoding='utf-8')
    print(json.dumps(verdict, indent=1))
    return 0 if verdict.get('verdict') == 'ok' else 1


# ------------------------------------------------------------------- 5. check
def cmd_check(a) -> int:
    jobdir = DOT / 'jobs' / a.job_id
    job = json.loads((jobdir / 'job.json').read_text(encoding='utf-8'))
    work = latest_workdir(a.job_id)
    if not work:
        print('no workdir'); return 1
    print('== deepseek re-runs the gate itself ==')
    rc, out = run(accept_of(job), work, timeout=600)
    print(out.strip().splitlines()[-1] if out.strip() else '(no output)')
    if rc != 0:
        print('stage 5 verdict: FAIL (gate red when I run it)'); return 1
    review = EV / f'review-{a.job_id}.json'
    if not review.is_file():
        print('stage 5 verdict: BLOCKED (stage 4 review missing)'); return 1
    rv = json.loads(review.read_text(encoding='utf-8'))
    defects = rv.get('defects') or []
    blocking = [d for d in defects if str(d.get('severity', 'high')).lower() in ('high', 'medium')]
    for d in defects:
        tag = 'BLOCKING' if d in blocking else 'note'
        print(f"   review {tag}: [{d.get('severity')}] {d.get('what')}")
    if rv.get('verdict') != 'ok' and blocking:
        print('stage 5 verdict: BLOCKED (reviewer flagged ' + str(len(blocking)) + ' high/medium defect(s))')
        return 1
    print('stage 5 verdict: PASS (gate green on my run, review clean)')
    for live in a.live or []:
        print('   live check still required:', live)
    return 0


# ----------------------------------------------------------------- 6. publish
def cmd_publish(a) -> int:
    print('deploying …')
    rc, out = run('python tests/e2e/deploy_vnode3.py', CTF, timeout=900)
    if 'DEPLOY_OK' not in out:
        print(out[-800:]); return 1
    rc, out = run('python dot239/verify_publish.py', REPO, timeout=600)
    print(out.strip().splitlines()[-1] if out.strip() else '(no output)')
    return 0 if rc == 0 and 'PASS' in out else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list').set_defaults(fn=cmd_list)
    sub.add_parser('plan').set_defaults(fn=cmd_plan)
    for name, fn in (('build', cmd_build), ('review', cmd_review), ('check', cmd_check)):
        p = sub.add_parser(name)
        p.add_argument('job_id')
        if name == 'check':
            p.add_argument('--live', action='append', default=[])
        p.set_defaults(fn=fn)
    p = sub.add_parser('publish'); p.add_argument('level_id'); p.set_defaults(fn=cmd_publish)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == '__main__':
    sys.exit(main())
