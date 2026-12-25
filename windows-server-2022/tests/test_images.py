#!/usr/bin/env python3
"""Offline test of images/check.py and images/verdict.py: which practice-image runs may count as passed. usage: python test_images.py"""
import importlib.util, os, tempfile

IMAGES = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'images')


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(IMAGES, name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check(rows, env=None):
    """rows: None = no file came back"""
    for k in ('CONTROL', 'UPDATES'):
        os.environ.pop(k, None)
    os.environ.update(env or {})
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, 'guest'))
        if rows is not None:
            with open(os.path.join(d, 'guest', 'exitcodes.txt'), 'w') as f:
                f.write('\n'.join(rows) + '\n')
        rc, line = load('check').judge(d)
    for k in ('CONTROL', 'UPDATES'):
        os.environ.pop(k, None)
    return rc, line.split(':')[0].split(' ')[0]


def verdict(*results):
    with tempfile.TemporaryDirectory() as d:
        for i, r in enumerate(results):
            os.mkdir(os.path.join(d, str(i)))
            with open(os.path.join(d, str(i), 'result.txt'), 'w') as f:
                f.write(r)
        return load('verdict').judge(d)[0]


full = [f'{t}|0|0|ok|X.ps1' for t in ('audit-before', 'harden', 'audit-after', 'cleanup', 'harden-again')]
end = 'finished|0|0|ok|run.ps1'
updates = [f'{t}|0|0|ok|Update.ps1' for t in ('updates', 'updates-check')]
cases = [
    ('a full run', check(full + [end]), (0, 'tested')),
    ('nothing came back', check(None), (1, 'failed')),
    ('Harden refused to start', check(full[:1] + ['harden|3|0,2|UNEXPECTED|Harden.ps1'] + full[2:] + [end]), (1, 'failed')),
    ('a script ran into the time limit', check(full[:3] + ['cleanup|timeout|0|UNEXPECTED|Cleanup.ps1'] + full[4:] + [end]), (1, 'failed')),
    ('the guest stopped half way', check(full), (1, 'failed')),
    ('Harden never ran', check([r for r in full if not r.startswith('harden|')] + [end]), (1, 'failed')),
    ('no script at all', check([end]), (1, 'failed')),
    ('a control run', check([end], {'CONTROL': '1'}), (0, 'control')),
    ('updates only', check(updates + [end], {'UPDATES': 'only'}), (0, 'tested')),
    ('updates only, but nothing updated', check([end], {'UPDATES': 'only'}), (1, 'failed')),
    ('a workstation', check([r.replace('|0|0|ok|', '|3|0|REFUSED|') for r in full] + [end]), (0, 'refused')),
    ('one image tested', verdict('a: tested: harden=0'), 0),
    ('one passed, one failed', verdict('a: tested: harden=0', 'b: failed: harden ended with 3'), 1),
    ('zero images', verdict(), 1),
    ('only refused or control runs', verdict('a: refused: workstation', 'b: control run, no script was started'), 1),
]
bad = [f'FAIL  {n}: got {g}, expected {w}' for n, g, w in cases if g != w]
print('\n'.join(bad) or f'PASS test_images: {len(cases)} cases')
raise SystemExit(bool(bad))
