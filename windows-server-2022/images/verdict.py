#!/usr/bin/env python3
"""Last job of the practice-image test. usage: verdict.py <folder with result.txt files>
Every image is its own job, and a skipped one is green. This job makes sure that a run in which no image was tested is not."""
import glob, os, sys


def judge(folder):
    lines = [open(p, encoding='utf-8', errors='replace').read().strip()
             for p in sorted(glob.glob(os.path.join(folder, '**', 'result.txt'), recursive=True))]
    kinds = [l.split(': ', 1)[1].split(' ')[0].rstrip(':') for l in lines if ': ' in l]
    done = sum(k in ('tested', 'pulled') for k in kinds)
    failed = sum(k == 'failed' for k in kinds)
    if failed:
        return 1, f'{failed} image(s) failed, {done} passed', lines
    if not done:
        return 1, ('NOTHING WAS TESTED: no practice image ran the scripts. images/only.txt or the "only" input '
                   'chooses the images; "none" or a key that does not exist skips all of them.'), lines
    return 0, f'{done} image(s) passed', lines


if __name__ == '__main__':
    rc, text, lines = judge(sys.argv[1])
    print('\n'.join(lines))
    print(('::error title=Practice images::' if rc else '') + text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
            f.write(f'## {text}\n\n' + ''.join(f'- {l}\n' for l in lines))
    sys.exit(rc)
