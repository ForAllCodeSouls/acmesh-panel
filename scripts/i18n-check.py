#!/usr/bin/env python3
"""v0.1.87 规则 50：三语键覆盖 CI 守门。

校验：
1. web/app.js 中 I18N / I18N_MORE 的 zh / en / ja 键集合完全一致；
2. web/index.html 中的 data-i18n 键均已在三种语言中定义；
3. 同一语言块内不存在重复键；
4. 失败时输出具体缺失项并返回非零退出码。
"""
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / 'web' / 'app.js'
HTML = ROOT / 'web' / 'index.html'
LANGS = ('zh', 'en', 'ja')


def extract_dict_keys(source: str, marker: str) -> dict[str, list[str]]:
    start = source.index(marker)
    brace = source.index('{', start)
    depth = 0
    end = brace
    for i in range(brace, len(source)):
        if source[i] == '{':
            depth += 1
        elif source[i] == '}':
            depth -= 1
            if depth == 0:
                end = i
                break
    block = source[brace:end + 1]
    result: dict[str, list[str]] = {}
    for lang in LANGS:
        m = re.search(r"\b" + lang + r"\s*:\s*\{", block)
        if not m:
            continue
        sub = block[m.end():]
        depth = 1
        stop = 0
        for i, ch in enumerate(sub):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    stop = i
                    break
        keys = re.findall(r"['\"]([^'\"]+)['\"]\s*:", sub[:stop])
        result[lang] = keys
    return result


def main() -> int:
    js = io.open(APP, encoding='utf-8').read()
    html = io.open(HTML, encoding='utf-8').read()
    errors: list[str] = []
    keys: dict[str, set[str]] = {l: set() for l in LANGS}

    for marker in ('const I18N =', 'const I18N_MORE ='):
        groups = extract_dict_keys(js, marker)
        for lang in LANGS:
            arr = groups.get(lang, [])
            if len(arr) != len(set(arr)):
                dups = sorted({k for k in arr if arr.count(k) > 1})
                errors.append(f'{marker} [{lang}] 重复键: {dups}')
            keys[lang].update(arr)

    base = keys['zh']
    for lang in LANGS[1:]:
        miss = sorted(base - keys[lang])
        extra = sorted(keys[lang] - base)
        if miss:
            errors.append(f'[{lang}] 缺失键({len(miss)}): {miss[:20]}')
        if extra:
            errors.append(f'[{lang}] 多余键({len(extra)}): {extra[:20]}')

    html_keys = set(re.findall(r'data-i18n="([^"]+)"', html))
    for lang in LANGS:
        miss = sorted(html_keys - keys[lang])
        if miss:
            errors.append(f'HTML data-i18n 在 [{lang}] 缺失({len(miss)}): {miss[:20]}')

    if errors:
        for e in errors:
            print('FAIL', e)
        return 1
    print(f'I18N_CHECK_OK langs=3 keys={len(base)} html_keys={len(html_keys)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
