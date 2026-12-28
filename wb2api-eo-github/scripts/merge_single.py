#!/usr/bin/env python3
"""把 src/ 下的多文件 Go 包合并成 cloud-functions/index.go（EO 只认单文件函数）。

- 跳过 *_test.go 与带 //go:build 的文件（dev.go 的 main 不能进生产包）
- 合并 import（保留别名），标准库在前
- 去掉 package 声明
"""
import re, pathlib, sys

root = pathlib.Path(__file__).resolve().parent.parent
src = root / "src"
out = root / "cloud-functions" / "[[default]].go"

files = ["config.go","store.go","store_pg.go","store_dsn.go","pool.go","checkin.go","auth.go","upstream.go","tlsfingerprint.go",
         "credit.go","tools.go","payload.go","sanitize.go","sse.go","responses.go","thinktag.go","body.go","messages.go","handler.go","index.go"]
# index.go（Handler 入口）来源名可能是 entry.go
if not (src/"index.go").exists() and (src/"entry.go").exists():
    files = [f for f in files if f != "index.go"] + ["entry.go"]

imports = {}   # path -> alias
bodies = []

for name in files:
    p = src / name
    if not p.exists():
        sys.exit(f"missing {p}")
    text = p.read_text()
    if "//go:build" in text.split("\n\n")[0]:
        sys.exit(f"{name} has build tag, excluded by list")
    # 去掉 package 行
    text = re.sub(r"^\s*package\s+\w+\s*$", "", text, count=1, flags=re.M)
    # import 块
    m = re.search(r"^import\s*\((.*?)^\)\s*$", text, flags=re.S|re.M)
    if m:
        block = m.group(1)
        for line in block.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            mm = re.match(r'^(?:(\w+)\s+)?"([^"]+)"$', line)
            if mm:
                alias, path = mm.group(1), mm.group(2)
                imports[path] = alias
            else:
                sys.exit(f"{name}: unparsed import line: {line}")
        text = text[:m.start()] + text[m.end():]
    else:
        m1 = re.search(r'^import\s+(?:(\w+)\s+)?"([^"]+)"\s*$', text, flags=re.M)
        if m1:
            imports[m1.group(2)] = m1.group(1)
            text = text[:m1.start()] + text[m1.end():]
    bodies.append(f"// ==================== {name} ====================\n" + text.strip() + "\n")

stdlib = sorted(p for p in imports if "." not in p.split("/")[0])
third = sorted(p for p in imports if p not in stdlib)

def imp_line(p):
    a = imports[p]
    return f'\t{a} "{p}"' if a else f'\t"{p}"'

lines = ["package main", "", "import ("]
lines += [imp_line(p) for p in stdlib]
if stdlib and third:
    lines.append("")
lines += [imp_line(p) for p in third]
lines += [")", ""]

out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(lines) + "\n" + "\n".join(bodies))
print(f"wrote {out} ({out.stat().st_size} bytes, {len(files)} files, {len(imports)} imports)")
