import sys
from pathlib import Path


def _selftest(src: str, out: str) -> int:
    from decompil import engines
    lines = []
    try:
        res = engines.analyze(Path(src), None, lambda *a: None, lambda s: lines.append("LOG " + s))
        lines.append(f"OK kind={res.kind} files={len(res.files)} elapsed={res.elapsed:.2f} report={res.report_rel}")
        sample = ""
        for rel, _ in res.files:
            if rel.endswith((".cs", ".py")) and "AssemblyInfo" not in rel:
                sample = rel
                break
        if sample:
            p = Path(res.result_dir) / sample
            lines.append("SAMPLE " + sample + " " + p.read_text(encoding="utf-8", errors="replace")[:300].replace("\n", " | "))
    except Exception as e:
        lines.append("FAIL " + repr(e))
    Path(out).write_text("\n".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--selftest":
        sys.exit(_selftest(sys.argv[2], sys.argv[3]))
    from decompil.ui import main
    sys.exit(main())
