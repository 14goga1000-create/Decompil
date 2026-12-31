from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import pefile

try:
    import capstone
except Exception:
    capstone = None

APP_DIR = Path(__file__).resolve().parent.parent
FROZEN = bool(getattr(sys, "frozen", False))
RES_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR)) if FROZEN else APP_DIR
TOOLS_DIR = RES_DIR / "tools"
ILSPY_DIR = TOOLS_DIR / "ilspycmd"
PYINSTXTTRACTOR = TOOLS_DIR / "pyinstxtractor" / "pyinstxtractor_ng.py"
PYCDC_DIR = TOOLS_DIR / "pycdc"
PYCDC = PYCDC_DIR / "pycdc.exe"
PYCDAS = PYCDC_DIR / "pycdas.exe"

PYINSTALLER_MAGIC = b"MEI\014\013\012\013\016"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

MACHINE_NAMES = {
    0x14C: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0xAA64: "ARM64",
    0x1C0: "ARM",
    0x1C4: "ARMv7 (Thumb-2)",
    0x200: "IA64",
}
SUBSYSTEM_NAMES = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    7: "POSIX",
    9: "Windows CE",
    10: "EFI",
    11: "Xbox",
    12: "Windows Boot",
    14: "Xbox Code Catalog",
}
RESOURCE_NAMES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}


class Cancelled(Exception):
    pass


class EngineError(Exception):
    pass


@dataclass
class AnalysisResult:
    file_path: Path
    kind: str
    kind_label: str
    result_dir: Path
    elapsed: float
    files: list[tuple[str, int]]
    report_rel: str = "report.txt"
    stats: dict = field(default_factory=dict)


def human_size(n: int) -> str:
    n = float(n)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            if unit == "Б":
                return f"{int(n)} {unit}"
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} ГБ"


def _decode(data: bytes) -> str:
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        for enc in ("cp1251", "cp866", "latin-1"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                continue
    return data.decode("utf-8", "replace")


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)


def _clean_output(text: str) -> str:
    return _strip_ansi(text).replace("\r\n", "\n").replace("\r", "\n").strip()


def _work_root() -> Path:
    override = os.environ.get("DECOMPIL_WORK")
    if override:
        root = Path(override)
    elif FROZEN:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        root = Path(base) / "Decompil" / "work"
    else:
        root = APP_DIR / ".work"
    root.mkdir(parents=True, exist_ok=True)
    return root


def cleanup_old_work(days: int = 7) -> None:
    try:
        root = _work_root()
        now = time.time()
        for item in root.iterdir():
            if item.is_dir() and now - item.stat().st_mtime > days * 86400:
                shutil.rmtree(item, ignore_errors=True)
    except Exception:
        pass


def _safe_stem(name: str) -> str:
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return (name or "file")[:60]


def _hash_file(path: Path, cancel: threading.Event | None = None, progress=None) -> str:
    h = hashlib.sha256()
    total = max(path.stat().st_size, 1)
    done = 0
    with open(path, "rb") as f:
        while True:
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if progress:
                progress(-1, f"Хеширование… {min(100, int(done * 100 / total))}%")
    return h.hexdigest()


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def find_dotnet() -> str | None:
    bundled = TOOLS_DIR / "dotnet" / "dotnet.exe"
    candidates = [
        str(bundled) if bundled.is_file() else None,
        shutil.which("dotnet"),
        r"C:\Program Files\dotnet\dotnet.exe",
        r"C:\Program Files (x86)\dotnet\dotnet.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\dotnet\dotnet.exe"),
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


def run_process(
    cmd: list[str],
    cwd: Path | str | None = None,
    timeout: float = 300.0,
    cancel: threading.Event | None = None,
) -> tuple[int, str, str]:
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PYTHONUTF8", "1")
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env["DOTNET_NOLOGO"] = "1"
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=CREATE_NO_WINDOW,
            env=env,
        )
    except OSError as e:
        raise EngineError(f"Не удалось запустить процесс: {e}")
    started = time.monotonic()
    while True:
        try:
            out, err = proc.communicate(timeout=0.12)
            break
        except subprocess.TimeoutExpired:
            if cancel is not None and cancel.is_set():
                try:
                    proc.kill()
                    proc.communicate(timeout=2)
                except Exception:
                    pass
                raise Cancelled()
            if time.monotonic() - started > timeout:
                try:
                    proc.kill()
                    proc.communicate(timeout=2)
                except Exception:
                    pass
                raise EngineError(f"Превышено время ожидания ({int(timeout)} с)")
    return proc.returncode, _clean_output(_decode(out)), _clean_output(_decode(err))


def detect_file(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise EngineError("Файл не найден")
    size = path.stat().st_size
    if size == 0:
        return {"kind": "raw", "label": "Пустой файл", "machine": None, "dotnet": False, "pyi": False}
    with open(path, "rb") as f:
        head = f.read(262144)
        tail_len = min(size, 131072)
        if size > tail_len:
            f.seek(-tail_len, os.SEEK_END)
        tail = f.read(tail_len)

    suffix = path.suffix.lower()
    is_pyc = suffix in (".pyc", ".pyo") or (
        len(head) >= 16 and head[2:4] == b"\r\n" and head[0] < 0x40 and head[1] < 0x40 and head[:2] != b"MZ"
    )
    if is_pyc:
        return {"kind": "pyc", "label": "Python bytecode (.pyc)", "machine": None, "dotnet": False, "pyi": False}

    is_pe = len(head) >= 0x40 and head[:2] == b"MZ"
    machine = None
    dotnet = False
    pe_ok = False
    if is_pe:
        try:
            pe = pefile.PE(data=head, fast_load=True)
            try:
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
            except Exception:
                pass
            machine = pe.FILE_HEADER.Machine
            dirs = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
            dotnet = len(dirs) > 14 and getattr(dirs[14], "VirtualAddress", 0) != 0
            pe_ok = True
            pe.close()
        except Exception:
            pe_ok = False

    pyi = PYINSTALLER_MAGIC in tail
    upx = b"UPX0" in head and b"UPX1" in head if pe_ok else False

    if pyi:
        arch = {"x64": 0x8664, "x86": 0x14C}.get("", None)
        return {"kind": "python", "label": "Python · PyInstaller", "machine": machine, "dotnet": False, "pyi": True, "upx": upx, "is_pe": pe_ok}
    if dotnet:
        return {"kind": "dotnet", "label": "C# / .NET", "machine": machine, "dotnet": True, "pyi": False, "upx": upx, "is_pe": True}
    if pe_ok:
        arch = {0x8664: "x64", 0x14C: "x86", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARM"}.get(machine, "")
        label = "Нативный PE" + (f" · {arch}" if arch else "")
        if upx:
            label += " · UPX"
        return {"kind": "native", "label": label, "machine": machine, "dotnet": False, "pyi": False, "upx": upx, "is_pe": True}
    if is_pe:
        return {"kind": "native", "label": "PE (заголовок повреждён)", "machine": None, "dotnet": False, "pyi": False, "upx": False, "is_pe": True}
    label = "Двоичный файл"
    if head[:4] in (b"\x7fELF",):
        label = "ELF (Linux)"
    elif head[:2] == b"PK":
        label = "ZIP-архив"
    return {"kind": "raw", "label": label, "machine": None, "dotnet": False, "pyi": False, "upx": False, "is_pe": False}


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


def _string_lines(raw: bytes, min_len: int = 5, limit: int = 250000) -> tuple[list[tuple[int, str]], bool]:
    results: list[tuple[int, str]] = []
    truncated = False
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for m in pat.finditer(raw):
        results.append((m.start(), m.group().decode("ascii", "replace")))
        if len(results) >= limit:
            truncated = True
            break
    if not truncated:
        pat16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in pat16.finditer(raw):
            results.append((m.start(), m.group().decode("utf-16le", "replace")))
            if len(results) >= limit:
                truncated = True
                break
    results.sort(key=lambda x: x[0])
    return results, truncated


def _write_strings(raw: bytes, out_file: Path, limit: int = 250000) -> tuple[int, bool]:
    strings, truncated = _string_lines(raw, 5, limit)
    lines = [f"0x{off:08X}  {s}" for off, s in strings]
    if truncated:
        lines.append(f"; ... список обрезан (лимит {limit} строк)")
    _write_text(out_file, "\n".join(lines) + ("\n" if lines else ""))
    return len(strings), truncated


def _pe_basic_lines(pe) -> list[str]:
    lines = []
    try:
        opt = pe.OPTIONAL_HEADER
        machine = pe.FILE_HEADER.Machine
        magic = "PE32+" if opt.Magic == 0x20B else "PE32"
        ts = pe.FILE_HEADER.TimeDateStamp
        try:
            ts_s = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            ts_s = str(ts)
        lines.append(f"Формат: {magic}, архитектура: {MACHINE_NAMES.get(machine, hex(machine))}")
        lines.append(f"Время компиляции (TimeDateStamp): {ts_s}")
        lines.append(f"Точка входа (RVA): 0x{opt.AddressOfEntryPoint:08X}")
        lines.append(f"ImageBase: 0x{opt.ImageBase:016X}")
        lines.append(f"Подсистема: {SUBSYSTEM_NAMES.get(opt.Subsystem, str(opt.Subsystem))}")
        lines.append(f"Версия компоновщика: {opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}")
        dll_chars = opt.DllCharacteristics
        flags = []
        if dll_chars & 0x0040:
            flags.append("DYNAMIC_BASE (ASLR)")
        if dll_chars & 0x0100:
            flags.append("NX_COMPAT (DEP)")
        if dll_chars & 0x0080:
            flags.append("HIGH_ENTROPY_VA")
        if dll_chars & 0x0400:
            flags.append("NO_SEH")
        if flags:
            lines.append("DllCharacteristics: " + ", ".join(flags))
    except Exception as e:
        lines.append(f"PE-заголовки: частично не разобраны ({e})")
    return lines


def _pe_sections_lines(pe) -> list[str]:
    lines = []
    try:
        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("utf-8", "replace")
            chars = []
            if sec.Characteristics & 0x20000000:
                chars.append("X")
            if sec.Characteristics & 0x40000000:
                chars.append("R")
            if sec.Characteristics & 0x80000000:
                chars.append("W")
            try:
                ent = sec.get_entropy()
            except Exception:
                ent = 0.0
            lines.append(
                f"  {name:<9} VA=0x{sec.VirtualAddress:08X} VSize=0x{sec.Misc_VirtualSize:<8X} "
                f"Raw=0x{sec.SizeOfRawData:<8X} Entropy={ent:5.2f} {' '.join(chars) or '-'}"
            )
    except Exception as e:
        lines.append(f"  не удалось прочитать секции ({e})")
    return lines


def _pe_imports(pe) -> list[tuple[str, list[str]]]:
    result = []
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("utf-8", "replace") if isinstance(entry.dll, bytes) else str(entry.dll)
            funcs = []
            for imp in entry.imports:
                name = imp.name.decode("utf-8", "replace") if imp.name else f"ord_{imp.ordinal}"
                funcs.append(name)
            result.append((dll, funcs))
    except Exception:
        pass
    return result


def _pe_exports(pe) -> list[tuple[int, str, int]]:
    result = []
    try:
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if exp is not None:
            for sym in exp.symbols:
                name = sym.name.decode("utf-8", "replace") if sym.name else ""
                result.append((sym.ordinal, name, sym.address))
    except Exception:
        pass
    return result


def _resource_leaf_count(directory) -> int:
    count = 0
    try:
        for entry in directory.entries:
            if getattr(entry, "directory", None) is not None:
                count += _resource_leaf_count(entry.directory)
            else:
                count += 1
    except Exception:
        pass
    return count


def _find_resource_leaf(directory, target_id: int):
    try:
        for entry in directory.entries:
            if getattr(entry, "id", None) == target_id and getattr(entry, "data", None) is not None:
                return entry
            if getattr(entry, "directory", None) is not None:
                found = _find_resource_leaf(entry.directory, target_id)
                if found is not None:
                    return found
    except Exception:
        pass
    return None


def _pe_resources(pe, result_dir: Path) -> tuple[list[str], list[str]]:
    summary = []
    extras = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return summary, extras
    try:
        for entry in root.entries:
            type_id = entry.id
            type_name = RESOURCE_NAMES.get(type_id, str(type_id) if type_id is not None else str(entry.name))
            if getattr(entry, "directory", None) is not None:
                leaves = _resource_leaf_count(entry.directory)
                summary.append(f"  {type_name}: {leaves}")
                if type_id == 24:
                    leaf = _find_resource_leaf(entry.directory, 1) or _find_resource_leaf(entry.directory, 0)
                    if leaf is not None:
                        try:
                            d = leaf.data.struct
                            data = pe.get_data(d.OffsetToData, d.Size)
                            text = data.decode("utf-8-sig", "replace")
                            _write_text(result_dir / "resources" / "manifest.xml", text)
                            extras.append("resources/manifest.xml")
                        except Exception:
                            pass
                elif type_id == 16:
                    try:
                        data_parts = []
                        for e2 in entry.directory.entries:
                            if getattr(e2, "directory", None) is not None:
                                for e3 in e2.directory.entries:
                                    if getattr(e3, "data", None) is not None:
                                        d = e3.data.struct
                                        data_parts.append(pe.get_data(d.OffsetToData, d.Size))
                        if data_parts:
                            blob = b"".join(data_parts)
                            names = []
                            for m in re.finditer(rb"(?:[\x20-\x7e]\x00){2,}", blob):
                                s = m.group().decode("utf-16le", "replace").strip()
                                if s and s not in names:
                                    names.append(s)
                            if names:
                                _write_text(result_dir / "resources" / "version_info.txt", "\n".join(names) + "\n")
                                extras.append("resources/version_info.txt")
                    except Exception:
                        pass
    except Exception:
        pass
    return summary, extras


def _guess_language(pe, raw: bytes, imports: list[tuple[str, list[str]]], sections: list[str]) -> list[str]:
    guesses = []
    sec_names = [s.lower() for s in sections]
    if any(n.startswith("upx") for n in sec_names):
        guesses.append("UPX (файл упакован)")
    if any(n in (".gopclntab", ".go.buildinfo") for n in sec_names) or b"Go build ID:" in raw:
        guesses.append("Go")
    if b"rustc/" in raw or b"/rustc/" in raw or b"rust_eh_personality" in raw or ".rustc" in sec_names:
        guesses.append("Rust")
    if b"__pyinstaller" in raw.lower() or b"pyi-" in raw.lower():
        guesses.append("PyInstaller bootloader")
    if any("python3" in dll.lower() for dll, _ in imports):
        guesses.append("Python DLL (python3xx.dll)")
    if b"Borland" in raw or b"Embarcadero" in raw:
        guesses.append("Delphi / C++ Builder")
    if b"GCC: (" in raw or b"mingw" in raw.lower():
        guesses.append("MinGW (GCC)")
    if b"Rich" in raw[:4096] or b"Microsoft Visual C++" in raw:
        guesses.append("MSVC (C/C++)")
    if not guesses:
        guesses.append("C/C++ или другой нативный компилятор")
    return guesses


def _disasm_native(pe, raw: bytes, result_dir: Path, machine: int) -> tuple[list[str], int]:
    notes = []
    if capstone is None:
        return ["capstone не установлен — дизассемблирование пропущено"], 0
    if machine == 0x8664:
        arch, mode, addr_w = capstone.CS_ARCH_X86, capstone.CS_MODE_64, 16
    elif machine == 0x14C:
        arch, mode, addr_w = capstone.CS_ARCH_X86, capstone.CS_MODE_32, 8
    elif machine == 0xAA64:
        arch, mode, addr_w = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, 16
    elif machine in (0x1C0, 0x1C4):
        arch, mode, addr_w = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM, 8
    else:
        return [f"архитектура {MACHINE_NAMES.get(machine, hex(machine))} не поддержана для дизассемблирования"], 0
    try:
        md = capstone.Cs(arch, mode)
        md.detail = False
    except Exception as e:
        return [f"не удалось инициализировать capstone ({e})"], 0

    disasm_dir = result_dir / "disasm"
    disasm_dir.mkdir(parents=True, exist_ok=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    total_insns = 0

    def fmt(ins) -> str:
        hexbytes = " ".join(f"{b:02X}" for b in ins.bytes)
        text = ins.mnemonic + ((" " + ins.op_str) if ins.op_str else "")
        return f"{ins.address:0{addr_w}X}  {hexbytes:<24}  {text}"

    def dump_region(code: bytes, va: int, max_insns: int, max_bytes: int) -> tuple[list[str], int, bool]:
        code = code[:max_bytes]
        out_lines = []
        count = 0
        for ins in md.disasm(code, va):
            out_lines.append(fmt(ins))
            count += 1
            if count >= max_insns:
                return out_lines, count, True
        return out_lines, count, False

    # Секции с кодом
    used_names = set()
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):
            continue
        if sec.SizeOfRawData == 0:
            continue
        raw_start = sec.PointerToRawData
        raw_end = min(len(raw), raw_start + sec.SizeOfRawData)
        if raw_start >= len(raw) or raw_end <= raw_start:
            continue
        raw_name = sec.Name.rstrip(b"\x00").decode("utf-8", "replace") or "section"
        base_name = re.sub(r"[^A-Za-z0-9_.-]", "_", raw_name)
        fname = base_name
        idx = 2
        while fname.lower() in used_names:
            fname = f"{base_name}_{idx}"
            idx += 1
        used_names.add(fname.lower())
        sec_bytes = raw[raw_start:raw_end]
        va = image_base + sec.VirtualAddress
        lines, count, limit_hit = dump_region(sec_bytes, va, 25000, 256 * 1024)
        if count == 0:
            continue
        header = [
            f"; Decompil — дизассемблирование секции {raw_name}",
            f"; VA=0x{va:0{addr_w}X}, файл=0x{raw_start:X}, размер=0x{len(sec_bytes):X}",
            f"; показано инструкций: {count}" + (" (достигнут лимит)" if limit_hit else ""),
            "",
        ]
        _write_text(disasm_dir / f"{fname}.asm", "\n".join(header + lines) + "\n")
        total_insns += count

    # Точка входа
    try:
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        for sec in pe.sections:
            size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if sec.VirtualAddress <= ep_rva < sec.VirtualAddress + size:
                delta = ep_rva - sec.VirtualAddress
                off = sec.PointerToRawData + delta
                if off < len(raw):
                    va = image_base + ep_rva
                    lines, count, limit_hit = dump_region(raw[off:off + 65536], va, 1500, 32 * 1024)
                    if count:
                        header = [
                            "; Decompil — дизассемблирование с точки входа",
                            f"; RVA=0x{ep_rva:08X}, VA=0x{va:0{addr_w}X}",
                            f"; показано инструкций: {count}" + (" (достигнут лимит)" if limit_hit else ""),
                            "",
                        ]
                        _write_text(disasm_dir / "entry.asm", "\n".join(header + lines) + "\n")
                        total_insns += count
                break
    except Exception as e:
        notes.append(f"не удалось дизассемблировать точку входа ({e})")

    return notes, total_insns


def _native_report(
    path: Path,
    size: int,
    sha: str,
    pe,
    raw: bytes,
    result_dir: Path,
    progress,
    cancel: threading.Event,
    fallback_note: str | None = None,
) -> dict:
    machine = pe.FILE_HEADER.Machine
    arch = {0x8664: "x64", 0x14C: "x86", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARM"}.get(machine, "")
    base = [
        "Decompil — отчёт о декомпиляции",
        "=" * 34,
        f"Файл: {path}",
        f"Размер: {size} байт ({human_size(size)})",
        f"SHA-256: {sha}",
        "Тип: Нативный PE" + (f" · {arch}" if arch else ""),
    ]

    imports = _pe_imports(pe)
    exports = _pe_exports(pe)
    sections_names = []
    try:
        sections_names = [s.Name.rstrip(b"\x00").decode("utf-8", "replace") for s in pe.sections]
    except Exception:
        pass
    guesses = _guess_language(pe, raw, imports, sections_names)

    lines = list(base)
    lines.append(f"Предполагаемый язык / упаковка: {', '.join(guesses)}")
    if fallback_note:
        lines.append(f"Примечание: .NET-декомпиляция не удалась ({fallback_note}); выполнен нативный разбор.")
    lines.append("")
    lines.append("[PE-заголовки]")
    lines.extend(_pe_basic_lines(pe))
    lines.append("")
    lines.append("[Секции]")
    lines.extend(_pe_sections_lines(pe))
    lines.append("")

    # Импорты
    lines.append(f"[Импорты] DLL: {len(imports)}, функций: {sum(len(f) for _, f in imports)} (подробнее в imports.txt)")
    if imports:
        imp_lines = ["Decompil — импорты", "=" * 34, ""]
        for dll, funcs in imports:
            imp_lines.append(f"[{dll}]")
            for fn in funcs:
                imp_lines.append(f"  {fn}")
            imp_lines.append("")
        _write_text(result_dir / "imports.txt", "\n".join(imp_lines))
        for dll, funcs in imports[:8]:
            lines.append(f"  {dll}: {len(funcs)}")
        if len(imports) > 8:
            lines.append(f"  … ещё {len(imports) - 8} DLL")
    lines.append("")

    # Экспорты
    if exports:
        lines.append(f"[Экспорты] {len(exports)}")
        exp_lines = ["Decompil — экспорты", "=" * 34, "", f"{'Ordinal':>8}  {'RVA':<10}  Имя"]
        for ordinal, name, rva in exports:
            rva_val = rva if isinstance(rva, int) else 0
            exp_lines.append(f"{ordinal:>8}  0x{rva_val:08X}  {name}")
        _write_text(result_dir / "exports.txt", "\n".join(exp_lines) + "\n")
        lines.append("")
    else:
        lines.append("[Экспорты] нет")
        lines.append("")

    # Отпечаток подписи / отладка
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        if sec_dir.VirtualAddress and sec_dir.Size:
            lines.append(f"[Цифровая подпись] присутствует, {sec_dir.Size} байт (Authenticode)")
    except Exception:
        pass
    try:
        dbg = getattr(pe, "DIRECTORY_ENTRY_DEBUG", [])
        for d in dbg:
            if getattr(d.struct, "Type", 0) == 2:
                p = d.entry.PdbFileName.decode("utf-8", "replace").rstrip("\x00")
                if p:
                    lines.append(f"[PDB] {p}")
    except Exception:
        pass

    # Ресурсы
    progress(-1, "Извлечение ресурсов…")
    res_summary, res_extras = _pe_resources(pe, result_dir)
    if res_summary:
        lines.append("[Ресурсы]")
        lines.extend(res_summary)
        if res_extras:
            lines.append("  извлечено: " + ", ".join(res_extras))
    else:
        lines.append("[Ресурсы] нет")
    lines.append("")

    # Overlay
    try:
        overlay_off = pe.get_overlay_data_start_offset()
    except Exception:
        overlay_off = None
    if overlay_off is not None and overlay_off < len(raw):
        ov = raw[overlay_off:]
        lines.append(f"[Overlay] {len(ov)} байт (offset 0x{overlay_off:X}, энтропия {_entropy(ov[:65536]):.2f})")
        lines.append("")

    # Строки
    if cancel.is_set():
        raise Cancelled()
    progress(-1, "Извлечение строк…")
    if len(raw) > 300 * 1024 * 1024:
        lines.append("[Строки] файл больше 300 МБ — анализировались только первые 300 МБ")
        strings_count, truncated = _write_strings(raw[:300 * 1024 * 1024], result_dir / "strings.txt")
    else:
        strings_count, truncated = _write_strings(raw, result_dir / "strings.txt")
    lines.append(f"[Строки] {strings_count}" + (" (лимит)" if truncated else "") + " — strings.txt")
    lines.append("")

    # Дизассемблирование
    if cancel.is_set():
        raise Cancelled()
    progress(-1, "Дизассемблирование…")
    dis_notes, insns = _disasm_native(pe, raw, result_dir, machine)
    if insns:
        lines.append(f"[Дизассемблирование] {insns} инструкций — см. disasm/")
    for n in dis_notes:
        lines.append(f"[Дизассемблирование] {n}")
    lines.append("")
    lines.append("Примечание: для нативных PE-файлов исходный код не восстанавливается —")
    lines.append("показаны заголовки, секции, импорты/экспорты, ресурсы, строки и дизассемблирование.")
    lines.append("Для .NET используйте декомпилятор ILSpy (встроен), для Python — PyInstaller/pycdc (встроены).")
    lines.append("")
    lines.append(f"Уровень предупреждений PE: {len(pe.get_warnings())}")
    for w in pe.get_warnings()[:10]:
        lines.append(f"  - {w}")

    _write_text(result_dir / "report.txt", "\n".join(lines) + "\n")
    progress(-1, "Готово")
    return {"type": "Нативный PE", "guesses": guesses, "strings": strings_count}


def engine_native(
    path: Path,
    result_dir: Path,
    size: int,
    sha: str,
    progress,
    cancel: threading.Event,
    fallback_note: str | None = None,
):
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except Exception as e:
        raise EngineError(f"Не удалось разобрать PE-файл: {e}")
    try:
        raw = bytes(pe.__data__)
        return _native_report(path, size, sha, pe, raw, result_dir, progress, cancel, fallback_note)
    finally:
        try:
            pe.close()
        except Exception:
            pass


def engine_dotnet(
    path: Path,
    result_dir: Path,
    size: int,
    sha: str,
    progress,
    cancel: threading.Event,
) -> dict:
    dotnet = find_dotnet()
    if not dotnet or not (ILSPY_DIR / "ilspycmd.dll").is_file():
        raise EngineError("Не найден .NET runtime или встроенный ILSpy (tools/ilspycmd)")

    pe_lines = []
    pe_warnings = []
    try:
        pe = pefile.PE(str(path), fast_load=False)
        pe_lines = _pe_basic_lines(pe)
        pe_lines.append("")
        pe_lines.append("Секции:")
        pe_lines.extend(_pe_sections_lines(pe))
        pe_warnings = list(pe.get_warnings())
        pe.close()
    except Exception as e:
        pe_lines = [f"PE-заголовки не разобраны: {e}"]

    source_dir = result_dir / "source"
    source_dir.mkdir(parents=True, exist_ok=True)
    progress(-1, "Декомпиляция .NET (ILSpy)…")
    cmd = [
        dotnet,
        str(ILSPY_DIR / "ilspycmd.dll"),
        "--disable-updatecheck",
        "-p",
        "-o",
        str(source_dir),
        str(path),
    ]
    rc, out, err = run_process(cmd, timeout=600, cancel=cancel)
    cs_files = list(source_dir.rglob("*.cs"))
    proj_files = list(source_dir.rglob("*.csproj"))

    attempt_notes = []
    if rc != 0 or not cs_files:
        # Вторая попытка: без режима проекта
        alt_dir = result_dir / "source_single"
        alt_dir.mkdir(parents=True, exist_ok=True)
        cmd2 = [
            dotnet,
            str(ILSPY_DIR / "ilspycmd.dll"),
            "--disable-updatecheck",
            "-o",
            str(alt_dir),
            str(path),
        ]
        rc2, out2, err2 = run_process(cmd2, timeout=600, cancel=cancel)
        alt_cs = list(alt_dir.rglob("*.cs"))
        if alt_cs:
            shutil.rmtree(source_dir, ignore_errors=True)
            alt_dir.rename(source_dir)
            cs_files = list(source_dir.rglob("*.cs"))
            proj_files = []
            rc, out, err = rc2, out2, err2
            attempt_notes.append("Режим проекта не сработал — декомпиляция выполнена в один .cs файл.")
        else:
            shutil.rmtree(alt_dir, ignore_errors=True)
            detail = (err or out or err2 or out2 or "неизвестная ошибка").strip()
            detail = "\n".join(detail.splitlines()[:8])[:700]
            raise EngineError(f"ILSpy не смог декомпилировать: {detail}")

    if cancel.is_set():
        raise Cancelled()

    lines = [
        "Decompil — отчёт о декомпиляции",
        "=" * 34,
        f"Файл: {path}",
        f"Размер: {size} байт ({human_size(size)})",
        f"SHA-256: {sha}",
        "Тип: .NET-сборка (C# / VB.NET / F#) — декомпиляция ILSpy",
        "",
        "[PE-заголовки]",
        *pe_lines,
        "",
        "[Результат ILSpy]",
        "Инструмент: ilspycmd 9.1.0.7988 (ICSharpCode.Decompiler 9.1.0.7988)",
        f"Исходных файлов .cs: {len(cs_files)}",
        f"Файлов проекта: {len(proj_files)}",
    ]
    for top in sorted(source_dir.iterdir()):
        if top.is_file():
            lines.append(f"  {top.name}")
    if attempt_notes:
        lines.append("")
        lines.extend(attempt_notes)
    if out.strip():
        lines.append("")
        lines.append("[Вывод ILSpy]")
        lines.append("\n".join(out.splitlines()[:20])[:1500])
    if err.strip():
        lines.append("")
        lines.append("[Предупреждения ILSpy]")
        lines.append("\n".join(err.splitlines()[:20])[:1500])
    if pe_warnings:
        lines.append("")
        lines.append(f"Предупреждения PE: {len(pe_warnings)}")
        for w in pe_warnings[:10]:
            lines.append(f"  - {w}")
    lines.append("")
    lines.append("Примечание: проект в папке source/ можно открыть в Visual Studio / Rider.")
    source_dir_parent = source_dir
    # Если ilspycmd создал вложенную папку проекта — ничего не двигаем, структура сохраняется.
    _write_text(result_dir / "report.txt", "\n".join(lines) + "\n")
    progress(-1, "Готово")
    return {"type": ".NET (ILSpy)", "cs_files": len(cs_files), "source_dir": source_dir_parent.name}


def _decompile_pyc(pycdc_args, pycdas_args, src: Path, out_py: Path, out_dis: Path, cancel: threading.Event) -> tuple[str, str]:
    """Возвращает ('ok'|'partial'|'disasm'|'fail', сообщение)."""
    try:
        rc, out, err = run_process(pycdc_args, timeout=25, cancel=cancel)
    except EngineError as e:
        rc, out, err = 1, "", str(e)
    warn_lines = [ln for ln in err.splitlines() if ln.strip()]
    if out.strip():
        header = []
        partial = rc != 0 or any("warning" in ln.lower() or "error" in ln.lower() for ln in warn_lines)
        if partial:
            brief = " | ".join(warn_lines[:2])[:240] if warn_lines else f"код выхода {rc}"
            brief = brief.replace(str(src), src.name)
            header.append(f"# pycdc: декомпиляция неполная ({brief})")
        _write_text(out_py, ("\n".join(header) + "\n" if header else "") + out.rstrip() + "\n")
        return ("partial" if partial else "ok"), (warn_lines[0] if warn_lines else "")

    # fallback: дизассемблер
    try:
        rc2, out2, err2 = run_process(pycdas_args, timeout=25, cancel=cancel)
    except EngineError as e:
        rc2, out2, err2 = 1, "", str(e)
    if out2.strip():
        _write_text(out_dis, "; pycdc не смог восстановить код, показана дизассембляция\n" + out2.rstrip() + "\n")
        return "disasm", (warn_lines[0] if warn_lines else "")
    msg = (err or err2 or "пустой вывод").strip()[:200]
    _write_text(out_dis, f"; Не удалось декомпилировать и дизассемблировать файл.\n; {msg}\n")
    return "fail", msg


def engine_pyc(
    path: Path,
    result_dir: Path,
    size: int,
    sha: str,
    progress,
    cancel: threading.Event,
) -> dict:
    if not PYCDC.is_file() or not PYCDAS.is_file():
        raise EngineError("Не найден встроенный pycdc (tools/pycdc)")
    stem = _safe_stem(path.stem)
    out_py = result_dir / "decompiled" / f"{stem}.py"
    out_dis = result_dir / "disassembly" / f"{stem}.txt"
    progress(40, "Декомпиляция Python bytecode…")
    status, msg = _decompile_pyc([str(PYCDC), str(path)], [str(PYCDAS), str(path)], path, out_py, out_dis, cancel)
    notes = []
    if status == "partial":
        notes.append(f"Декомпиляция неполная: {msg}")
    if status in ("disasm", "fail"):
        notes.append("Код не восстановлен — сохранена дизассембляция.")
        if msg:
            notes.append(f"Причина: {msg}")
    _write_text(
        result_dir / "report.txt",
        "\n".join(
            [
                "Decompil — отчёт о декомпиляции",
                "=" * 34,
                f"Файл: {path}",
                f"Размер: {size} байт ({human_size(size)})",
                f"SHA-256: {sha}",
                "Тип: Python bytecode (.pyc)",
                f"Статус: { {'ok': 'успешно', 'partial': 'частично', 'disasm': 'дизассембляция', 'fail': 'ошибка'}[status] }",
                *notes,
                "",
                "Инструмент: pycdc 0.8.4 (ejfkdev/pycdc)",
            ]
        )
        + "\n",
    )
    progress(-1, "Готово")
    return {"type": "Python bytecode", "status": status}


def _run_pyinstxtractor_frozen(path: Path, staging: Path) -> tuple[int, str, str]:
    import contextlib
    import importlib.util
    import io

    out_buf, err_buf = io.StringIO(), io.StringIO()
    old_cwd = os.getcwd()
    old_argv = sys.argv
    rc = 0
    try:
        spec = importlib.util.spec_from_file_location("pyinstxtractor_ng", str(PYINSTXTTRACTOR))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.argv = ["pyinstxtractor_ng", str(path)]
        os.chdir(staging)
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                mod.main()
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else (1 if e.code else 0)
    except Exception as e:
        rc = 1
        err_buf.write(str(e))
    finally:
        sys.argv = old_argv
        try:
            os.chdir(old_cwd)
        except Exception:
            pass
    return rc, out_buf.getvalue(), err_buf.getvalue()


def engine_python(
    path: Path,
    result_dir: Path,
    size: int,
    sha: str,
    progress,
    cancel: threading.Event,
    item_dir: Path,
) -> dict:
    if not PYINSTXTTRACTOR.is_file():
        raise EngineError("Не найден pyinstxtractor-ng (tools/pyinstxtractor)")
    if not PYCDC.is_file() or not PYCDAS.is_file():
        raise EngineError("Не найден встроенный pycdc (tools/pycdc)")

    staging = item_dir / "staging"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    progress(-1, "Извлечение архива PyInstaller…")
    try:
        if FROZEN:
            rc, out, err = _run_pyinstxtractor_frozen(path, staging)
        else:
            rc, out, err = run_process([sys.executable, "-X", "utf8", str(PYINSTXTTRACTOR), str(path)], cwd=staging, timeout=300, cancel=cancel)
        extracted = staging / (path.name + "_extracted")
        if rc != 0 or not extracted.is_dir():
            detail = (err or out or "не удалось извлечь").strip()
            detail = "\n".join(detail.splitlines()[-8:])[:700]
            raise EngineError(f"pyinstxtractor не смог распаковать файл: {detail}")

        # Извлекаем base_library.zip (stdlib-модули, которые не попали в PYZ)
        for zp in list(extracted.glob("base_library.zip")) + list(extracted.rglob("base_library.zip")):
            dest = zp.parent / "base_library.zip_extracted"
            if dest.exists():
                continue
            try:
                with zipfile.ZipFile(zp) as zf:
                    for info in zf.infolist():
                        if info.is_dir() or not info.filename.lower().endswith((".pyc", ".pyo")):
                            continue
                        target = (dest / info.filename).resolve()
                        if not str(target).startswith(str(dest.resolve())):
                            continue
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(zf.read(info))
            except Exception:
                pass

        pyc_files = sorted(
            [p for p in extracted.rglob("*") if p.is_file() and p.suffix.lower() in (".pyc", ".pyo")],
            key=lambda p: (len(p.relative_to(extracted).parts), str(p.relative_to(extracted)).lower()),
        )
        if not pyc_files:
            raise EngineError("В архиве не найдено .pyc файлов")

        def map_rel(rel: Path) -> Path:
            parts = list(rel.parts)
            mapped = []
            for part in parts:
                if part.endswith(".pyz_extracted"):
                    mapped.append("pyz")
                elif part.endswith(".zip_extracted"):
                    mapped.append(part[: -len(".zip_extracted")])
                else:
                    mapped.append(part)
            return Path(*mapped)

        decompiled = 0
        partial = 0
        disasm = 0
        failed = 0
        warn_files = []
        total = len(pyc_files)
        start_pct = 8
        span_pct = 84
        (result_dir / "decompiled").mkdir(parents=True, exist_ok=True)
        (result_dir / "disassembly").mkdir(parents=True, exist_ok=True)
        (result_dir / "pyc").mkdir(parents=True, exist_ok=True)

        for i, pyc in enumerate(pyc_files, 1):
            if cancel.is_set():
                raise Cancelled()
            rel = map_rel(pyc.relative_to(extracted))
            out_py = result_dir / "decompiled" / rel.with_suffix(".py")
            out_dis = result_dir / "disassembly" / rel.with_suffix(".txt")
            pct = start_pct + int(span_pct * (i - 1) / max(total, 1))
            progress(pct, f"Декомпиляция Python {i}/{total}: {rel.name}")
            status, msg = _decompile_pyc([str(PYCDC), str(pyc)], [str(PYCDAS), str(pyc)], pyc, out_py, out_dis, cancel)
            if msg:
                msg = msg.replace(str(pyc), str(rel))[:200]
            if status == "ok":
                decompiled += 1
            elif status == "partial":
                decompiled += 1
                partial += 1
                warn_files.append(f"{rel}: {msg}" if msg else str(rel))
            elif status == "disasm":
                disasm += 1
                warn_files.append(f"{rel}: только дизассембляция")
            else:
                failed += 1
                warn_files.append(f"{rel}: ошибка ({msg})")
            # копия исходного pyc
            try:
                dst = result_dir / "pyc" / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(pyc, dst)
            except Exception:
                pass

        # Дополнительные файлы данных небольшого размера
        progress(94, "Копирование файлов данных…")
        files_copied = 0
        files_bytes = 0
        skip_ext = {".pyc", ".pyo", ".dll", ".pyd", ".exe", ".so", ".dylib", ".pyz", ".zip", ".pdb"}
        for f in extracted.rglob("*"):
            if not f.is_file():
                continue
            if f.suffix.lower() in skip_ext:
                continue
            try:
                fsize = f.stat().st_size
            except OSError:
                continue
            if fsize > 1024 * 1024 or files_bytes + fsize > 25 * 1024 * 1024:
                continue
            rel = map_rel(f.relative_to(extracted))
            try:
                dst = result_dir / "files" / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dst)
                files_copied += 1
                files_bytes += fsize
            except Exception:
                pass

        # Разбор лога извлечения
        pyi_ver = ""
        py_ver = ""
        carchive_count = ""
        pyz_count = ""
        for ln in out.splitlines():
            if "Pyinstaller version:" in ln:
                pyi_ver = ln.split(":", 1)[1].strip()
            elif "Python version:" in ln:
                py_ver = ln.split(":", 1)[1].strip()
            elif "files in CArchive" in ln:
                carchive_count = ln.split("Found", 1)[1].split("files")[0].strip() if "Found" in ln else ""
            elif "files in PYZ archive" in ln:
                pyz_count = ln.split("Found", 1)[1].split("files")[0].strip() if "Found" in ln else ""

        report_lines = [
            "Decompil — отчёт о декомпиляции",
            "=" * 34,
            f"Файл: {path}",
            f"Размер: {size} байт ({human_size(size)})",
            f"SHA-256: {sha}",
            "Тип: Python-приложение, упакованное PyInstaller",
            "",
            "[Извлечение PyInstaller]",
            f"PyInstaller: {pyi_ver or 'не указано'}",
            f"Python: {py_ver or 'не указано'}",
            f"Файлов в CArchive: {carchive_count or '?'}",
            f"Файлов в PYZ: {pyz_count or '?'}",
            f"Всего .pyc/.pyo обработано: {total}",
            "",
            "[Декомпиляция Python]",
            "Инструмент: pycdc 0.8.4 (ejfkdev/pycdc), дизассемблер: pycdas",
            f"Успешно: {decompiled - partial}",
            f"Частично (с предупреждениями): {partial}",
            f"Только дизассембляция: {disasm}",
            f"Ошибок: {failed}",
            f"Доп. файлов данных скопировано: {files_copied} ({human_size(files_bytes)})",
        ]
        if warn_files:
            report_lines.append("")
            report_lines.append("[Файлы с замечаниями]")
            for w in warn_files[:40]:
                report_lines.append(f"  - {w}")
            if len(warn_files) > 40:
                report_lines.append(f"  … ещё {len(warn_files) - 40}")
        report_lines.extend(
            [
                "",
                "[Структура результата]",
                "  decompiled/   — восстановленный Python-код (.py)",
                "  disassembly/  — дизассембляция для файлов без полного кода",
                "  pyc/          — извлечённые .pyc модули",
                "  files/        — прочие данные приложения (если были)",
                "",
                "[Лог извлечения]",
                *out.splitlines()[-25:],
            ]
        )
        if err.strip():
            report_lines.extend(["", "[stderr]", "\n".join(err.splitlines()[:10])[:800]])
        _write_text(result_dir / "report.txt", "\n".join(report_lines) + "\n")
        progress(-1, "Готово")
        return {
            "type": "Python (PyInstaller)",
            "pyi_version": pyi_ver,
            "py_version": py_ver,
            "total_pyc": total,
            "decompiled": decompiled - partial,
            "partial": partial,
            "disasm": disasm,
            "failed": failed,
        }
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def engine_raw(
    path: Path,
    result_dir: Path,
    size: int,
    sha: str,
    progress,
    cancel: threading.Event,
) -> dict:
    with open(path, "rb") as f:
        raw = f.read(50 * 1024 * 1024)
    progress(-1, "Извлечение строк…")
    count, truncated = _write_strings(raw, result_dir / "strings.txt", limit=100000)
    # hex-дамп первых 8 КБ
    preview = raw[:8192]
    hx = []
    for off in range(0, len(preview), 16):
        chunk = preview[off:off + 16]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        asciipart = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        hx.append(f"{off:08X}  {hexpart:<48}  {asciipart}")
    _write_text(result_dir / "hexdump.txt", "\n".join(hx) + "\n")
    lines = [
        "Decompil — отчёт",
        "=" * 34,
        f"Файл: {path}",
        f"Размер: {size} байт ({human_size(size)})",
        f"SHA-256: {sha}",
        "Тип: не PE-файл (специальный разбор не применялся)",
        f"Первые байты: {raw[:16].hex(' ')}",
        f"Энтропия (первые 1 МБ): {_entropy(raw[:1024 * 1024]):.2f}",
        "",
        "Сохранены: strings.txt (строки), hexdump.txt (первые 8 КБ).",
    ]
    _write_text(result_dir / "report.txt", "\n".join(lines) + "\n")
    progress(-1, "Готово")
    return {"type": "Двоичный файл", "strings": count}


def collect_result_files(result_dir: Path) -> list[tuple[str, int]]:
    files = []
    for p in result_dir.rglob("*"):
        if p.is_file():
            try:
                files.append((p.relative_to(result_dir).as_posix(), p.stat().st_size))
            except OSError:
                continue

    def sort_key(item):
        rel = item[0]
        if rel == "report.txt":
            return (0, rel)
        if rel.startswith("source/"):
            return (1, rel)
        if rel.startswith("decompiled/"):
            return (2, rel)
        return (3, rel)

    files.sort(key=sort_key)
    return files


def analyze(
    file_path: Path | str,
    cancel: threading.Event | None = None,
    progress=None,
    log=None,
) -> AnalysisResult:
    file_path = Path(file_path)
    if not file_path.is_file():
        raise EngineError("Файл не найден")
    if cancel is None:
        cancel = threading.Event()
    if progress is None:
        progress = lambda p, s: None
    if log is None:
        log = lambda s: None

    started = time.perf_counter()
    det = detect_file(file_path)
    size = file_path.stat().st_size
    progress(-1, "Хеширование файла…")
    sha = _hash_file(file_path, cancel=cancel)
    if cancel.is_set():
        raise Cancelled()

    stem = _safe_stem(file_path.stem)
    item_dir = _work_root() / f"{stem}_{sha[:10]}"
    shutil.rmtree(item_dir, ignore_errors=True)
    result_dir = item_dir / "result"
    result_dir.mkdir(parents=True, exist_ok=True)
    log(f"Файл: {file_path.name} · {human_size(size)} · {det['label']}")

    stats: dict = {}
    kind = det["kind"]
    try:
        if kind == "dotnet":
            try:
                stats = engine_dotnet(file_path, result_dir, size, sha, progress, cancel)
            except EngineError as e:
                log(f".NET-декомпиляция не удалась, перехожу к нативному разбору: {e}")
                # очищаем частичные результаты .NET
                for child in list(result_dir.iterdir()):
                    shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink(missing_ok=True)
                stats = engine_native(file_path, result_dir, size, sha, progress, cancel, fallback_note=str(e))
        elif kind == "python":
            stats = engine_python(file_path, result_dir, size, sha, progress, cancel, item_dir)
        elif kind == "pyc":
            stats = engine_pyc(file_path, result_dir, size, sha, progress, cancel)
        elif kind == "native":
            stats = engine_native(file_path, result_dir, size, sha, progress, cancel)
        else:
            stats = engine_raw(file_path, result_dir, size, sha, progress, cancel)
    except Cancelled:
        shutil.rmtree(item_dir, ignore_errors=True)
        raise
    except EngineError:
        shutil.rmtree(item_dir, ignore_errors=True)
        raise
    except Exception as e:
        shutil.rmtree(item_dir, ignore_errors=True)
        raise EngineError(f"Внутренняя ошибка: {e}")

    files = collect_result_files(result_dir)
    elapsed = time.perf_counter() - started
    return AnalysisResult(
        file_path=file_path,
        kind=kind,
        kind_label=det["label"],
        result_dir=result_dir,
        elapsed=elapsed,
        files=files,
        report_rel="report.txt",
        stats=stats,
    )


def create_zip(result_dir: Path, zip_path: Path, cancel: threading.Event | None = None) -> tuple[int, int]:
    zip_path = Path(zip_path)
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    files = sorted([p for p in result_dir.rglob("*") if p.is_file()], key=lambda p: p.relative_to(result_dir).as_posix())
    if not files:
        raise EngineError("Нет файлов для упаковки")
    tmp = zip_path.with_name(zip_path.name + ".part")
    count = 0
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for f in files:
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                arc = f.relative_to(result_dir).as_posix()
                zf.write(f, arc)
                count += 1
        os.replace(tmp, zip_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    return count, zip_path.stat().st_size
