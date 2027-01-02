from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, QSettings, Qt, QThread, QUrl, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QDesktopServices,
    QDragEnterEvent,
    QDropEvent,
    QFont,
    QFontDatabase,
    QFontMetricsF,
    QIcon,
    QKeySequence,
    QLinearGradient,
    QPainter,
    QPen,
    QPixmap,
    QPolygonF,
    QShortcut,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .engines import (
    AnalysisResult,
    Cancelled,
    EngineError,
    analyze,
    cleanup_old_work,
    create_zip,
    detect_file,
    human_size,
)

PALETTE = {
    "bg": "#0e1116",
    "panel": "#121721",
    "panel2": "#131822",
    "border": "#212a3a",
    "accent": "#5b8def",
    "text": "#d7dde8",
    "muted": "#768096",
}

CODE_THEME = {
    "text": "#d7dde8",
    "comment": "#5b6580",
    "string": "#9ece6a",
    "keyword": "#7aa2f7",
    "number": "#e0af68",
    "decorator": "#bb9af7",
    "register": "#7dcfff",
}

PREVIEW_LIMIT = 300_000

FILE_COLORS = {
    ".py": "#5b8def",
    ".pyc": "#6aa6ff",
    ".cs": "#4ec9b0",
    ".csproj": "#bb9af7",
    ".asm": "#e0af68",
    ".txt": "#8b95a7",
    ".xml": "#bb9af7",
    ".json": "#9ece6a",
    ".config": "#9ece6a",
    ".manifest": "#bb9af7",
    ".md": "#8b95a7",
    ".zip": "#e0af68",
}
BINARY_SUFFIXES = {
    ".pyc", ".pyo", ".dll", ".exe", ".pyd", ".so", ".dylib", ".zip", ".png", ".jpg", ".ico", ".pdf",
}

KEYWORDS_PY = (
    "False None True and as assert async await break class continue def del elif else except "
    "finally for from global if import in is lambda nonlocal not or pass raise return try while "
    "with yield match case"
).split()
KEYWORDS_CS = (
    "abstract as async await base bool break byte case catch char checked class const continue "
    "decimal default delegate do double else enum event explicit extern false finally fixed float "
    "for foreach goto if implicit in int interface internal is lock long namespace new null object "
    "operator out override params private protected public readonly ref return sbyte sealed short "
    "sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked "
    "unsafe ushort using var virtual void volatile while record init with get set yield nameof"
).split()
KEYWORDS_ASM = (
    "mov lea push pop call ret jmp je jne jz jnz jg jl jge jle ja jb cmp test add sub xor and or "
    "not neg inc dec imul mul idiv div shl shr sar nop int syscall leave enter cmov set movzx movsx "
    "cdqe xorps movups movaps pxor dword qword word byte ptr offset short near db dw dd dq section"
).split()
REGISTERS_ASM = (
    "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 eax ebx ecx edx esi edi ebp esp "
    "ax bx cx dx al ah bl bh cl ch dl dh xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7 xmm8 rip eip rflags"
).split()


def _kw_re(words: list[str]) -> str:
    return r"\b(?:" + "|".join(sorted(words, key=len, reverse=True)) + r")\b"


_PY_PATTERN = re.compile(
    r"(?P<comment>#[^\n]*)"
    r"|(?P<string>(?:[rRbBuUfF]{0,2})(?:\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'))"
    r"|(?P<decorator>@\w+(?:\.\w+)*)"
    r"|(?P<keyword>" + _kw_re(KEYWORDS_PY) + r")"
    r"|(?P<number>\b(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)\b)"
)
_CS_PATTERN = re.compile(
    r"(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<string>\$?@?\"(?:\"\"|\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"
    r"|(?P<keyword>" + _kw_re(KEYWORDS_CS) + r")"
    r"|(?P<number>\b(?:0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[fFdDmMuUlL]*)\b)"
)
_ASM_PATTERN = re.compile(
    r"(?P<comment>[;#][^\n]*)"
    r"|(?P<string>\"[^\"\n]*\"|'[^'\n]*')"
    r"|(?P<number>\b0[xX][0-9a-fA-F]+\b|\b\d+\b)"
    r"|(?P<register>" + _kw_re(REGISTERS_ASM) + r")"
    r"|(?P<keyword>" + _kw_re(KEYWORDS_ASM) + r")"
)
_GENERIC_PATTERN = re.compile(
    r"(?P<comment>#[^\n]*|//[^\n]*)"
    r"|(?P<string>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"
    r"|(?P<number>\b(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)\b)"
)
PATTERNS = {
    "python": _PY_PATTERN,
    "csharp": _CS_PATTERN,
    "asm": _ASM_PATTERN,
    "generic": _GENERIC_PATTERN,
}
MODE_LABELS = {
    "python": "Python",
    "csharp": "C#",
    "asm": "ассемблер",
    "generic": "текст",
}


def _fmt(color: str, italic: bool = False, bold: bool = False) -> QTextCharFormat:
    f = QTextCharFormat()
    f.setForeground(QColor(color))
    if italic:
        f.setFontItalic(True)
    if bold:
        f.setFontWeight(QFont.Weight.DemiBold)
    return f


class CodeHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        self.mode = "generic"
        self._formats = {}
        self._rx = _GENERIC_PATTERN
        self._styles = {}
        self.set_mode("python", rehighlight=False)

    def set_mode(self, mode: str, rehighlight: bool = True) -> None:
        if mode not in PATTERNS:
            mode = "generic"
        if mode == self.mode and self._styles:
            return
        self.mode = mode
        self._rx = PATTERNS[mode]
        self._styles = {
            "comment": _fmt(CODE_THEME["comment"], italic=True),
            "string": _fmt(CODE_THEME["string"]),
            "keyword": _fmt(CODE_THEME["keyword"]),
            "number": _fmt(CODE_THEME["number"]),
            "decorator": _fmt(CODE_THEME["decorator"]),
            "register": _fmt(CODE_THEME["register"]),
        }
        if rehighlight:
            self.rehighlight()

    def highlightBlock(self, text: str) -> None:
        if not text:
            return
        for m in self._rx.finditer(text):
            fmt = self._styles.get(m.lastgroup or "")
            if fmt is not None:
                self.setFormat(m.start(), m.end() - m.start(), fmt)


def _repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def _plural(n: int, one: str, few: str, many: str) -> str:
    n = abs(n) % 100
    if 11 <= n <= 19:
        return many
    n %= 10
    if n == 1:
        return one
    if 2 <= n <= 4:
        return few
    return many


def _make_dot_icon(color_hex: str) -> QIcon:
    pm = QPixmap(16, 16)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color_hex))
    p.drawEllipse(QPointF(8, 8), 3.6, 3.6)
    p.end()
    return QIcon(pm)


def _make_folder_icon() -> QIcon:
    pm = QPixmap(16, 16)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#3d4c6b"))
    p.drawRoundedRect(QRectF(1.5, 4, 13, 9.5), 2, 2)
    p.setBrush(QColor("#4e6188"))
    p.drawRoundedRect(QRectF(1.5, 3.2, 6.2, 3.2), 1.5, 1.5)
    p.end()
    return QIcon(pm)


def _make_app_icon(size: int = 64) -> QIcon:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    rect = QRectF(1.5, 1.5, size - 3, size - 3)
    grad = QLinearGradient(0, 0, size, size)
    grad.setColorAt(0.0, QColor("#22304f"))
    grad.setColorAt(1.0, QColor("#0d1320"))
    p.setBrush(QBrush(grad))
    p.setPen(QPen(QColor("#3a4f7c"), max(1.0, size * 0.02)))
    p.drawRoundedRect(rect, size * 0.24, size * 0.24)

    w = size
    pen = QPen(QColor("#9bbcff"), w * 0.075)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.drawPolyline(QPolygonF([QPointF(0.38 * w, 0.32 * w), QPointF(0.21 * w, 0.50 * w), QPointF(0.38 * w, 0.68 * w)]))
    p.drawPolyline(QPolygonF([QPointF(0.62 * w, 0.32 * w), QPointF(0.79 * w, 0.50 * w), QPointF(0.62 * w, 0.68 * w)]))
    pen.setColor(QColor("#5b8def"))
    p.setPen(pen)
    p.drawLine(QPointF(0.57 * w, 0.28 * w), QPointF(0.43 * w, 0.72 * w))
    p.end()
    return QIcon(pm)


def _enable_dark_title_bar(widget: QWidget) -> None:
    if os.name != "nt":
        return
    try:
        hwnd = int(widget.winId())
        value = ctypes.c_int(1)
        for attr in (20, 19):
            try:
                res = ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value))
                if res == 0:
                    break
            except Exception:
                continue
    except Exception:
        pass


def _open_in_explorer(path: Path) -> None:
    try:
        if os.name == "nt" and path.is_file():
            subprocess.Popen(["explorer", "/select,", str(path)])
        else:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path if path.is_dir() else path.parent)))
    except Exception:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path if path.is_dir() else path.parent)))


class DropZone(QFrame):
    fileDropped = Signal(str)
    clicked = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setProperty("drag", False)
        self.setFixedHeight(94)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(18, 10, 18, 10)
        lay.setSpacing(14)
        self.icon_label = QLabel()
        self.icon_label.setPixmap(_make_app_icon(40).pixmap(40, 40))
        self.icon_label.setFixedSize(40, 40)
        lay.addWidget(self.icon_label, 0, Qt.AlignmentFlag.AlignVCenter)

        texts = QVBoxLayout()
        texts.setContentsMargins(0, 0, 0, 0)
        texts.setSpacing(2)
        self.title_label = QLabel("Перетащите файл сюда")
        self.title_label.setObjectName("DropTitle")
        self.sub_label = QLabel("или нажмите, чтобы выбрать · .exe, .dll, .pyc")
        self.sub_label.setObjectName("DropSub")
        texts.addWidget(self.title_label)
        texts.addWidget(self.sub_label)
        lay.addLayout(texts, 1)

    def _set_drag(self, active: bool) -> None:
        self.setProperty("drag", active)
        _repolish(self)

    def set_file_info(self, name: str, info: str) -> None:
        display = name
        if len(display) > 52:
            display = display[:24] + "…" + display[-24:]
        self.title_label.setText(display)
        self.title_label.setToolTip(name)
        self.sub_label.setText(info)

    def reset_text(self) -> None:
        self.title_label.setText("Перетащите файл сюда")
        self.title_label.setToolTip("")
        self.sub_label.setText("или нажмите, чтобы выбрать · .exe, .dll, .pyc")

    def _has_local_file(self, mime) -> bool:
        if not mime.hasUrls():
            return False
        return any(u.isLocalFile() and Path(u.toLocalFile()).is_file() for u in mime.urls())

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if self._has_local_file(event.mimeData()):
            event.acceptProposedAction()
            self._set_drag(True)
        else:
            event.ignore()

    def dragLeaveEvent(self, event) -> None:
        self._set_drag(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self._set_drag(False)
        for u in event.mimeData().urls():
            if u.isLocalFile():
                p = Path(u.toLocalFile())
                if p.is_file():
                    self.fileDropped.emit(str(p))
                    event.acceptProposedAction()
                    return
        event.ignore()

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class DecompileWorker(QThread):
    progress = Signal(int, str)
    log = Signal(str)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, path: Path, parent=None):
        super().__init__(parent)
        self.path = Path(path)
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            res = analyze(
                self.path,
                cancel=self.cancel_event,
                progress=lambda p, s: self.progress.emit(int(p), str(s)),
                log=lambda s: self.log.emit(str(s)),
            )
            if self.cancel_event.is_set():
                self.cancelled.emit()
                return
            self.succeeded.emit(res)
        except Cancelled:
            self.cancelled.emit()
        except EngineError as e:
            self.failed.emit(str(e))
        except Exception as e:
            self.failed.emit(f"Непредвиденная ошибка: {e}")


class ZipWorker(QThread):
    done = Signal(str, int, int)
    failed = Signal(str)

    def __init__(self, result_dir: Path, zip_path: Path, parent=None):
        super().__init__(parent)
        self.result_dir = Path(result_dir)
        self.zip_path = Path(zip_path)
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            count, zsize = create_zip(self.result_dir, self.zip_path, self.cancel_event)
            if self.cancel_event.is_set():
                return
            self.done.emit(str(self.zip_path), int(count), int(zsize))
        except Cancelled:
            return
        except Exception as e:
            if not self.cancel_event.is_set():
                self.failed.emit(str(e))


def _build_stylesheet(code_font: str) -> str:
    return f"""
    QWidget#Root {{
        background: {PALETTE['bg']};
    }}
    QLabel {{
        color: {PALETTE['text']};
        background: transparent;
    }}
    QLabel#Title {{
        color: #eef2fa;
        font-size: 19px;
        font-weight: 700;
    }}
    QLabel#Subtitle {{
        color: {PALETTE['muted']};
        font-size: 12px;
    }}
    QLabel#Version {{
        color: #556077;
        font-size: 11px;
    }}
    QFrame#DropZone {{
        background: #10151f;
        border: 1px dashed #2b3650;
        border-radius: 12px;
    }}
    QFrame#DropZone:hover {{
        background: #121927;
        border-color: #3c4f78;
    }}
    QFrame#DropZone[drag="true"] {{
        background: #14203a;
        border: 1px dashed {PALETTE['accent']};
    }}
    QLabel#DropTitle {{
        color: #e6ebf5;
        font-size: 14px;
        font-weight: 600;
    }}
    QLabel#DropSub {{
        color: {PALETTE['muted']};
        font-size: 12px;
    }}
    QPushButton {{
        background: #172033;
        color: {PALETTE['text']};
        border: 1px solid #27334b;
        border-radius: 8px;
        padding: 8px 16px;
        font-size: 13px;
        font-weight: 600;
        min-height: 18px;
    }}
    QPushButton:hover {{
        background: #1d2940;
        border-color: #34466c;
    }}
    QPushButton:pressed {{
        background: #131c2e;
    }}
    QPushButton:disabled {{
        background: #121826;
        color: #566076;
        border-color: #1b2333;
    }}
    QPushButton#Primary {{
        background: {PALETTE['accent']};
        color: #0a1020;
        border: none;
        padding: 8px 20px;
    }}
    QPushButton#Primary:hover {{
        background: #6f9cf4;
    }}
    QPushButton#Primary:pressed {{
        background: #4a79d4;
    }}
    QPushButton#Primary:disabled {{
        background: #1c2537;
        color: #576277;
    }}
    QPushButton#Primary[mode="danger"] {{
        background: #e06c75;
        color: #1c0d0f;
    }}
    QPushButton#Primary[mode="danger"]:hover {{
        background: #ea8189;
    }}
    QPushButton#Ghost {{
        background: transparent;
        border: 1px solid transparent;
        color: #9aa6ba;
        font-weight: 500;
    }}
    QPushButton#Ghost:hover {{
        background: #151c29;
        color: {PALETTE['text']};
    }}
    QPushButton#Ghost:disabled {{
        background: transparent;
        color: #445066;
    }}
    QPushButton#Mini {{
        background: transparent;
        border: none;
        border-radius: 6px;
        padding: 0;
        min-height: 0;
        color: #9aa6ba;
        font-size: 14px;
        font-weight: 600;
    }}
    QPushButton#Mini:hover {{
        background: #172033;
        color: #eef2fa;
    }}
    QPushButton#Mini:pressed {{
        background: #131c2e;
    }}
    QLineEdit#FindEdit {{
        background: #121a28;
        border: 1px solid #27334b;
        border-radius: 7px;
        padding: 4px 10px;
        color: #e6ebf5;
        font-size: 12px;
        selection-background-color: #2a3b5c;
        selection-color: #ffffff;
    }}
    QLineEdit#FindEdit:focus {{
        border-color: #3c4f78;
    }}
    QLabel#Caption {{
        color: #6a758c;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#PathLabel {{
        color: #cdd6e6;
        font-size: 12px;
        font-weight: 600;
    }}
    QLabel#InfoLabel {{
        color: {PALETTE['muted']};
        font-size: 12px;
    }}
    QTreeWidget#FileTree {{
        background: #0b0f15;
        border: 1px solid #1b2333;
        border-radius: 10px;
        padding: 6px 4px;
        outline: none;
        color: {PALETTE['text']};
        font-size: 13px;
    }}
    QTreeWidget#FileTree::item {{
        padding: 3px 2px;
        border-radius: 4px;
    }}
    QTreeWidget#FileTree::item:hover {{
        background: #121a28;
    }}
    QTreeWidget#FileTree::item:selected {{
        background: #1d2d4b;
        color: #f0f4fb;
    }}
    QPlainTextEdit#CodeView {{
        background: #0b0f15;
        border: 1px solid #1b2333;
        border-radius: 10px;
        padding: 10px;
        color: {PALETTE['text']};
        selection-background-color: #2a3b5c;
        selection-color: #ffffff;
    }}
    QSplitter::handle {{
        background: transparent;
    }}
    QSplitter::handle:horizontal {{
        width: 10px;
    }}
    QProgressBar {{
        background: #141a25;
        border: none;
        border-radius: 2px;
        max-height: 4px;
        min-height: 4px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background: {PALETTE['accent']};
        border-radius: 2px;
    }}
    QProgressBar[state="done"]::chunk {{
        background: #9ece6a;
    }}
    QLabel#Status {{
        color: #8a96ab;
        font-size: 12px;
    }}
    QLabel#Status[state="ok"] {{
        color: #9ece6a;
    }}
    QLabel#Status[state="error"] {{
        color: #e06c75;
    }}
    QLabel#Hint {{
        color: #556077;
        font-size: 11px;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 10px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: #263247;
        border-radius: 4px;
        min-height: 28px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: #34455f;
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0;
    }}
    QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
        background: transparent;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 10px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: #263247;
        border-radius: 4px;
        min-width: 28px;
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0;
    }}
    QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
        background: transparent;
    }}
    QToolTip {{
        background: #182132;
        color: {PALETTE['text']};
        border: 1px solid #2c3a55;
        padding: 5px 7px;
    }}
    QMessageBox {{
        background: #121721;
    }}
    QMessageBox QLabel {{
        color: {PALETTE['text']};
    }}
    """


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("Decompil", "Decompil")
        self.selected_file: Path | None = None
        self.result: AnalysisResult | None = None
        self.worker: DecompileWorker | None = None
        self.zip_worker: ZipWorker | None = None
        self.busy = False
        self.cancelling = False
        self._dwmed = False
        self._items: dict[str, QTreeWidgetItem] = {}
        self._size_map: dict[str, int] = {}
        self.current_rel: str | None = None
        self._find_guard = False
        self._code_px = 13
        self._folder_icon = _make_folder_icon()
        self._dot_icons: dict[str, QIcon] = {}

        self.setWindowTitle("Decompil — декомпилятор")
        self.setMinimumSize(860, 580)
        self.resize(1080, 720)
        self.setAcceptDrops(True)
        self.setWindowIcon(_make_app_icon(64))

        families = set(QFontDatabase.families())
        code_family = "Consolas"
        for cand in ("Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Consolas", "Courier New"):
            if cand in families:
                code_family = cand
                break
        self.code_font = QFont(code_family)
        self.code_font.setPixelSize(self._code_px)

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        self.setStyleSheet(_build_stylesheet(code_family))

        main = QVBoxLayout(root)
        main.setContentsMargins(18, 16, 18, 14)
        main.setSpacing(11)

        # ---------- Header ----------
        header = QHBoxLayout()
        header.setSpacing(10)
        h_icon = QLabel()
        h_icon.setPixmap(_make_app_icon(36).pixmap(36, 36))
        h_icon.setFixedSize(36, 36)
        header.addWidget(h_icon, 0, Qt.AlignmentFlag.AlignVCenter)
        h_text = QVBoxLayout()
        h_text.setSpacing(0)
        title = QLabel("Decompil")
        title.setObjectName("Title")
        subtitle = QLabel("Python · .NET · нативные PE — в одном окне")
        subtitle.setObjectName("Subtitle")
        h_text.addWidget(title)
        h_text.addWidget(subtitle)
        header.addLayout(h_text)
        header.addStretch(1)
        ver = QLabel(f"v{__version__}")
        ver.setObjectName("Version")
        header.addWidget(ver, 0, Qt.AlignmentFlag.AlignTop)
        main.addLayout(header)

        # ---------- DropZone ----------
        self.drop_zone = DropZone()
        self.drop_zone.clicked.connect(self.choose_file)
        self.drop_zone.fileDropped.connect(self._on_file_dropped)
        main.addWidget(self.drop_zone)

        # ---------- Buttons ----------
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.btn_primary = QPushButton("Декомпилировать")
        self.btn_primary.setObjectName("Primary")
        self.btn_primary.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_primary.setToolTip("Ctrl+Enter")
        self.btn_primary.clicked.connect(self._primary_clicked)
        actions.addWidget(self.btn_primary)

        self.btn_zip = QPushButton("Сохранить ZIP")
        self.btn_zip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_zip.setToolTip("Ctrl+S")
        self.btn_zip.clicked.connect(self.save_zip)
        actions.addWidget(self.btn_zip)

        self.btn_folder = QPushButton("Открыть папку")
        self.btn_folder.setObjectName("Ghost")
        self.btn_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_folder.clicked.connect(self.open_folder)
        actions.addWidget(self.btn_folder)
        actions.addStretch(1)
        self.hint_label = QLabel("Ctrl+O — файл · Ctrl+F — поиск · Ctrl+Shift+S — сохранить")
        self.hint_label.setObjectName("Hint")
        actions.addWidget(self.hint_label)
        main.addLayout(actions)

        # ---------- Splitter ----------
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(10)
        splitter.setChildrenCollapsible(False)

        left = QWidget()
        left_lay = QVBoxLayout(left)
        left_lay.setContentsMargins(0, 0, 0, 0)
        left_lay.setSpacing(6)
        cap_files = QLabel("ФАЙЛЫ РЕЗУЛЬТАТА")
        cap_files.setObjectName("Caption")
        left_lay.addWidget(cap_files)
        self.tree = QTreeWidget()
        self.tree.setObjectName("FileTree")
        self.tree.setColumnCount(2)
        self.tree.setHeaderHidden(True)
        self.tree.setRootIsDecorated(True)
        self.tree.setIndentation(14)
        self.tree.setUniformRowHeights(True)
        self.tree.setAnimated(False)
        self.tree.setSelectionMode(QTreeWidget.SelectionMode.SingleSelection)
        self.tree.setMinimumWidth(210)
        self.tree.header().setStretchLastSection(False)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.tree.header().resizeSection(1, 76)
        self.tree.currentItemChanged.connect(self._on_tree_current_changed)
        self.tree.itemDoubleClicked.connect(self._open_selected_file)
        left_lay.addWidget(self.tree, 1)

        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(6)
        prev_head = QHBoxLayout()
        prev_head.setContentsMargins(2, 0, 2, 0)
        prev_head.setSpacing(8)
        self.path_label = QLabel("Предпросмотр")
        self.path_label.setObjectName("PathLabel")
        self.info_label = QLabel("")
        self.info_label.setObjectName("InfoLabel")
        prev_head.addWidget(self.path_label, 1)
        prev_head.addWidget(self.info_label, 0, Qt.AlignmentFlag.AlignRight)
        right_lay.addLayout(prev_head)

        self.find_bar = QFrame()
        self.find_bar.setObjectName("FindBar")
        self.find_bar.setVisible(False)
        find_lay = QHBoxLayout(self.find_bar)
        find_lay.setContentsMargins(0, 0, 0, 0)
        find_lay.setSpacing(6)
        self.find_edit = QLineEdit()
        self.find_edit.setObjectName("FindEdit")
        self.find_edit.setPlaceholderText("Поиск по файлу…")
        self.find_edit.setClearButtonEnabled(True)
        self.find_edit.setFixedHeight(28)
        self.find_edit.installEventFilter(self)
        self.find_edit.textChanged.connect(self._on_find_text_changed)
        find_lay.addWidget(self.find_edit, 1)
        self.find_count = QLabel("")
        self.find_count.setObjectName("InfoLabel")
        self.find_count.setMinimumWidth(96)
        self.find_count.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        find_lay.addWidget(self.find_count)
        self.btn_find_prev = QPushButton("‹")
        self.btn_find_prev.setObjectName("Mini")
        self.btn_find_prev.setFixedSize(28, 28)
        self.btn_find_prev.setToolTip("Предыдущее совпадение (Shift+Enter)")
        self.btn_find_prev.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_find_prev.clicked.connect(lambda: self._find_step(backward=True))
        find_lay.addWidget(self.btn_find_prev)
        self.btn_find_next = QPushButton("›")
        self.btn_find_next.setObjectName("Mini")
        self.btn_find_next.setFixedSize(28, 28)
        self.btn_find_next.setToolTip("Следующее совпадение (Enter)")
        self.btn_find_next.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_find_next.clicked.connect(lambda: self._find_step(backward=False))
        find_lay.addWidget(self.btn_find_next)
        self.btn_find_close = QPushButton("×")
        self.btn_find_close.setObjectName("Mini")
        self.btn_find_close.setFixedSize(28, 28)
        self.btn_find_close.setToolTip("Закрыть поиск (Esc)")
        self.btn_find_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_find_close.clicked.connect(self._close_find)
        find_lay.addWidget(self.btn_find_close)
        right_lay.addWidget(self.find_bar)

        self.editor = QPlainTextEdit()
        self.editor.setObjectName("CodeView")
        self.editor.setReadOnly(True)
        self.editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.editor.setFont(self.code_font)
        fm = QFontMetricsF(self.code_font)
        self.editor.setTabStopDistance(fm.horizontalAdvance(" ") * 4)
        self.editor.setPlaceholderText("Здесь появится восстановленный код и отчёт…")
        self.editor.setToolTip("Ctrl+F — поиск · Ctrl+= / Ctrl+- — масштаб · двойной клик по файлу слева — открыть")
        self.highlighter = CodeHighlighter(self.editor.document())
        right_lay.addWidget(self.editor, 1)

        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([270, 770])
        main.addWidget(splitter, 1)

        # ---------- Progress + status ----------
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(4)
        main.addWidget(self.progress)

        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.status_label = QLabel("Выберите .exe-файл или перетащите его в окно")
        self.status_label.setObjectName("Status")
        self.status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.result_label = QLabel("")
        self.result_label.setObjectName("Hint")
        status_row.addWidget(self.status_label, 1)
        status_row.addWidget(self.result_label, 0, Qt.AlignmentFlag.AlignRight)
        main.addLayout(status_row)

        # ---------- Shortcuts ----------
        for seq, slot in (
            ("Ctrl+O", self.choose_file),
            ("Ctrl+Return", self._primary_clicked),
            ("Ctrl+Enter", self._primary_clicked),
            ("Ctrl+S", self.save_zip),
            ("Ctrl+F", self._open_find),
            ("Ctrl+Shift+S", self.save_selected_file),
            ("Ctrl+=", lambda: self._set_zoom(self._code_px + 1)),
            ("Ctrl++", lambda: self._set_zoom(self._code_px + 1)),
            ("Ctrl+-", lambda: self._set_zoom(self._code_px - 1)),
            ("Ctrl+0", lambda: self._set_zoom(13)),
        ):
            sc = QShortcut(QKeySequence(seq), self)
            sc.activated.connect(slot)

        self._apply_primary_style()
        self._update_buttons()

        geo = self.settings.value("geometry")
        if geo is not None:
            try:
                self.restoreGeometry(geo)
            except Exception:
                pass

        try:
            saved_zoom = int(self.settings.value("zoom", 13))
            if 9 <= saved_zoom <= 28:
                self._set_zoom(saved_zoom)
        except Exception:
            pass

        last_file = self.settings.value("last_file", "")
        if last_file:
            try:
                p = Path(str(last_file))
                if p.is_file():
                    self.select_file(p)
            except Exception:
                pass

    # ---------- helpers ----------
    def _dot_icon(self, suffix: str) -> QIcon:
        color = FILE_COLORS.get(suffix.lower(), "#6b7688")
        icon = self._dot_icons.get(color)
        if icon is None:
            icon = _make_dot_icon(color)
            self._dot_icons[color] = icon
        return icon

    def _set_status(self, text: str, state: str = "normal", tooltip: str = "") -> None:
        self.status_label.setText(text)
        self.status_label.setToolTip(tooltip)
        self.status_label.setProperty("state", state)
        _repolish(self.status_label)

    def _set_progress(self, value: int | None) -> None:
        if value is None:
            self.progress.setRange(0, 0)
        else:
            self.progress.setRange(0, 100)
            self.progress.setValue(max(0, min(100, int(value))))

    def _set_progress_state(self, state: str) -> None:
        self.progress.setProperty("state", state)
        _repolish(self.progress)

    def _apply_primary_style(self) -> None:
        running = self.busy and self.worker is not None
        if running:
            self.btn_primary.setText("Остановка…" if self.cancelling else "Остановить")
            self.btn_primary.setProperty("mode", "danger")
        else:
            self.btn_primary.setText("Декомпилировать")
            self.btn_primary.setProperty("mode", "normal")
        _repolish(self.btn_primary)

    def _update_buttons(self) -> None:
        if self.busy and self.worker is not None:
            self.btn_primary.setEnabled(not self.cancelling)
        else:
            self.btn_primary.setEnabled(bool(self.selected_file) and not self.busy)
        self.btn_zip.setEnabled(bool(self.result) and not self.busy)
        self.btn_folder.setEnabled(bool(self.result))
        self._apply_primary_style()

    def _reset_progress(self) -> None:
        self._set_progress(0)
        self._set_progress_state("run")

    # ---------- file selection ----------
    def _on_file_dropped(self, path: str) -> None:
        self.select_file(Path(path))

    def choose_file(self) -> None:
        if self.busy:
            return
        start_dir = ""
        if self.selected_file and self.selected_file.parent.exists():
            start_dir = str(self.selected_file.parent)
        else:
            last_dir = self.settings.value("last_dir", "")
            if last_dir and Path(str(last_dir)).is_dir():
                start_dir = str(last_dir)
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите файл для декомпиляции",
            start_dir,
            "Исполняемые и библиотеки (*.exe *.dll *.pyc *.pyo *.sys *.ocx);;Все файлы (*)",
        )
        if path:
            self.select_file(Path(path))

    def select_file(self, path: Path) -> None:
        if self.busy:
            self._set_status("Идёт обработка — дождитесь завершения или нажмите «Остановить»")
            return
        path = Path(path)
        if not path.is_file():
            return
        self.selected_file = path
        self.settings.setValue("last_dir", str(path.parent))
        self.settings.setValue("last_file", str(path))
        self._clear_result()
        try:
            det = detect_file(path)
            label = det.get("label", "файл")
        except Exception:
            label = "файл"
        try:
            size_s = human_size(path.stat().st_size)
        except OSError:
            size_s = ""
        self.drop_zone.set_file_info(path.name, f"{size_s} · {label}")
        self._set_status("Файл выбран — нажмите «Декомпилировать»")
        self.result_label.setText("")
        self._reset_progress()
        self._update_buttons()

    def _clear_result(self) -> None:
        self.result = None
        self.current_rel = None
        self.find_bar.setVisible(False)
        self.find_count.setText("")
        self._highlighted_query = None
        self.editor.setExtraSelections([])
        self.tree.clear()
        self._items.clear()
        self._size_map.clear()
        self.highlighter.set_mode("generic", rehighlight=False)
        self.editor.clear()
        self.path_label.setText("Предпросмотр")
        self.info_label.setText("")
        self._set_progress_state("run")
        self._set_progress(0)

    # ---------- decompile ----------
    def _primary_clicked(self) -> None:
        if self.busy and self.worker is not None:
            self.cancel_decompile()
        else:
            self.start_decompile()

    def start_decompile(self) -> None:
        if self.busy or not self.selected_file or not self.selected_file.is_file():
            return
        self._clear_result()
        self.result_label.setText("")
        self.cancelling = False
        self.busy = True
        self._set_progress_state("run")
        self._set_progress(None)
        self._set_status("Запуск…")
        worker = DecompileWorker(self.selected_file, self)
        self.worker = worker
        worker.progress.connect(self._on_progress)
        worker.succeeded.connect(self._on_succeeded)
        worker.failed.connect(self._on_failed)
        worker.cancelled.connect(self._on_cancelled)
        worker.finished.connect(self._on_worker_finished)
        self._update_buttons()
        worker.start()

    def cancel_decompile(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.cancelling = True
            self.worker.request_cancel()
            self._set_status("Остановка…")
            self._update_buttons()

    def _on_progress(self, value: int, text: str) -> None:
        if self.cancelling:
            return
        if value < 0:
            self._set_progress_state("run")
            self._set_progress(None)
        else:
            self._set_progress_state("run")
            self._set_progress(value)
        if text:
            self._set_status(text)

    def _on_succeeded(self, res: AnalysisResult) -> None:
        self.busy = False
        self.cancelling = False
        self.worker = None
        self.result = res
        self._set_progress_state("done")
        self._set_progress(100)
        n = len(res.files)
        plural = _plural(n, "файл", "файла", "файлов")
        self._set_status(f"Готово · {n} {plural} · {res.elapsed:.1f} с", "ok")
        self.result_label.setText(f"{res.kind_label} · {human_size(res.file_path.stat().st_size)}")
        self._populate_tree(res.files)
        self._select_initial(res.files)
        self._update_buttons()

    def _on_failed(self, msg: str) -> None:
        self.busy = False
        self.cancelling = False
        self.worker = None
        self.result = None
        self._set_progress_state("run")
        self._reset_progress()
        first = msg.splitlines()[0] if msg else "неизвестная ошибка"
        self._set_status("Ошибка: " + (first[:120] + ("…" if len(first) > 120 else "")), "error", msg)
        self.highlighter.set_mode("generic", rehighlight=False)
        self.editor.setPlainText(
            "Не удалось выполнить декомпиляцию\n\n"
            + msg
            + "\n\nПроверьте, что файл не повреждён и не защищён паролем/упаковщиком."
        )
        self.path_label.setText("Ошибка")
        self.info_label.setText("")
        self._update_buttons()
        QMessageBox.warning(self, "Декомпиляция не удалась", msg)

    def _on_cancelled(self) -> None:
        self.busy = False
        self.cancelling = False
        self.worker = None
        self._reset_progress()
        self._set_status("Отменено")
        self._update_buttons()

    def _on_worker_finished(self) -> None:
        w = self.sender()
        if w is self.worker:
            self.worker = None
        if w is self.zip_worker:
            self.zip_worker = None
        if w is not None:
            w.deleteLater()

    # ---------- tree & preview ----------
    def _populate_tree(self, files: list[tuple[str, int]]) -> None:
        self.tree.clear()
        self._items.clear()
        self._size_map.clear()
        tree_data: dict = {}
        for rel, size in files:
            self._size_map[rel] = size
            parts = rel.split("/")
            d = tree_data
            for part in parts[:-1]:
                d = d.setdefault(part, {})
            d[parts[-1]] = rel

        def add(children: dict, parent, depth: int):
            for name, value in children.items():
                item = QTreeWidgetItem()
                if isinstance(value, dict):
                    item.setText(0, name)
                    item.setIcon(0, self._folder_icon)
                    item.setFont(0, self._ui_font(600))
                    parent.addChild(item) if isinstance(parent, QTreeWidgetItem) else self.tree.addTopLevelItem(item)
                    add(value, item, depth + 1)
                else:
                    rel = value
                    item.setText(0, name)
                    item.setText(1, human_size(self._size_map.get(rel, 0)))
                    item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    item.setIcon(0, self._dot_icon(Path(name).suffix))
                    item.setData(0, Qt.ItemDataRole.UserRole, rel)
                    item.setToolTip(0, rel)
                    item.setForeground(1, QBrush(QColor("#6a758c")))
                    if isinstance(parent, QTreeWidgetItem):
                        parent.addChild(item)
                    else:
                        self.tree.addTopLevelItem(item)
                    self._items[rel] = item
                if isinstance(value, dict) and depth >= 1:
                    item.setExpanded(depth < 2)

        add(tree_data, None, 0)

    def _ui_font(self, weight: int = 400) -> QFont:
        f = QFont(self.font())
        f.setWeight(QFont.Weight(weight) if weight >= 100 else QFont.Weight.Normal)
        return f

    def _select_initial(self, files: list[tuple[str, int]]) -> None:
        rels = [r for r, _ in files]
        chosen = None
        if any(r.startswith("source/") for r in rels):
            cs = [r for r in rels if r.endswith(".cs") and not r.endswith("AssemblyInfo.cs")]
            if cs:
                chosen = cs[0]
        if chosen is None:
            py = [r for r in rels if r.startswith("decompiled/") and r.endswith(".py")]
            if py:
                chosen = py[0]
        if chosen is None:
            if "report.txt" in rels:
                chosen = "report.txt"
            elif rels:
                chosen = rels[0]
        if chosen and chosen in self._items:
            self.tree.setCurrentItem(self._items[chosen])
            item = self._items[chosen]
            p = item.parent()
            while p is not None:
                p.setExpanded(True)
                p = p.parent()
            self.tree.scrollToItem(item)

    def _on_tree_current_changed(self, current, previous) -> None:
        if current is None or self.result is None:
            return
        rel = current.data(0, Qt.ItemDataRole.UserRole)
        if not rel:
            return
        self._show_preview(str(rel))

    def _mode_for(self, rel: str) -> str:
        low = rel.lower()
        suffix = Path(low).suffix
        if suffix == ".py":
            return "python"
        if suffix == ".cs":
            return "csharp"
        if suffix == ".asm":
            return "asm"
        if suffix == ".txt" and (low.startswith("disassembly/") or "/disassembly/" in low):
            return "asm"
        return "generic"

    def _show_preview(self, rel: str) -> None:
        if self.result is None:
            return
        self.current_rel = rel
        path = self.result.result_dir / rel
        size = self._size_map.get(rel, 0)
        mode = self._mode_for(rel)
        self.path_label.setText(rel)
        truncated_note = ""
        text = ""
        try:
            if path.suffix.lower() in BINARY_SUFFIXES or not path.is_file():
                text = f"Бинарный файл · предпросмотр недоступен\n\n{rel}\n{human_size(size)}\n\nОн сохранён в папке результата и попадёт в ZIP-архив."
                mode = "generic"
            else:
                with open(path, "rb") as f:
                    data = f.read(PREVIEW_LIMIT + 1)
                if len(data) > PREVIEW_LIMIT:
                    data = data[:PREVIEW_LIMIT]
                    truncated_note = " · показаны первые 300 КБ"
                if not data:
                    text = "(пустой файл)"
                elif b"\x00" in data[:4096]:
                    text = f"Бинарный файл · предпросмотр недоступен\n\n{rel}\n{human_size(size)}"
                    mode = "generic"
                else:
                    text = data.decode("utf-8", "replace")
                    if truncated_note:
                        text += "\n\n… (файл больше 300 КБ — показано начало)"
        except Exception as e:
            text = f"Не удалось открыть файл для предпросмотра:\n{e}"
            mode = "generic"
        self.highlighter.set_mode(mode, rehighlight=False)
        self.editor.setPlainText(text)
        self.highlighter.rehighlight()
        self.editor.verticalScrollBar().setValue(0)
        self.editor.horizontalScrollBar().setValue(0)
        info = f"{human_size(size)}"
        if mode in MODE_LABELS:
            info += f" · {MODE_LABELS[mode]}"
        info += truncated_note
        self.info_label.setText(info)
        self._highlighted_query = None
        if self.find_bar.isVisible() and self.find_edit.text():
            self._find_step(reset=True)
        elif self.find_bar.isVisible():
            self.editor.setExtraSelections([])

    # ---------- find, save, open ----------
    def eventFilter(self, obj, event) -> bool:
        if obj is self.find_edit and event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if key == Qt.Key.Key_Escape:
                self._close_find()
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                backward = bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
                self._find_step(backward=backward)
                return True
        return super().eventFilter(obj, event)

    def _open_find(self) -> None:
        if not self.editor.toPlainText():
            return
        sel = self.editor.textCursor().selectedText()
        if sel and "\u2029" not in sel and len(sel) < 200:
            self._find_guard = True
            self.find_edit.setText(sel)
            self._find_guard = False
        self.find_bar.setVisible(True)
        self.find_edit.setFocus()
        self.find_edit.selectAll()
        self._find_step(reset=True)

    def _close_find(self) -> None:
        self.find_bar.setVisible(False)
        self.editor.setExtraSelections([])
        self.editor.setFocus()

    def _set_zoom(self, px: int) -> None:
        px = max(9, min(28, int(px)))
        self._code_px = px
        self.code_font.setPixelSize(px)
        self.editor.setFont(self.code_font)
        fm = QFontMetricsF(self.code_font)
        self.editor.setTabStopDistance(fm.horizontalAdvance(" ") * 4)

    def _highlight_matches(self, query: str) -> None:
        if not query or len(query) > 200:
            self.editor.setExtraSelections([])
            return
        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#2b3f63"))
        fmt.setForeground(QColor("#eef2fa"))
        sels: list[QTextEdit.ExtraSelection] = []
        doc = self.editor.document()
        cur = QTextCursor(doc)
        while len(sels) < 2000:
            cur = doc.find(query, cur)
            if cur.isNull():
                break
            sel = QTextEdit.ExtraSelection()
            sel.cursor = cur
            sel.format = fmt
            sels.append(sel)
        self.editor.setExtraSelections(sels)

    def _on_find_text_changed(self, text: str) -> None:
        if self._find_guard:
            return
        self._find_step(reset=True)

    def _find_step(self, backward: bool = False, reset: bool = False) -> None:
        query = self.find_edit.text()
        if reset or query != getattr(self, "_highlighted_query", None):
            self._highlighted_query = query
            self._highlight_matches(query)
        if not query:
            self.find_count.setText("")
            return
        if reset:
            cur = self.editor.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.Start)
            self.editor.setTextCursor(cur)
        flags = QTextDocument.FindFlag.FindBackward if backward else QTextDocument.FindFlag(0)
        found = self.editor.find(query, flags)
        if not found:
            cur = self.editor.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.End if backward else QTextCursor.MoveOperation.Start)
            self.editor.setTextCursor(cur)
            found = self.editor.find(query, flags)
        if not found:
            self.find_count.setText("нет совпадений")
            return
        text_low = self.editor.toPlainText().lower()
        q_low = query.lower()
        total = text_low.count(q_low)
        pos = self.editor.textCursor().selectionStart()
        ordinal = text_low[:pos].count(q_low) + 1
        self.find_count.setText(f"{min(ordinal, total)} из {total}")

    def _open_selected_file(self, item, column: int) -> None:
        if self.result is None:
            return
        rel = item.data(0, Qt.ItemDataRole.UserRole)
        if rel:
            p = self.result.result_dir / str(rel)
            if p.is_file():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))

    def save_selected_file(self) -> None:
        if self.busy or self.result is None or not self.current_rel:
            return
        src = self.result.result_dir / self.current_rel
        if not src.is_file():
            return
        default_path = self.result.file_path.parent / Path(self.current_rel).name
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить файл", str(default_path))
        if not path:
            return
        dst = Path(path)
        try:
            shutil.copyfile(src, dst)
        except OSError as e:
            QMessageBox.warning(self, "Не удалось сохранить файл", str(e))
            return
        self._set_status(f"Файл сохранён · {dst.name}", "ok", str(dst))

    # ---------- zip & folder ----------
    def save_zip(self) -> None:
        if self.busy or self.result is None:
            return
        res = self.result
        default_dir = res.file_path.parent
        last_zip_dir = self.settings.value("last_zip_dir", "")
        if last_zip_dir and Path(str(last_zip_dir)).is_dir():
            default_dir = Path(str(last_zip_dir))
        default_path = default_dir / f"{res.file_path.stem}_decompiled.zip"
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить ZIP-архив", str(default_path), "ZIP-архив (*.zip)")
        if not path:
            return
        zip_path = Path(path)
        if zip_path.suffix.lower() != ".zip":
            zip_path = zip_path.with_name(zip_path.name + ".zip")
        self.settings.setValue("last_zip_dir", str(zip_path.parent))
        self.busy = True
        self.cancelling = False
        self._set_progress_state("run")
        self._set_progress(None)
        self._set_status("Упаковка в ZIP…")
        worker = ZipWorker(res.result_dir, zip_path, self)
        self.zip_worker = worker
        worker.done.connect(self._on_zip_done)
        worker.failed.connect(self._on_zip_failed)
        worker.finished.connect(self._on_worker_finished)
        self._update_buttons()
        worker.start()

    def _on_zip_done(self, zip_path: str, count: int, zsize: int) -> None:
        self.busy = False
        self.cancelling = False
        self.zip_worker = None
        self._set_progress_state("done")
        self._set_progress(100)
        plural = _plural(count, "файл", "файла", "файлов")
        self._set_status(f"ZIP сохранён · {human_size(zsize)} · {count} {plural}", "ok", zip_path)
        self._update_buttons()

        box = QMessageBox(self)
        box.setWindowTitle("Decompil")
        box.setIcon(QMessageBox.Icon.Information)
        box.setText("Архив сохранён")
        box.setInformativeText(f"{zip_path}\n{human_size(zsize)} · {count} {plural}")
        open_btn = box.addButton("Открыть папку", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Готово", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is open_btn:
            _open_in_explorer(Path(zip_path))

    def _on_zip_failed(self, msg: str) -> None:
        self.busy = False
        self.cancelling = False
        self.zip_worker = None
        self._set_progress(None)
        self._reset_progress()
        self._set_status("Ошибка ZIP: " + msg[:120], "error", msg)
        self._update_buttons()
        QMessageBox.warning(self, "Не удалось сохранить ZIP", msg)

    def open_folder(self) -> None:
        if self.result is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.result.result_dir)))

    # ---------- window events ----------
    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._dwmed:
            self._dwmed = True
            _enable_dark_title_bar(self)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            for u in event.mimeData().urls():
                if u.isLocalFile() and Path(u.toLocalFile()).is_file():
                    event.acceptProposedAction()
                    if not self.busy:
                        self.drop_zone._set_drag(True)
                    return
        event.ignore()

    def dragLeaveEvent(self, event) -> None:
        self.drop_zone._set_drag(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        self.drop_zone._set_drag(False)
        for u in event.mimeData().urls():
            if u.isLocalFile():
                p = Path(u.toLocalFile())
                if p.is_file():
                    event.acceptProposedAction()
                    self.select_file(p)
                    return
        event.ignore()

    def closeEvent(self, event) -> None:
        for attr in ("worker", "zip_worker"):
            w = getattr(self, attr)
            if w is not None and w.isRunning():
                try:
                    w.request_cancel()
                except Exception:
                    pass
                w.wait(4000)
        try:
            self.settings.setValue("geometry", self.saveGeometry())
            self.settings.setValue("zoom", self._code_px)
        except Exception:
            pass
        super().closeEvent(event)


def main() -> int:
    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Decompil.App.1")
        except Exception:
            pass
    app = QApplication([])
    app.setApplicationName("Decompil")
    app.setOrganizationName("Decompil")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    icon = _make_app_icon(64)
    app.setWindowIcon(icon)
    cleanup_old_work()
    win = MainWindow()
    win.setWindowIcon(icon)
    win.show()
    return app.exec()
