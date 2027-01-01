from collections import deque
from threading import Event
from time import monotonic

from PySide6.QtCore import QSortFilterProxyModel
from PySide6.QtGui import (
    QStandardItemModel,
    QStandardItem,
    QBrush,
    QIcon,
    QPixmap,
    QPainter,
    QPen,
    QColor,
    QPalette,
    QPolygon,
)
from PySide6.QtCore import QSize, Qt, QTimer, QPoint
from PySide6.QtWidgets import QTreeView
from PySide6.QtWidgets import (
    QVBoxLayout,
    QHBoxLayout,
    QPushButton,
    QLineEdit,
    QSpinBox,
    QWidget,
    QHeaderView,
    QAbstractItemView,
    QFrame,
    QLabel,
)
from binaryninja.settings import Settings

from binaryninja import (
    Function,
    ThemeColor,
    BackgroundTaskThread,
    execute_on_main_thread,
    log_error,
)
from binaryninja.enums import SymbolType
from binaryninjaui import getThemeColor


from .callgraph import describe_function, get_call_graph, same_function as _same_func
from .demangle import demangle_name
from .treewalk import collect_rows, prepare_tree


# Lazy-loading safety caps. Rendering the whole call tree eagerly is exponential in
# dense graphs, so children load on demand and reveals are budgeted. Kept as module
# constants for now (easy to promote to Settings later).
MAX_CHILDREN_PER_NODE = 500  # children shown under one node before a "… N more" row
AUTO_EXPAND_NODES = 3000  # safety cap on rows auto-expanded (to func_depth) on navigation
EXPAND_ALL_NODES = 5000  # rows revealed by the expand-all (+) button
SEARCH_TREE_NODES = 20000  # render safety cap on the pruned search-result call tree
RENDER_BATCH_SIZE = 128
RENDER_SLICE = 0.008  # seconds before yielding to Qt


def _pm_icon(color: QColor, plus: bool, size: int = 16) -> QIcon:
    """Draw a plain plus (expand) or minus (collapse) glyph — no surrounding box."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(QPen(color, 2))
    m = 3  # margin from the edges
    c = size // 2
    painter.drawLine(m, c, size - m, c)  # horizontal bar (minus / part of plus)
    if plus:
        painter.drawLine(c, m, c, size - m)  # vertical bar completes the plus
    painter.end()
    return QIcon(pixmap)


def _arrow_icon(color: QColor, up: bool, size: int = 16) -> QIcon:
    """Draw an up (prev) or down (next) arrow icon."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(QPen(color, 2))
    painter.drawLine(8, 4, 8, 12)  # shaft
    if up:
        painter.drawLine(5, 7, 8, 4)
        painter.drawLine(8, 4, 11, 7)
    else:
        painter.drawLine(5, 9, 8, 12)
        painter.drawLine(8, 12, 11, 9)
    painter.end()
    return QIcon(pixmap)


def _recursion_icon(color: QColor, size: int = 16) -> QIcon:
    """Draw a circular-arrow icon marking a recursive (cycle) call."""
    from PySide6.QtCore import QRectF

    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(QPen(color, 2))
    painter.setBrush(Qt.NoBrush)
    # ~300-degree arc leaving a gap, plus an arrowhead at the gap.
    painter.drawArc(QRectF(3, 3, 10, 10), 60 * 16, 300 * 16)
    painter.setBrush(color)
    painter.drawPolygon(QPolygon([QPoint(11, 2), QPoint(14, 6), QPoint(9, 6)]))
    painter.end()
    return QIcon(pixmap)


def _button_icon(kind: str, color: QColor, size: int = 16) -> QIcon:
    """Draw a small, theme-colored toolbar icon at runtime (``kind`` is "pin",
    "remove" or "graph"). Shared by the current-function toolbar (here) and imported
    by init.py."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(QPen(color, 2))
    if kind == "pin":
        painter.setBrush(color)
        # A thumbtack: a domed head above a centered downward spike.
        painter.drawEllipse(3, 1, 10, 5)
        painter.drawPolygon(QPolygon([QPoint(6, 5), QPoint(10, 5), QPoint(8, 15)]))
    elif kind == "graph":
        # Three nodes joined by edges (a mini call graph).
        top, left, right = QPoint(8, 3), QPoint(3, 13), QPoint(13, 13)
        painter.drawLine(top, left)
        painter.drawLine(top, right)
        painter.setBrush(color)
        for center in (top, left, right):
            painter.drawEllipse(center, 2, 2)
    else:  # "remove": an X
        painter.drawLine(4, 4, size - 4, size - 4)
        painter.drawLine(size - 4, 4, 4, size - 4)
    painter.end()
    return QIcon(pixmap)


class _FnTask(BackgroundTaskThread):
    """Run a plain callable on a Binary Ninja worker thread (keeps the UI free
    during the compute-heavy call-graph walk)."""

    def __init__(self, title, fn):
        super().__init__(title, can_cancel=False)
        self._fn = fn

    def run(self):
        try:
            self._fn()
        except Exception:
            pass


def _run_in_background(title, fn):
    _FnTask(title, fn).start()


def _preview_address(sidebar, bv, address):
    if sidebar is not None:
        prev = sidebar.prev_location
        sidebar.skip_next_update = prev is None or prev[0] != address
    if bv.navigate(bv.view, address) is False and sidebar is not None:
        sidebar.skip_next_update = False


class CalltreeWidget(QWidget):
    """One call-tree tab: the current-function label plus the incoming and
    outgoing call trees. ``sidebar`` owns this widget and is passed down so tree
    clicks can tell it whether to re-root the Current tab on navigation."""

    def __init__(self, sidebar=None):
        super().__init__()
        in_func_depth = Settings().get_integer("calltree.in_depth")
        out_func_depth = Settings().get_integer("calltree.out_depth")

        self.in_calltree = CallTreeLayout("Incoming Calls", in_func_depth, True, sidebar)
        self.out_calltree = CallTreeLayout("Outgoing Calls", out_func_depth, False, sidebar)
        self.cur_func_layout = CurrentFunctionNameLayout(sidebar)
        self.cur_func_text = self.cur_func_layout.cur_func_text

        calltree_layout = QVBoxLayout()
        calltree_layout.addLayout(self.cur_func_layout)
        calltree_layout.addLayout(self.in_calltree)
        calltree_layout.addLayout(self.out_calltree)
        calltree_layout.setSpacing(0)
        calltree_layout.setContentsMargins(0, 0, 0, 0)
        self.setLayout(calltree_layout)


class BNFuncItem(QStandardItem):
    """A tree row bound to a Binary Ninja ``Function``.

    ``level`` is the 1-based tree depth (top-level rows are level 1); ``loaded`` tracks whether
    the row's real children have been populated, and ``expandable`` whether it may
    have children at all (both drive lazy loading).
    """

    def __init__(self, func: Function, text: str, brush: QBrush, level: int):
        super().__init__()
        self.func = func
        self.level = level
        self.loaded = False
        self.expandable = False
        self.setText(text)
        self.setForeground(brush)
        self.setEditable(False)


class MoreItem(QStandardItem):
    """The clickable "… N more" overflow row under a node whose child count exceeds
    ``MAX_CHILDREN_PER_NODE``. Clicking it loads the next page of children (see
    ``CallTreeLayout._load_more``)."""

    is_more = True

    def __init__(self, count, parent_item, parent_func, parent_level, path, shown):
        super().__init__(f"… {count} more")
        self.setEditable(False)
        self.parent_item = parent_item
        self.parent_func = parent_func
        self.parent_level = parent_level
        self.path = path
        self.shown = shown


class _FuncNameLineEdit(QLineEdit):
    """Read-only function-name field for the current-function row. Because the box is
    pinned to the (narrow) search-box width, a long name is shown from the start and its
    full text is exposed as a tooltip. Clicks are routed to the preview / commit
    callbacks."""

    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setAlignment(Qt.AlignLeft)
        self._on_click = None
        self._on_double = None

    def setText(self, text):
        super().setText(text)
        self.setCursorPosition(0)  # show the start of a long name, not the end
        self.setToolTip(text)  # full name on hover

    def mousePressEvent(self, event):
        if self._on_click is not None:
            self._on_click(event)

    def mouseDoubleClickEvent(self, event):
        if self._on_double is not None:
            self._on_double(event)


class CurrentFunctionNameLayout(QHBoxLayout):
    """Header showing the pane's root function. Clicking mirrors the call trees: a
    single click previews (navigate the main view without re-rooting the Current
    tab), a double click commits (navigate and re-root the Current tab)."""

    def __init__(self, sidebar=None):
        super().__init__()
        self.sidebar = sidebar
        self.binary_view = None
        self.function = None
        # A read-only line edit that stretches to fill the row (buttons stay right-
        # aligned); long names show from the start and expose the full text as a tooltip.
        self.cur_func_text = _FuncNameLineEdit()
        self.cur_func_text._on_click = self.preview_func
        self.cur_func_text._on_double = self.goto_func
        super().addWidget(self.cur_func_text, 1)  # stretch so buttons stay right-aligned
        self._add_toolbar()

    def _add_toolbar(self):
        """Graph / pin / close buttons on the current-function row, right-aligned and
        styled like the per-pane search toolbar (25x25). They drive the owning
        sidebar, so they are only added when one is present."""
        if self.sidebar is None:
            return
        btn_size = QSize(25, 25)
        icon_color = self.cur_func_text.palette().color(QPalette.ButtonText)

        self.graph_button = QPushButton()
        self.graph_button.setIcon(_button_icon("graph", icon_color))
        self.graph_button.setToolTip(
            "Open a call graph of the functions currently shown in both trees"
        )
        self.graph_button.setFixedSize(btn_size)
        self.graph_button.clicked.connect(self.sidebar.create_call_graph)

        self.pin_button = QPushButton()
        self.pin_button.setIcon(_button_icon("pin", icon_color))
        self.pin_button.setToolTip("Pin the current call tree in a new tab")
        self.pin_button.setFixedSize(btn_size)
        self.pin_button.clicked.connect(self.sidebar.pin_current_tab)

        self.close_button = QPushButton()
        self.close_button.setIcon(_button_icon("remove", icon_color))
        self.close_button.setToolTip("Remove the active pinned tab")
        self.close_button.setFixedSize(btn_size)
        self.close_button.clicked.connect(self.sidebar.remove_current_tab)

        separator = QFrame()
        separator.setFrameShape(QFrame.VLine)
        separator.setFrameShadow(QFrame.Sunken)

        # [function box ··········] (space) [graph] | [pin] [close]
        self.addSpacing(8)  # gap between the current-function box and the graph button
        self.addWidget(self.graph_button)
        self.addSpacing(6)
        self.addWidget(separator)
        self.addSpacing(6)
        self.addWidget(self.pin_button)
        self.addWidget(self.close_button)

    @property
    def cur_func(self):
        return self.function

    @cur_func.setter
    def cur_func(self, func):
        self.function = func

    def preview_func(self, event):
        """Single click: navigate the main view to the function without re-rooting
        the Current tab. skip_next_update is only armed when the navigation will
        actually move the view; otherwise the flag would dangle (no location change
        to consume it) and swallow the next real navigation."""
        func = self.function
        if func is None or self.binary_view is None:
            return
        if self.sidebar is not None:
            self.sidebar.preview_cancel.set()
        _preview_address(self.sidebar, self.binary_view, func.start)

    def goto_func(self, event):
        """Double click: navigate the main view to the function and re-root the
        Current tab onto it. The re-root is done explicitly because single and
        double click target the same address, so the double click's navigate may be
        a no-op that fires no location change."""
        func = self.function
        if func is None or self.binary_view is None:
            return
        if self.sidebar is not None:
            self.sidebar.preview_cancel.set()
            self.sidebar.set_current_function(func)
            self.sidebar.skip_next_update = False
        self.binary_view.navigate(self.binary_view.view, func.start)


# Search bar plus expand/collapse and depth controls for one CallTreeLayout.
class CallTreeUtilLayout(QHBoxLayout):
    def __init__(self, calltree: "CallTreeLayout"):
        super().__init__()
        self.calltree = calltree
        btn_size = QSize(25, 25)
        icon_color = calltree.treeview.palette().color(QPalette.ButtonText)

        self.func_filter = QLineEdit()
        self.func_filter.setPlaceholderText("search all calls (Enter)")
        # Search is explicit (press Enter), not per-keystroke.
        self.func_filter.returnPressed.connect(self.trigger_search)
        # Built-in clear (x) button, shown only while there's text; clearing it drops
        # the search and restores the normal call tree.
        self.func_filter.setClearButtonEnabled(True)
        self.func_filter.textChanged.connect(self._on_search_text_changed)

        # "cur of total" match counter, shown to the right of the search box only while
        # a search is active (blank during normal browsing so an idle "0 of 0" is never
        # mistaken for a failed search). A persistent min-width keeps the slot stable.
        self.match_label = QLabel("")
        self.match_label.setToolTip("Current match / total matches")
        self.match_label.setAlignment(Qt.AlignCenter)
        self.match_label.setMinimumWidth(52)

        self.prev_button = QPushButton()
        self.prev_button.setIcon(_arrow_icon(icon_color, up=True))
        self.prev_button.setToolTip("Previous match")
        self.prev_button.setFixedSize(btn_size)
        self.prev_button.clicked.connect(self.calltree.prev_match)

        self.next_button = QPushButton()
        self.next_button.setIcon(_arrow_icon(icon_color, up=False))
        self.next_button.setToolTip("Next match")
        self.next_button.setFixedSize(btn_size)
        self.next_button.clicked.connect(self.calltree.next_match)

        super().addWidget(self.func_filter)
        super().addWidget(self.match_label)
        super().addSpacing(6)  # gap before the prev/next match buttons
        super().addWidget(self.prev_button)
        super().addWidget(self.next_button)

    def set_match_count(self, cur, total):
        self.match_label.setText(f"{cur} of {total}")

    def clear_match_count(self):
        self.match_label.setText("")

    def trigger_search(self):
        self.calltree.do_search(self.func_filter.text())

    def _on_search_text_changed(self, text):
        # When the box is emptied (clear button or deleting), drop the active search and
        # restore the normal call tree. Non-empty edits still wait for Enter / the button.
        if not text:
            self.calltree.do_search("")


# Per-pane header: the "<direction> Calls" label plus the depth + expand/collapse
# controls (moved here from the search toolbar), sized like the search row.
class CallTreeHeaderLayout(QHBoxLayout):
    def __init__(self, calltree: "CallTreeLayout", label_name: str):
        super().__init__()
        self.calltree = calltree
        btn_size = QSize(25, 25)
        icon_color = calltree.treeview.palette().color(QPalette.ButtonText)

        self.label = QLabel(label_name)

        self.spinbox = QSpinBox()
        self.spinbox.valueChanged.connect(self.spinbox_changed)
        self.spinbox.setValue(calltree.func_depth)

        self.expand_all_button = QPushButton()
        self.expand_all_button.setIcon(_pm_icon(icon_color, plus=True))
        self.expand_all_button.setToolTip(f"Expand up to {EXPAND_ALL_NODES:,} rows")
        self.expand_all_button.setFixedSize(btn_size)
        self.expand_all_button.clicked.connect(calltree.expand_all)

        self.collapse_all_button = QPushButton()
        self.collapse_all_button.setIcon(_pm_icon(icon_color, plus=False))
        self.collapse_all_button.setToolTip("Collapse all")
        self.collapse_all_button.setFixedSize(btn_size)
        self.collapse_all_button.clicked.connect(calltree.collapse_all)

        # [<direction> Calls ················] [depth] (space) [⊞] [⊟]
        super().addWidget(self.label)
        super().addStretch(1)
        super().addWidget(self.spinbox)
        super().addSpacing(6)  # gap between the depth box and the expand button
        super().addWidget(self.expand_all_button)
        super().addWidget(self.collapse_all_button)

    def spinbox_changed(self):
        self.calltree.func_depth = self.spinbox.value()
        if self.calltree.cur_func is not None:
            self.calltree.update_widget(self.calltree.cur_func)


class _CalltreeTreeView(QTreeView):
    """QTreeView that re-applies its column width on resize *and* on show so the single
    column keeps spanning at least the viewport (uniform row/header background, no dead
    white strip on the right) while still overflowing into a horizontal scroll for long
    names. The show hook matters for pinned tabs, which are built while hidden (viewport
    width 0) and are not otherwise re-fit when first displayed."""

    def __init__(self):
        super().__init__()
        self._on_resize = None

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self._on_resize is not None:
            self._on_resize()

    def showEvent(self, event):
        super().showEvent(event)
        if self._on_resize is not None:
            self._on_resize()


class CallTreeLayout(QVBoxLayout):
    def __init__(self, label_name: str, depth: int, is_caller: bool, sidebar=None):
        super().__init__()
        self.sidebar = sidebar
        self.label_name = label_name
        self.is_caller = is_caller
        self.func_depth = depth
        self.cur_func = None
        self.binary_view = None
        self._expanding = False
        self._expanding_func = None
        self._expand_token = 0
        self._rows_generation = 0
        self._build_gen = 0
        self._search_active = False
        self._auto_expanding = False
        self._collapsed = False
        if sidebar is None:
            self.preview_cancel = Event()
        self._match_items = []
        self._match_index = -1
        self._brush_func = None
        self._brush_import = None
        self._recursion_qicon = None
        self._cancel = Event()
        self._content_width = 0  # widest laid-out row (see _fit_column)

        self.treeview = _CalltreeTreeView()
        self.treeview.destroyed.connect(lambda: self._cancel.set())
        self.model = QStandardItemModel()
        self.proxy_model = QSortFilterProxyModel(self.treeview)
        self.proxy_model.setSourceModel(self.model)
        self.treeview.setModel(self.proxy_model)
        self.treeview.setExpandsOnDoubleClick(False)
        self.treeview.setUniformRowHeights(True)
        # Track width as we insert rows rather than re-measuring the entire tree.
        header = self.treeview.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.Interactive)
        self.treeview.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.treeview.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.treeview.setTextElideMode(Qt.ElideNone)
        # The "<direction> Calls" label lives in the header row now (with the depth +
        # expand/collapse controls), so hide the tree's own column header.
        self.treeview.setHeaderHidden(True)

        # Single click jumps to the call site; double click drills into the function.
        self.treeview.clicked.connect(self.goto_first_func_use)
        self.treeview.doubleClicked.connect(self.goto_func)
        # Lazily populate a row's children the first time it is expanded.
        self.treeview.expanded.connect(self._on_item_expanded)
        # Keep the column spanning the viewport as the pane is resized.
        self.treeview._on_resize = self._fit_column

        self.set_label(self.label_name)
        self.header = CallTreeHeaderLayout(self, self.label_name)
        super().addLayout(self.header)
        super().addWidget(self.treeview)
        self.util = CallTreeUtilLayout(self)
        super().addLayout(self.util)

    def do_search(self, text):
        """Search the *entire* call subtree (every callee/caller, ignoring the depth
        and node caps) for functions whose name matches ``text``, then show the
        pruned call tree of the paths leading to each match (matches in bold).

        Triggered explicitly (Enter or the search button), not per keystroke. The
        whole walk + name matching runs on a background thread; only the Qt tree is
        built on the main thread. An empty query restores the normal call tree."""
        text = text.strip()
        if not text:
            self._exit_search()
            return
        if self.cur_func is None or self.binary_view is None:
            return
        self._expand_token += 1
        self._expanding = False
        self._expanding_func = None
        self._search_active = True
        self._show_info("Searching all calls…")
        self._request_rows(text.lower())

    def _request_rows(self, needle=None):
        self._rows_generation += 1
        generation = self._rows_generation
        target, is_caller, bv = self.cur_func, self.is_caller, self.binary_view
        budget = SEARCH_TREE_NODES if needle is not None else EXPAND_ALL_NODES
        title = "Calltree: searching all calls" if needle else "Calltree: expanding call tree"

        def get_name(func):
            raw = func.name or f"sub_{func.start:x}"
            try:
                return demangle_name(bv, raw) or raw
            except Exception:
                return raw

        def prepare(cancelled):
            return collect_rows(target, is_caller, budget, get_name, cancelled, needle)

        def apply(rows):
            if generation != self._rows_generation:
                return
            self.model.removeRow(0)  # loading indicator
            self._expanding = False
            self._expanding_func = None
            if rows is None:
                self._append_info(self.model.invisibleRootItem(), "Could not load calls")
            elif not rows:
                text = "No matches" if self._search_active else "No functions"
                self._append_info(self.model.invisibleRootItem(), text)
            else:
                self._ensure_brushes()
                self._render_batch(self._insert_rows(rows), self._cancel)

        self._submit(title, prepare, apply)

    def _insert_rows(self, rows):
        parents = {0: self.model.invisibleRootItem()}
        loaded = []
        for row in rows:
            parent = parents[row.level - 1]
            if row.level > 1 and not parent.loaded:
                loaded.append(parent)
                parent.loaded = True
            parents[row.level] = self._append_function(
                parent, row.func, row.name, row.symbol_type, row.level,
                row.recursive, row.matched,
            )
            yield
        yield from self._expand_loaded(loaded)
        if self._collapsed:
            self._update_match_counter()
        elif self._match_items:  # auto-select the first match
            self._match_index = 0
            self._select_match()

    def next_match(self):
        self._step_match(1)

    def prev_match(self):
        self._step_match(-1)

    def _step_match(self, delta):
        if not self._match_items:
            return
        if self._match_index < 0:
            self._match_index = 0 if delta > 0 else len(self._match_items) - 1
        else:
            self._match_index = (self._match_index + delta) % len(self._match_items)
        self._select_match()

    def _select_match(self):
        # Highlight + scroll to the current match. Does not navigate the disassembly
        # view (double-click still does that); this is pure in-tree navigation.
        self._update_match_counter()
        item = self._match_items[self._match_index]
        proxy_index = self.proxy_model.mapFromSource(self.model.indexFromItem(item))
        if not proxy_index.isValid():
            return
        self.treeview.setCurrentIndex(proxy_index)
        # Defer the centering scroll: right after expansion the view has not finished
        # laying rows out, so an immediate scrollTo uses stale positions and the
        # match lands off-center. Running it on the next event-loop turn centers it.
        QTimer.singleShot(0, self._center_current_match)

    def _center_current_match(self):
        if self._cancel.is_set() or not (0 <= self._match_index < len(self._match_items)):
            return
        item = self._match_items[self._match_index]
        proxy_index = self.proxy_model.mapFromSource(self.model.indexFromItem(item))
        if not proxy_index.isValid():
            return
        self.treeview.scrollTo(proxy_index, QAbstractItemView.PositionAtCenter)
        # scrollTo centers vertically but jams a deeply-indented (far-right) match to
        # the right edge horizontally. Re-center the match's left edge (the start of
        # its name) in the viewport so it isn't lost off-screen on wide trees.
        hbar = self.treeview.horizontalScrollBar()
        rect = self.treeview.visualRect(proxy_index)
        viewport_w = self.treeview.viewport().width()
        item_left = rect.left() + hbar.value()  # absolute x in content coords
        hbar.setValue(max(0, item_left - viewport_w // 2))

    def _update_match_counter(self):
        if not hasattr(self, "util"):
            return
        # The counter is a search indicator: only show it while a search is active, so
        # a normal (unsearched) call tree never sits next to a misleading "0 of 0".
        if not self._search_active:
            self.util.clear_match_count()
            return
        total = len(self._match_items)
        cur = self._match_index + 1 if total else 0
        self.util.set_match_count(cur, total)

    def _show_info(self, text):
        self._reset_model()
        self._append_info(self.model.invisibleRootItem(), text)

    def _append_info(self, root, text):
        item = QStandardItem(text)
        item.setEditable(False)
        item.setSelectable(False)
        root.appendRow(item)

    def _reset_model(self):
        self._build_gen += 1
        self._rows_generation += 1
        self._cancel.set()
        self._cancel = Event()
        self._expanding = False
        self._expanding_func = None
        self._collapsed = False
        self.proxy_model.setFilterRegularExpression("")
        self.model.clear()
        self._content_width = 0
        self._match_items = []
        self._match_index = -1
        self._update_match_counter()
        self.set_label(self.label_name)

    def _exit_search(self):
        was_active = self._search_active
        self._search_active = False
        if was_active and self.cur_func is not None:
            self.update_widget(self.cur_func, force=True)

    def expand_all(self):
        """Show the entire reachable call subtree (ignoring the depth setting and the
        auto-expand cap), bounded by EXPAND_ALL_NODES. The heavy walk runs on a
        background thread; the tree is built on the main thread when it finishes."""
        if self.cur_func is None or self.binary_view is None:
            return
        if self._expanding and _same_func(self._expanding_func, self.cur_func):
            return
        if hasattr(self, "util") and self.util.func_filter.text():
            self.util.func_filter.blockSignals(True)
            self.util.func_filter.clear()
            self.util.func_filter.blockSignals(False)
        self._search_active = False  # + overrides a shown search result
        self._expand_token += 1
        self._show_info("Loading…")
        self._expanding = True
        self._expanding_func = self.cur_func
        self._request_rows()

    def collapse_all(self):
        self._collapsed = True
        self.treeview.collapseAll()
        self._fit_column()

    def goto_first_func_use(self, index):
        """Single click: navigate to where the parent calls this function, without
        re-rooting the Current tab."""
        owner = self.sidebar if self.sidebar is not None else self
        owner.preview_cancel.set()
        source_index = self.proxy_model.mapToSource(index)
        item = self.model.itemFromIndex(source_index)
        if getattr(item, "is_more", False):
            self._load_more(item)
            return
        func = getattr(item, "func", None)
        if func is None:  # a placeholder row, not a function row
            return
        bv = self.binary_view
        if bv is None:
            return

        parent_item = self.model.itemFromIndex(source_index.parent())
        parent_func = getattr(parent_item, "func", None) or self.cur_func
        if parent_func is None:
            return

        if self.is_caller:
            caller, callee = func, parent_func
        else:
            caller, callee = parent_func, func

        preview_cancel = Event()
        owner.preview_cancel = preview_cancel

        def find_site(cancelled):
            if preview_cancel.is_set() or cancelled():
                return None
            target = callee.start
            for ref in caller.call_sites:
                if preview_cancel.is_set() or cancelled():
                    return None
                arch = getattr(ref, "arch", None)
                callees = (
                    bv.get_callees(ref.address, ref.function, arch)
                    if arch is not None
                    else bv.get_callees(ref.address, ref.function)
                )
                if target in callees:
                    return ref.address
            return None

        def preview(address):
            if address is None or preview_cancel.is_set():
                return
            _preview_address(self.sidebar, bv, address)

        self._submit("Calltree: finding call site", find_site, preview)

    def goto_func(self, index):
        """Double click: navigate to the function start and let the Current tab
        re-root onto it."""
        owner = self.sidebar if self.sidebar is not None else self
        owner.preview_cancel.set()
        item = self.model.itemFromIndex(self.proxy_model.mapToSource(index))
        func = getattr(item, "func", None)
        if func is None or self.binary_view is None:
            return
        if self.sidebar is not None:
            self.sidebar.set_current_function(func)
        self._request_skip_update(False)
        self.binary_view.navigate(self.binary_view.view, func.start)

    def _request_skip_update(self, value: bool):
        # Tell the owning sidebar whether the next view-location change (caused by
        # the navigate() call below) should skip re-rendering the Current tab. This
        # works from any tab, including pinned snapshots.
        if self.sidebar is not None:
            self.sidebar.skip_next_update = value

    def _call_graph(self):
        """Return the shared CallGraph when a view is active."""
        bv = self.binary_view
        return get_call_graph(bv) if bv is not None else None

    # ------------------------------------------------------------------ #
    # Lazy tree building
    # ------------------------------------------------------------------ #
    def _ensure_brushes(self):
        if self._brush_func is None:
            self._brush_func = QBrush(getThemeColor(ThemeColor.CodeSymbolColor))
            self._brush_import = QBrush(getThemeColor(ThemeColor.ImportColor))
        if self._recursion_qicon is None:
            color = self.treeview.palette().color(QPalette.WindowText)
            self._recursion_qicon = _recursion_icon(color)

    def _append_row(self, parent, item, level):
        parent.appendRow(item)
        index = self.proxy_model.mapFromSource(self.model.indexFromItem(item))
        width = self.treeview.sizeHintForIndex(index).width()
        self._content_width = max(
            self._content_width, width + level * self.treeview.indentation()
        )

    def _append_function(
        self, parent, func, name, symbol_type, level, recursive, matched=False
    ):
        is_func = symbol_type == SymbolType.FunctionSymbol
        brush = self._brush_func if is_func else self._brush_import
        item = BNFuncItem(func, name, brush, level)
        if recursive:
            item.setIcon(self._recursion_qicon)
        if matched:
            font = item.font()
            font.setBold(True)
            item.setFont(font)
            self._match_items.append(item)
        self._append_row(parent, item, level)
        return item

    def _render_batch(self, steps, cancel):
        """Yield between small batches, including during the expansion pass."""
        deadline = monotonic() + RENDER_SLICE
        try:
            for _ in range(RENDER_BATCH_SIZE):
                if cancel.is_set():
                    return
                next(steps)
                if monotonic() >= deadline:
                    break
        except StopIteration:
            if not cancel.is_set():
                self._fit_column()
            return
        QTimer.singleShot(1, lambda: self._render_batch(steps, cancel))

    @staticmethod
    def _placeholder():
        # A dummy child so a row shows an expand arrow before its real children are
        # loaded (see _ensure_children / _on_item_expanded).
        item = QStandardItem()
        item.setEditable(False)
        return item

    def _submit(self, title, prepare, apply, debounce=False):
        """Keep worker and queued UI callbacks tied to the model they started on."""
        cancel, bv = self._cancel, self.binary_view

        def deliver(result):
            if not cancel.is_set() and self.binary_view is bv:
                apply(result)

        def work():
            try:
                result = prepare(cancel.is_set)
            except Exception as exc:
                log_error(f"{title}: {exc}")
                result = None
            if not cancel.is_set():
                execute_on_main_thread(lambda: deliver(result))

        def start():
            if not cancel.is_set() and self.binary_view is bv:
                _run_in_background(title, work)

        if debounce:
            QTimer.singleShot(35, start)
        else:
            start()

    def _request_page(self, parent, func, level, path, offset=0):
        graph = self._call_graph()
        if graph is None:
            return
        revision = graph.begin_page()
        initial = parent is None
        bv, is_caller = self.binary_view, self.is_caller
        depth = self.func_depth if initial else 1
        budget = MAX_CHILDREN_PER_NODE
        if initial:
            budget = Settings().get_integer("calltree.max_nodes") or AUTO_EXPAND_NODES
            parent = self.model.invisibleRootItem()
        self._append_info(parent, "Loading…")

        def prepare(cancelled):
            return prepare_tree(
                func, is_caller, depth, budget, MAX_CHILDREN_PER_NODE,
                lambda f: describe_function(bv, f), cancelled, path, offset,
            )

        def apply(tree):
            parent.removeRow(parent.rowCount() - 1)  # loading indicator
            if tree is None:
                self._append_info(parent, "Could not load calls")
                return
            steps = self._render_page(parent, tree, level, path, offset, graph, revision)
            self._render_batch(steps, self._cancel)

        self._submit("Calltree: loading calls", prepare, apply, debounce=initial)

    def _render_page(self, parent, tree, level, path, offset, graph, revision):
        """Apply only prepared rows. A partial page must not mark a node expanded."""
        def stale(addresses):
            if graph is self._call_graph() and graph.page_is_current(revision, addresses):
                return False
            # A changed call list can invalidate earlier pages and their offsets.
            collapsed = self._collapsed
            self.update_widget(self.cur_func, force=True)
            self._collapsed = collapsed
            return True

        if stale({tree.func.start}):
            return
        if not tree.children and level == 0 and offset == 0:
            self._append_info(parent, "No functions")
        self._ensure_brushes()
        pending = deque([(parent, tree, level, path, offset)])
        loaded = []
        while pending:
            parent, branch, level, path, start = pending.popleft()
            edges = []
            prepared = {branch.func.start: branch.data}
            expanded = set()
            for child in branch.children:
                addr = child.func.start
                prepared[addr] = child.data
                edges.append((branch.func, child.func))
                name = child.data["demangled"] or child.data["name"] or f"sub_{addr:x}"
                item = self._append_function(
                    parent, child.func, name, child.data["symbol_type"], level + 1,
                    child.recursive,
                )
                if child.children is None and not child.recursive:
                    item.appendRow(self._placeholder())
                    item.expandable = True
                elif child.children:
                    item.loaded = True
                    loaded.append(item)
                    pending.append((item, child, level + 1, path | {addr}, 0))
                elif not child.recursive:
                    expanded.add(addr)
                yield
            if branch.remaining:
                more = MoreItem(
                    branch.remaining, parent, branch.func, level, path,
                    start + len(branch.children),
                )
                self._append_row(parent, more, level + 1)
            elif not start:
                expanded.add(branch.func.start)
            if stale(prepared):
                return
            # No yield between installing the worker's attributes and adding edges.
            for data in prepared.values():
                graph.add_function(data["func"], data)
            graph.ingest_subtree(edges, expanded, self.is_caller)

        yield from self._expand_loaded(loaded)

    def _load_more(self, more_item):
        """Replace a "… N more" row with the next bounded page."""
        parent_item = more_item.parent_item
        func, level = more_item.parent_func, more_item.parent_level
        path, offset = more_item.path, more_item.shown
        parent_item.removeRow(more_item.row())
        self._request_page(parent_item, func, level, path, offset)

    def collect_edges(self):
        """Directed ``(caller_func, callee_func)`` pairs for every function currently
        shown in this tree (used to build the FlowGraph). Direction follows the pane:
        outgoing = parent -> child, incoming = child -> parent. Placeholder / "… more"
        rows (no ``func``) are skipped. The root function is the parent of top-level
        rows."""
        edges = []
        root = self.model.invisibleRootItem()
        stack = [root.child(row) for row in range(root.rowCount())]
        while stack:
            item = stack.pop()
            if not isinstance(item, BNFuncItem):
                continue
            parent_item = item.parent()
            parent_func = getattr(parent_item, "func", None) or self.cur_func
            if parent_func is not None and item.func is not None:
                if self.is_caller:
                    edges.append((item.func, parent_func))
                else:
                    edges.append((parent_func, item.func))
            stack.extend(item.child(row) for row in range(item.rowCount()))
        return edges

    def _path_for(self, item):
        """Addresses from the root function down to ``item`` (for cycle detection)."""
        path = set()
        if self.cur_func is not None:
            path.add(self.cur_func.start)
        node = item
        while node is not None:
            func = getattr(node, "func", None)
            if func is not None:
                path.add(func.start)
            node = node.parent()
        return path

    def _ensure_children(self, item):
        """Populate a row's real children on first expand (idempotent)."""
        if not isinstance(item, BNFuncItem) or item.loaded or not item.expandable:
            return
        item.loaded = True
        item.removeRows(0, item.rowCount())  # drop the placeholder
        self._request_page(item, item.func, item.level, self._path_for(item))

    def _on_item_expanded(self, proxy_index):
        if self._auto_expanding:
            return
        item = self.model.itemFromIndex(self.proxy_model.mapToSource(proxy_index))
        self._ensure_children(item)
        self._fit_column()

    def _fit_column(self):
        viewport_w = self.treeview.viewport().width()
        target = max(self._content_width, viewport_w)
        if self.treeview.columnWidth(0) != target:
            self.treeview.setColumnWidth(0, target)

    def _expand_loaded(self, items):
        for item in items:
            if self._collapsed:
                return
            source_index = self.model.indexFromItem(item)
            self._auto_expanding = True
            try:
                self.treeview.expand(self.proxy_model.mapFromSource(source_index))
            finally:
                self._auto_expanding = False
            yield

    def update_widget(self, cur_func: Function, force: bool = False):
        # `force` bypasses the visibility short-circuit so callers that build a
        # one-time snapshot (e.g. pinning a tab, whose widget is not visible yet)
        # still render. The guard otherwise avoids expensive re-renders while the
        # treeview is hidden during navigation.
        if not force and not self.treeview.isVisible():
            return

        same_func = _same_func(cur_func, self.cur_func)

        # Returning to Current must not clear matches or invalidate a pending expansion.
        if same_func and (self._search_active or self._expanding):
            return

        self.clear(reset_func=not same_func)
        self.cur_func = cur_func

        if self.func_depth <= 0:
            # Depth 0 = show nothing (so an exported call graph reflects an empty pane).
            self._append_info(self.model.invisibleRootItem(), "Depth is 0")
            return

        if self.binary_view is None:
            return

        # Refresh cached theme brushes so runtime theme changes are picked up.
        self._brush_func = QBrush(getThemeColor(ThemeColor.CodeSymbolColor))
        self._brush_import = QBrush(getThemeColor(ThemeColor.ImportColor))

        self._request_page(None, cur_func, 0, {cur_func.start})

    def clear(self, reset_func: bool = True):
        self._search_active = False
        self._expand_token += 1
        if reset_func:
            self.cur_func = None
            if hasattr(self, "util") and self.util.func_filter.text():
                self.util.func_filter.blockSignals(True)
                self.util.func_filter.clear()
                self.util.func_filter.blockSignals(False)
        self._reset_model()

    def set_label(self, label_name):
        self.model.setHorizontalHeaderLabels([label_name])
