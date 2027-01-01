#!/usr/bin/env python3
"""Regression tests for CallGraph, search tree pruning, and UI state/navigation."""

import gc
import importlib.util
import os
import sys
import types
import unittest
import weakref
from unittest.mock import patch


_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.normpath(os.path.join(_HERE, "..", ".."))
_CALLGRAPH_PY = os.path.join(_REPO_ROOT, "callgraph.py")

_spec = importlib.util.spec_from_file_location("calltree_callgraph", _CALLGRAPH_PY)
_cg_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cg_mod)

CallGraph = _cg_mod.CallGraph
gather_subtree = _cg_mod.gather_subtree
collect_tree_rows = _cg_mod.collect_tree_rows
same_function = _cg_mod.same_function
get_call_graph = _cg_mod.get_call_graph
peek_call_graph = _cg_mod.peek_call_graph


class StubFunc:
    def __init__(self, start, name, view=None):
        self.start = start
        self.name = name
        self.view = view
        self.callees = []
        self.callers = []
        self.call_sites = []
        self.symbol = None

    def __repr__(self):
        return f"<StubFunc {self.name}@{self.start:#x}>"


class StubBV:
    def __init__(self, funcs=()):
        self.functions = list(funcs)
        self._by_addr = {f.start: f for f in self.functions}
        self.arch = object()
        self.view = "Linear:ELF"
        self.navigated = []
        self.navigate_result = True
        self.notifications = []
        self.graph_reports = []

    def add_func(self, f):
        f.view = self
        self.functions.append(f)
        self._by_addr[f.start] = f

    def get_functions_by_name(self, name):
        return [f for f in self.functions if f.name == name]

    def get_function_at(self, addr):
        return self._by_addr.get(addr)

    def get_callees(self, address, function, arch=None):
        for ref in getattr(function, "call_sites", ()):
            if ref.address == address and getattr(ref, "arch", None) == arch:
                return list(ref.targets)
        return []

    def navigate(self, view, offset):
        self.navigated.append((view, offset))
        return self.navigate_result

    def register_notification(self, notif):
        self.notifications.append(notif)

    def unregister_notification(self, notif):
        if notif in self.notifications:
            self.notifications.remove(notif)

    def add_analysis_completion_event(self, cb):
        pass

    def show_graph_report(self, title, graph):
        self.graph_reports.append((title, graph))


def _link(caller, callee):
    caller.callees.append(callee)
    callee.callers.append(caller)


def _unlink(caller, callee):
    caller.callees = [c for c in caller.callees if c.start != callee.start]
    callee.callers = [c for c in callee.callers if c.start != caller.start]


class CallGraphRegressionTests(unittest.TestCase):
    def test_bfs_expansion_does_not_drop_short_path_behind_deeper_branch(self):
        """A node reached via a deep path at max_depth must still expand via a
        shorter path within max_depth (regression for LIFO frontier.pop())."""
        root = StubFunc(0x1000, "root")
        short_a = StubFunc(0x1010, "short_a")
        deep_b = StubFunc(0x1020, "deep_b")
        deep_c = StubFunc(0x1030, "deep_c")
        shared_x = StubFunc(0x1040, "shared_x")
        target_y = StubFunc(0x1050, "target_y")

        # Order callees so LIFO pop() would pop deep_b first, visiting shared_x at
        # depth 3 (== max_depth) before short_a -> shared_x at depth 2.
        _link(root, short_a)
        _link(root, deep_b)
        _link(deep_b, deep_c)
        _link(deep_c, shared_x)
        _link(short_a, shared_x)
        _link(shared_x, target_y)

        bv = StubBV([root, short_a, deep_b, deep_c, shared_x, target_y])
        cg = CallGraph(bv)
        cg.expand(root, direction="callees", max_depth=3)

        self.assertTrue(cg.has_node(target_y))
        self.assertTrue(cg.reaches(root, target_y))
        self.assertEqual(
            [f.name for f in cg.shortest_path(root, target_y)],
            ["root", "short_a", "shared_x", "target_y"],
        )

        edges, _ = gather_subtree(root, is_caller=False, max_depth=3)
        reached = {child.name for _, child in edges}
        self.assertIn("target_y", reached)

    def test_apply_dirty_invalidates_transitive_and_new_neighbors(self):
        """Dirtying an interior node must invalidate multi-hop expansion memos,
        and newly added edges must invalidate the target's opposite-direction memo."""
        main = StubFunc(0x1000, "main")
        a = StubFunc(0x2000, "a")
        b = StubFunc(0x3000, "b")
        c = StubFunc(0x4000, "c")
        d = StubFunc(0x5000, "d")
        bv = StubBV([main, a, b, c, d])
        for f in bv.functions:
            f.view = bv

        _link(main, a)
        _link(a, b)
        _link(b, c)

        cg = CallGraph(bv)
        cg.expand(main, direction="callees", max_depth=5)
        cg.expand(c, direction="callers", max_depth=5)
        cg.expand(d, direction="callers", max_depth=5)
        self.assertTrue(cg.reaches(main, c))
        self.assertEqual([f.name for f in cg.callers(d)], [])

        # Rewire b: drop b -> c, add b -> d, and rename b.
        _unlink(b, c)
        _link(b, d)
        b.name = "b_renamed"
        cg.mark_dirty(b)

        cg.expand(main, direction="callees", max_depth=5)
        cg.expand(c, direction="callers", max_depth=5)
        cg.expand(d, direction="callers", max_depth=5)

        self.assertFalse(cg.reaches(main, c))
        self.assertTrue(cg.reaches(main, d))
        self.assertEqual(cg.display_name(b), "b_renamed")
        self.assertEqual([f.name for f in cg.callers(d)], ["b_renamed"])
        self.assertEqual([f.name for f in cg.callers(c)], [])

    def test_truncated_max_nodes_and_cancelled_build_all_do_not_falsely_memoize(self):
        chain = [StubFunc(0x1000 + i * 0x10, f"f{i}") for i in range(5)]
        for i in range(4):
            _link(chain[i], chain[i + 1])
        bv = StubBV(chain)

        cg = CallGraph(bv)
        cg.expand(chain[0], direction="callees", max_depth=4, max_nodes=2)
        self.assertLessEqual(len(cg), 2)
        self.assertFalse(cg.is_expanded(chain[0], "callees", min_depth=4))

        # Uncapped follow-up expand must complete the full 4-hop chain.
        cg.expand(chain[0], direction="callees", max_depth=4)
        self.assertEqual(len(cg), 5)
        self.assertTrue(cg.reaches(chain[0], chain[4]))

        # Cancelled build_all must not mark unwalked nodes expanded.
        cg2 = CallGraph(bv)
        calls = 0

        def cancel_after_one():
            nonlocal calls
            calls += 1
            return calls > 1

        cg2.build_all(is_cancelled=cancel_after_one)
        self.assertFalse(cg2.is_expanded(chain[3], "callees"))
        self.assertFalse(cg2.is_expanded(chain[1], "callers"))

        # Boolean values must not be treated as integer addresses 0 / 1.
        cg2.mark_dirty(True)
        self.assertFalse(cg2.is_expanded(True, "callees"))

    def test_node_limit_still_allows_edges_between_known_functions(self):
        root, other, extra = [StubFunc(i, str(i)) for i in range(3)]
        _link(root, extra)
        _link(root, other)
        _link(other, root)
        cg = CallGraph(StubBV([root, other, extra]))
        cg.add_function(root)
        cg.add_function(other)
        cg.expand(root, "callees", max_depth=2, max_nodes=2)
        self.assertEqual(set(cg.to_edge_list()), {(0, 1), (1, 0)})
        self.assertFalse(cg.is_expanded(root, "callees"))
        self.assertTrue(cg.is_expanded(other, "callees"))
        cg.expand(extra, max_nodes=2)
        self.assertNotIn(extra, cg)
        cg.expand(root, "callees", max_depth=2)
        self.assertIn(extra, cg.callees(root))

        edges, expanded = gather_subtree(root, True, max_depth=2, max_nodes=2)
        self.assertEqual(edges, [(root, other), (other, root)])
        self.assertEqual(expanded, {0, 1})

    def test_search_prunes_dead_cycle_branches_and_handles_dense_sccs(self):
        root = StubFunc(0x1000, "root")
        a = StubFunc(0x2000, "cycle_a")
        y = StubFunc(0x3000, "cycle_y")
        match = StubFunc(0x4000, "target_alloc")

        # root -> cycle_a -> cycle_y -> cycle_a (dead cycle) and cycle_a -> target_alloc
        _link(root, a)
        _link(a, y)
        _link(y, a)
        _link(a, match)
        bv = StubBV([root, a, y, match])

        rows, found = collect_tree_rows(bv, root, is_caller=False, budget=100, needle="alloc")
        self.assertTrue(found)
        self.assertEqual(
            [(fn.name, is_match, level, rec) for fn, _nm, is_match, level, rec in rows],
            [
                ("cycle_a", False, 1, False),
                ("target_alloc", True, 2, False),
            ],
        )

        # Dense 12-clique where only clique[0] exits to target_alloc.
        clique = [StubFunc(0x5000 + i * 0x10, f"clique_{i}") for i in range(12)]
        for u in clique:
            for v in clique:
                if u is not v:
                    _link(u, v)
        root2 = StubFunc(0x4F00, "root2")
        _link(root2, clique[0])
        _link(clique[0], match)
        bv2 = StubBV([root2, match, *clique])

        rows2, found2 = collect_tree_rows(
            bv2, root2, is_caller=False, budget=20000, needle="target_alloc"
        )
        self.assertTrue(found2)
        self.assertEqual(
            [(fn.name, is_match, level) for fn, _nm, is_match, level, _ in rows2],
            [("clique_0", False, 1), ("target_alloc", True, 2)],
        )

        # Recursive path back to a matching root function is preserved.
        rows3, found3 = collect_tree_rows(
            bv, a, is_caller=False, budget=100, needle="cycle_a"
        )
        self.assertTrue(found3)
        self.assertEqual(
            [(fn.name, is_match, level, rec) for fn, _nm, is_match, level, rec in rows3],
            [
                ("cycle_y", False, 1, False),
                ("cycle_a", True, 2, True),
            ],
        )

        # Budget cutoff mid-branch trims incomplete trailing non-match rows.
        rows4, found4 = collect_tree_rows(
            bv, root, is_caller=False, budget=1, needle="alloc"
        )
        self.assertFalse(found4)
        self.assertEqual(rows4, [])

    def test_same_function_compares_by_value_not_wrapper_identity(self):
        bv1 = StubBV()
        bv2 = StubBV()
        f1 = StubFunc(0x1000, "foo", view=bv1)
        f1_fresh = StubFunc(0x1000, "foo", view=bv1)
        f_other_addr = StubFunc(0x2000, "foo", view=bv1)
        f_other_view = StubFunc(0x1000, "foo", view=bv2)

        self.assertTrue(same_function(f1, f1_fresh))
        self.assertFalse(same_function(f1, f_other_addr))
        self.assertFalse(same_function(f1, f_other_view))
        self.assertFalse(same_function(f1, None))
        self.assertTrue(same_function(None, None))


# --------------------------------------------------------------------------- #
# Lightweight Qt + Binary Ninja UI harness for calltree.py / init.py tests
# --------------------------------------------------------------------------- #
def _install_ui_stubs():
    import inspect

    class Signal:
        def __init__(self):
            self._cbs = []

        def connect(self, cb):
            self._cbs.append(cb)

        def emit(self, *args):
            for cb in list(self._cbs):
                params = list(inspect.signature(cb).parameters.values())
                if any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params):
                    cb(*args)
                else:
                    cb(*args[: len(params)])

    class DummyObj:
        def __init__(self, *args, **kwargs):
            self._signals_blocked = False

        def blockSignals(self, block):
            self._signals_blocked = bool(block)

    class QWidget(DummyObj):
        def __init__(self, *args, **kwargs):
            super().__init__()
            self._visible = True
            self.destroyed = Signal()

        def setLayout(self, layout):
            self._layout = layout

        def isVisible(self):
            return self._visible

        def setVisible(self, value):
            self._visible = value

        def setEnabled(self, value):
            pass

        def setFocusPolicy(self, policy):
            pass

        def setAccessibleName(self, name):
            pass

        def setMinimumHeight(self, height):
            pass

        def setToolTip(self, text):
            pass

        def palette(self):
            return QPalette()

        def showEvent(self, event):
            pass

    class QLayout(DummyObj):
        def addWidget(self, *args, **kwargs):
            pass

        def addLayout(self, *args, **kwargs):
            pass

        def addSpacing(self, *args, **kwargs):
            pass

        def addStretch(self, *args, **kwargs):
            pass

        def setSpacing(self, *args, **kwargs):
            pass

        def setContentsMargins(self, *args, **kwargs):
            pass

    class QLineEdit(QWidget):
        def __init__(self):
            super().__init__()
            self._text = ""
            self.returnPressed = Signal()
            self.textChanged = Signal()

        def setReadOnly(self, v):
            pass

        def setAlignment(self, v):
            pass

        def setPlaceholderText(self, v):
            pass

        def setClearButtonEnabled(self, v):
            pass

        def setCursorPosition(self, v):
            pass

        def setToolTip(self, v):
            self._tooltip = v

        def text(self):
            return self._text

        def setText(self, text):
            self._text = text
            if not self._signals_blocked:
                self.textChanged.emit(text)

        def clear(self):
            self.setText("")

    class QLabel(QWidget):
        def __init__(self, text=""):
            super().__init__()
            self._text = text

        def setText(self, text):
            self._text = text

        def text(self):
            return self._text

        def setToolTip(self, v):
            pass

        def setAlignment(self, v):
            pass

        def setBuddy(self, widget):
            pass

        def font(self):
            return QFont()

        def setFont(self, font):
            pass

    class QToolButton(QWidget):
        def __init__(self):
            super().__init__()
            self.clicked = Signal()

        def setIcon(self, icon):
            pass

        def setAutoRaise(self, value):
            pass

        def setFixedSize(self, size):
            pass

    class QSpinBox(QWidget):
        def __init__(self):
            super().__init__()
            self._val = 0
            self.valueChanged = Signal()

        def setValue(self, val):
            changed = self._val != val
            self._val = val
            if changed and not self._signals_blocked:
                self.valueChanged.emit(val)

        def value(self):
            return self._val

    class QFont(DummyObj):
        def __init__(self):
            super().__init__()
            self.bold = False

        def pointSizeF(self):
            return 10.0

        def setPointSizeF(self, sz):
            pass

        def setBold(self, b):
            self.bold = b

    class QTabBar(QWidget):
        def font(self):
            return QFont()

        def setFont(self, f):
            pass

    class QTabWidget(QWidget):
        def __init__(self):
            super().__init__()
            self.tabs = []
            self._idx = 0
            self.currentChanged = Signal()

        def tabBar(self):
            return QTabBar()

        def addTab(self, widget, label):
            self.tabs.append((widget, label))
            return len(self.tabs) - 1

        def removeTab(self, index):
            if 0 <= index < len(self.tabs):
                self.tabs.pop(index)
                if self._idx >= len(self.tabs):
                    self._idx = max(0, len(self.tabs) - 1)

        def currentIndex(self):
            return self._idx

        def setCurrentIndex(self, idx):
            self._idx = idx
            self.currentChanged.emit(idx)

        def currentWidget(self):
            return self.tabs[self._idx][0] if self.tabs else None

    class ModelIndex:
        def __init__(self, item=None):
            self._item = item

        def isValid(self):
            return self._item is not None

        def parent(self):
            if self._item is None:
                return ModelIndex(None)
            return ModelIndex(self._item.parent())

    class QStandardItem(DummyObj):
        def __init__(self, text=""):
            super().__init__()
            self._text = text
            self._children = []
            self._parent = None
            self._font = QFont()

        def setText(self, t):
            self._text = t

        def text(self):
            return self._text

        def setForeground(self, b):
            pass

        def setEditable(self, e):
            pass

        def setSelectable(self, s):
            pass

        def setIcon(self, i):
            pass

        def font(self):
            return self._font

        def setFont(self, f):
            self._font = f

        def appendRow(self, child):
            child._parent = self
            self._children.append(child)

        def rowCount(self):
            return len(self._children)

        def child(self, row):
            return self._children[row]

        def parent(self):
            return self._parent if not getattr(self._parent, "_is_root", False) else None

        def row(self):
            return self._parent._children.index(self) if self._parent else 0

        def removeRow(self, row):
            if 0 <= row < len(self._children):
                self._children.pop(row)

        def removeRows(self, start, count):
            del self._children[start : start + count]

    class QStandardItemModel(DummyObj):
        def __init__(self):
            super().__init__()
            self._root = QStandardItem()
            self._root._is_root = True

        def invisibleRootItem(self):
            return self._root

        def clear(self):
            self._root = QStandardItem()
            self._root._is_root = True

        def rowCount(self):
            return self._root.rowCount()

        def item(self, row):
            return self._root.child(row)

        def removeRow(self, row):
            self._root.removeRow(row)

        def indexFromItem(self, item):
            return ModelIndex(item)

        def itemFromIndex(self, index):
            return index._item if index is not None else None

        def setHorizontalHeaderLabels(self, labels):
            self._headers = labels

    class QSortFilterProxyModel(DummyObj):
        def __init__(self, parent=None):
            super().__init__()
            self._src = None

        def setSourceModel(self, model):
            self._src = model

        def setFilterRegularExpression(self, expr):
            pass

        def mapFromSource(self, idx):
            return idx

        def mapToSource(self, idx):
            return idx

    class QHeaderView(QWidget):
        Interactive = 0

        def setStretchLastSection(self, v):
            pass

        def setSectionResizeMode(self, m):
            pass

        def setResizeContentsPrecision(self, p):
            pass

    class QScrollBar(DummyObj):
        def value(self):
            return 0

        def setValue(self, v):
            pass

    class Viewport(DummyObj):
        def width(self):
            return 240

    class Rect(DummyObj):
        def left(self):
            return 0

    class QAbstractItemView(QWidget):
        ScrollPerPixel = 1
        PositionAtCenter = 2

    class QTreeView(QAbstractItemView):
        def __init__(self):
            super().__init__()
            self.clicked = Signal()
            self.doubleClicked = Signal()
            self.expanded = Signal()
            self._header = QHeaderView()
            self._col_width = 100
            self._hbar = QScrollBar()
            self._viewport = Viewport()

        def setModel(self, m):
            self._model = m

        def setExpandsOnDoubleClick(self, v):
            pass

        def setUniformRowHeights(self, v):
            pass

        def setAlternatingRowColors(self, value):
            pass

        def header(self):
            return self._header

        def setHorizontalScrollMode(self, m):
            pass

        def setVerticalScrollMode(self, m):
            pass

        def setTextElideMode(self, m):
            pass

        def setHeaderHidden(self, h):
            pass

        def expandAll(self):
            pass

        def collapseAll(self):
            pass

        def expand(self, idx):
            pass

        def resizeColumnToContents(self, col):
            pass

        def columnWidth(self, col):
            return self._col_width

        def setColumnWidth(self, col, w):
            self._col_width = w

        def viewport(self):
            return self._viewport

        def setCurrentIndex(self, idx):
            self._cur_idx = idx

        def sizeHintForIndex(self, idx):
            return types.SimpleNamespace(width=lambda: 1)

        def indentation(self):
            return 1

        def scrollTo(self, idx, hint=None):
            pass

        def horizontalScrollBar(self):
            return self._hbar

        def visualRect(self, idx):
            return Rect()

    class QPalette(DummyObj):
        ButtonText = 1
        WindowText = 2

        def color(self, role):
            return QColor()

    class QColor(DummyObj):
        pass

    class QBrush(DummyObj):
        pass

    class QIcon(DummyObj):
        pass

    class QPixmap(DummyObj):
        def fill(self, c):
            pass

    class QPainter(DummyObj):
        Antialiasing = 1

        def setRenderHint(self, *a):
            pass

        def setPen(self, *a):
            pass

        def setBrush(self, *a):
            pass

        def drawLine(self, *a):
            pass

        def drawArc(self, *a):
            pass

        def drawPolygon(self, *a):
            pass

        def drawEllipse(self, *a):
            pass

        def end(self):
            pass

    class QPen(DummyObj):
        pass

    class QPolygon(DummyObj):
        pass

    class QImage(DummyObj):
        pass

    qt_core = types.ModuleType("PySide6.QtCore")
    qt_core.QSortFilterProxyModel = QSortFilterProxyModel
    qt_core.QSize = DummyObj
    qt_core.QPoint = DummyObj
    qt_core.QRectF = DummyObj
    qt_core.Qt = types.SimpleNamespace(
        transparent=0, AlignLeft=1, AlignCenter=2, NoBrush=3, ElideNone=4,
        StrongFocus=5,
    )
    qt_core.QTimer = types.SimpleNamespace(singleShot=lambda _ms, fn: fn())

    qt_gui = types.ModuleType("PySide6.QtGui")
    for cls in (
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
        QImage,
    ):
        setattr(qt_gui, cls.__name__, cls)

    qt_widgets = types.ModuleType("PySide6.QtWidgets")
    qt_widgets.QTreeView = QTreeView
    qt_widgets.QVBoxLayout = QLayout
    qt_widgets.QHBoxLayout = QLayout
    qt_widgets.QToolButton = QToolButton
    qt_widgets.QLineEdit = QLineEdit
    qt_widgets.QSpinBox = QSpinBox
    qt_widgets.QWidget = QWidget
    qt_widgets.QHeaderView = QHeaderView
    qt_widgets.QAbstractItemView = QAbstractItemView
    qt_widgets.QLabel = QLabel
    qt_widgets.QTabWidget = QTabWidget

    pyside6 = types.ModuleType("PySide6")
    pyside6.QtCore = qt_core
    pyside6.QtGui = qt_gui
    pyside6.QtWidgets = qt_widgets

    class SettingsInst:
        _vals = {
            "calltree.in_depth": 10,
            "calltree.out_depth": 10,
            "calltree.pin_name_len": 10,
            "calltree.max_nodes": 3000,
        }

        def register_group(self, *a):
            pass

        def register_setting(self, *a):
            pass

        def get_integer(self, key):
            return self._vals.get(key, 10)

    class BackgroundTaskThread:
        def __init__(self, title, can_cancel=False):
            pass

        def start(self):
            self.run()

    class BinaryDataNotification:
        def __init__(self, flags=0):
            pass

    bn = types.ModuleType("binaryninja")
    bn.core_ui_enabled = lambda: True
    bn.Function = StubFunc
    bn.ThemeColor = types.SimpleNamespace(CodeSymbolColor=1, ImportColor=2)
    bn.BackgroundTaskThread = BackgroundTaskThread
    bn.execute_on_main_thread = lambda fn: fn()
    bn.log_error = lambda *a: None
    bn.BinaryDataNotification = BinaryDataNotification
    bn.NotificationType = types.SimpleNamespace(FunctionUpdates=1)
    bn.demangle_ms = lambda arch, name: (None, name)
    bn.demangle_gnu3 = lambda arch, name: (
        (object(), ["ns", "Widget", "run"])
        if name.startswith("_ZN2ns6Widget3run")
        else (None, name)
    )

    bn_settings = types.ModuleType("binaryninja.settings")
    bn_settings.Settings = SettingsInst
    bn.settings = bn_settings

    bn_enums = types.ModuleType("binaryninja.enums")
    bn_enums.SymbolType = types.SimpleNamespace(FunctionSymbol=1)
    bn_enums.BranchType = types.SimpleNamespace(UnconditionalBranch=1)
    bn_enums.InstructionTextTokenType = types.SimpleNamespace(CodeSymbolToken=1)
    bn_enums.HighlightStandardColor = types.SimpleNamespace(
        OrangeHighlightColor=1, BlueHighlightColor=2, GreenHighlightColor=3
    )
    bn.enums = bn_enums

    class FlowGraphNode:
        def __init__(self, graph):
            self.lines = []
            self.highlight = None
            self.edges = []

        def add_outgoing_edge(self, branch_type, target):
            self.edges.append((branch_type, target))

    class FlowGraph:
        def __init__(self):
            self.nodes = []

        def append(self, node):
            self.nodes.append(node)

    bn_flowgraph = types.ModuleType("binaryninja.flowgraph")
    bn_flowgraph.FlowGraph = FlowGraph
    bn_flowgraph.FlowGraphNode = FlowGraphNode
    bn.flowgraph = bn_flowgraph

    bn_function = types.ModuleType("binaryninja.function")
    bn_function.DisassemblyTextLine = lambda tokens, addr: (tokens, addr)
    bn_function.InstructionTextToken = lambda kind, text, addr: (kind, text, addr)
    bn.function = bn_function

    class SidebarWidget(QWidget):
        def __init__(self, name):
            super().__init__()
            self.name = name

    class SidebarWidgetType:
        def __init__(self, icon, name):
            pass

    class UIActionHandler:
        def setupActionHandler(self, w):
            pass

    bn_ui = types.ModuleType("binaryninjaui")
    bn_ui.getThemeColor = lambda c: QColor()
    bn_ui.UIActionHandler = UIActionHandler
    bn_ui.SidebarWidget = SidebarWidget
    bn_ui.SidebarWidgetType = SidebarWidgetType
    bn_ui.Sidebar = types.SimpleNamespace(addSidebarWidgetType=lambda t: None)

    return {
        "PySide6": pyside6,
        "PySide6.QtCore": qt_core,
        "PySide6.QtGui": qt_gui,
        "PySide6.QtWidgets": qt_widgets,
        "binaryninja": bn,
        "binaryninja.settings": bn_settings,
        "binaryninja.enums": bn_enums,
        "binaryninja.flowgraph": bn_flowgraph,
        "binaryninja.function": bn_function,
        "binaryninjaui": bn_ui,
    }


class UIRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_modules = dict(sys.modules)
        sys.modules.update(_install_ui_stubs())
        parent_dir = os.path.dirname(_REPO_ROOT)
        cls._pkg_name = os.path.basename(_REPO_ROOT)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
            cls._added_path = parent_dir
        else:
            cls._added_path = None
        cls.pkg = importlib.import_module(cls._pkg_name)
        cls.init_mod = importlib.import_module(f"{cls._pkg_name}.init")
        cls.ct_mod = sys.modules[cls.init_mod.CalltreeWidget.__module__]

    @classmethod
    def tearDownClass(cls):
        if cls._added_path in sys.path:
            sys.path.remove(cls._added_path)
        for key in list(sys.modules):
            if key not in cls._saved_modules:
                sys.modules.pop(key, None)
        sys.modules.update(cls._saved_modules)

    def _make_location(self, offset, instr_index, func):
        return types.SimpleNamespace(
            getOffset=lambda: offset,
            getInstrIndex=lambda: instr_index,
            getFunction=lambda: func,
        )

    def _make_view_frame(self, bv):
        ctx = types.SimpleNamespace(binaryView=bv)
        view_iface = types.SimpleNamespace(getData=lambda: bv)
        return types.SimpleNamespace(
            actionContext=lambda: ctx,
            getCurrentView=lambda: "Linear:ELF",
            getCurrentViewInterface=lambda: view_iface,
        )

    def test_instruction_step_with_fresh_wrapper_preserves_search_and_tree(self):
        main = StubFunc(0x1000, "main")
        helper = StubFunc(0x2000, "alloc_helper")
        _link(main, helper)
        bv = StubBV([main, helper])
        main.view = bv
        helper.view = bv

        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1000, 0, main))

        out_tree = sidebar.current_calltree.out_calltree
        out_tree.util.func_filter.setText("alloc")
        out_tree.do_search("alloc")
        self.assertTrue(out_tree._search_active)
        self.assertEqual(len(out_tree._match_items), 1)
        gen_before = out_tree._build_gen

        # Binary Ninja returns a brand-new Function wrapper when stepping to 0x1004.
        fresh_main_wrapper = StubFunc(0x1000, "main", view=bv)
        sidebar.notifyViewLocationChanged(
            None, self._make_location(0x1004, 1, fresh_main_wrapper)
        )

        self.assertTrue(out_tree._search_active)
        self.assertEqual(out_tree.util.func_filter.text(), "alloc")
        self.assertEqual(out_tree._build_gen, gen_before)

        # Switching back to Current tab via _refresh_current_tab also keeps the search.
        sidebar._refresh_current_tab()
        self.assertTrue(out_tree._search_active)
        self.assertEqual(len(out_tree._match_items), 1)

    def test_expand_all_survives_refresh_after_visiting_pinned_tab(self):
        root, child, leaf = [StubFunc(i, str(i)) for i in range(3)]
        _link(root, child)
        _link(child, leaf)
        bv = StubBV([root, child, leaf])
        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.set_current_function(root)
        pane = sidebar.current_calltree.out_calltree
        pane.header.spinbox.setValue(1)
        sidebar.pin_current_tab()
        pending = []
        with patch.object(self.ct_mod, "_run_in_background", lambda _, fn: pending.append(fn)):
            pane.expand_all()
            sidebar.calltree_tab.setCurrentIndex(1)
            sidebar.calltree_tab.setCurrentIndex(0)
        self.assertTrue(pane._expanding)
        for work in pending:
            work()
        self.assertEqual(pane.collect_edges(), [(root, child), (child, leaf)])

    def test_rename_updates_current_header_and_new_pin(self):
        root = StubFunc(0x1000, "before")
        bv = StubBV([root])
        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1000, 0, root))
        root.name = "after"
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1004, 1, root))
        self.assertEqual(sidebar.current_calltree.cur_func_text.text(), "after")
        root.name = "latest"
        sidebar.pin_current_tab()
        pinned, label = sidebar.calltree_tab.tabs[1]
        self.assertEqual((pinned.cur_func_text.text(), label), ("latest", "latest"))

    def test_navigating_to_none_clears_cur_func_search_and_graph_export(self):
        main = StubFunc(0x1000, "main")
        callee = StubFunc(0x2000, "worker")
        _link(main, callee)
        bv = StubBV([main, callee])
        main.view = bv
        callee.view = bv

        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1000, 0, main))

        out_tree = sidebar.current_calltree.out_calltree
        out_tree.util.func_filter.setText("worker")
        out_tree.do_search("worker")
        self.assertTrue(out_tree._search_active)

        # Move cursor to a non-function address (func=None).
        sidebar.notifyViewLocationChanged(None, self._make_location(0x9000, 0, None))
        self.assertIsNone(out_tree.cur_func)
        self.assertFalse(out_tree._search_active)
        self.assertEqual(out_tree.util.func_filter.text(), "")
        self.assertEqual(out_tree.util.match_label.text(), "")

        # Clicking the graph button on "None" must not export main's stale graph.
        sidebar.create_call_graph()
        self.assertEqual(bv.graph_reports, [])

    def test_repeated_single_click_at_same_callsite_does_not_dangle_skip_flag(self):
        main = StubFunc(0x1000, "main")
        callee = StubFunc(0x2000, "callee")
        other = StubFunc(0x3000, "other")
        _link(main, callee)
        thumb_arch = object()
        main.call_sites.append(
            types.SimpleNamespace(
                address=0x1014, function=main, arch=thumb_arch, targets=[callee.start]
            )
        )
        bv = StubBV([main, callee, other])
        for f in bv.functions:
            f.view = bv

        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1000, 0, main))

        out_tree = sidebar.current_calltree.out_calltree
        first_item = out_tree.model.item(0)
        idx = out_tree.model.indexFromItem(first_item)

        # First single-click moves 0x1000 -> 0x1014 and arms skip_next_update, which
        # is consumed by notifyViewLocationChanged.
        out_tree.goto_first_func_use(idx)
        self.assertTrue(sidebar.skip_next_update)
        sidebar.notifyViewLocationChanged(None, self._make_location(0x1014, 0, main))
        self.assertFalse(sidebar.skip_next_update)

        # Second single-click on the same row is already at 0x1014 (no location event
        # will fire): skip_next_update must NOT be left armed.
        out_tree.goto_first_func_use(idx)
        self.assertFalse(sidebar.skip_next_update)

        # Next real navigation to `other` updates Current tab normally.
        sidebar.notifyViewLocationChanged(None, self._make_location(0x3000, 0, other))
        self.assertEqual(sidebar.current_calltree.cur_func_text.text(), "other")

    def test_overloaded_header_click_and_active_tab_pinning_preserve_target_and_depth(self):
        overload1 = StubFunc(0x1000, "_ZN2ns6Widget3runEi")
        overload2 = StubFunc(0x2000, "_ZN2ns6Widget3runEd")
        bv = StubBV([overload1, overload2])
        overload1.view = bv
        overload2.view = bv

        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, bv)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        sidebar.notifyViewLocationChanged(
            None, self._make_location(0x2000, 0, overload2)
        )

        # Both overloads demangle to "ns::Widget::run", but clicking the header must
        # jump to overload2 (0x2000), not overload1 (0x1000).
        self.assertEqual(
            sidebar.current_calltree.cur_func_text.text(), "ns::Widget::run"
        )
        sidebar.current_calltree.cur_func_layout.preview_func(None)
        self.assertEqual(bv.navigated[-1], ("Linear:ELF", 0x2000))

        # Customize spinbox depths and pin the tab.
        sidebar.current_calltree.in_calltree.header.spinbox.setValue(3)
        sidebar.current_calltree.out_calltree.header.spinbox.setValue(7)
        sidebar.pin_current_tab()
        self.assertEqual(len(sidebar.calltree_tab.tabs), 2)
        pinned = sidebar.calltree_tab.tabs[1][0]
        self.assertEqual(pinned.cur_func_layout.cur_func.start, 0x2000)
        self.assertEqual(pinned.in_calltree.func_depth, 3)
        self.assertEqual(pinned.out_calltree.func_depth, 7)

        # Navigate Current tab to None, switch to the pinned tab, and pin again:
        # pinning while viewing the pinned tab must pin the pinned tab's function.
        sidebar.notifyViewLocationChanged(None, self._make_location(0x9000, 0, None))
        sidebar.calltree_tab.setCurrentIndex(1)
        sidebar.pin_current_tab()
        self.assertEqual(len(sidebar.calltree_tab.tabs), 3)
        pinned2 = sidebar.calltree_tab.tabs[2][0]
        self.assertEqual(pinned2.cur_func_layout.cur_func.start, 0x2000)

    def test_view_close_unregisters_notification_and_releases_binaryview(self):
        bv = StubBV([StubFunc(0x1000, "main")])
        bv_ref = weakref.ref(bv)

        sidebar = self.init_mod.CalltreeSidebarWidget("Calltree", None, None)
        sidebar.notifyViewChanged(self._make_view_frame(bv))
        self.assertEqual(len(bv.notifications), 1)
        sidebar.set_current_function(bv.functions[0])
        self.assertIsNotNone(self.init_mod.peek_call_graph(bv))

        # Closing the view (view_frame=None) unregisters notifications and drops refs.
        sidebar.notifyViewChanged(None)
        self.assertEqual(bv.notifications, [])
        self.assertIsNone(sidebar.binary_view)

        del bv
        gc.collect()
        self.assertIsNone(bv_ref())


if __name__ == "__main__":
    unittest.main()
