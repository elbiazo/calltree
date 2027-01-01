#!/usr/bin/env python3
"""Exercise the actual Qt sidebar offscreen with instrumented Binary Ninja reads."""

import importlib
import json
from pathlib import Path
from queue import Empty, Queue
import sys
from threading import Thread, current_thread, main_thread
from time import monotonic
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import QApplication, QWidget


callbacks = Queue()
errors = []


class Task(Thread):
    def __init__(self, title, can_cancel):
        super().__init__(name=title)


class SidebarWidget(QWidget):
    def __init__(self, name):
        super().__init__()


class Function:
    reads = []

    def __init__(self, addr, children=()):
        self.start = addr
        self.children = children

    @property
    def name(self):
        self.reads.append(("name", current_thread()))
        return f"func_{self.start}"

    @property
    def callees(self):
        self.reads.append(("callees", current_thread()))
        return self.children


def load_sidebar():
    package = ModuleType("sidebar_test")
    package.__path__ = [str(Path(__file__).resolve().parents[2])]
    values = {}

    def register_setting(key, schema):
        values[key] = json.loads(schema)["default"]

    settings = Mock()
    settings.register_setting.side_effect = register_setting
    settings.get_integer.side_effect = values.__getitem__
    sys.modules.update({
        "sidebar_test": package,
        "binaryninja": SimpleNamespace(
            Function=Function, BackgroundTaskThread=Task, ThemeColor=Mock(),
            execute_on_main_thread=callbacks.put, log_error=errors.append,
            demangle_ms=lambda arch, name: (None, name),
            demangle_gnu3=lambda arch, name: (None, name),
            BinaryDataNotification=object, NotificationType=Mock(),
        ),
        "binaryninja.settings": SimpleNamespace(Settings=lambda: settings),
        "binaryninja.enums": Mock(),
        "binaryninja.flowgraph": Mock(),
        "binaryninja.function": Mock(),
        "binaryninjaui": SimpleNamespace(
            getThemeColor=lambda _: QColor("black"), UIActionHandler=Mock(),
            Sidebar=Mock(), SidebarWidget=SidebarWidget, SidebarWidgetType=Mock,
        ),
    })
    return importlib.import_module("sidebar_test.init"), values


def wait_for(done):
    deadline = monotonic() + 5
    while not done():
        QApplication.processEvents()
        assert not errors, errors
        assert monotonic() < deadline, "sidebar did not finish loading"
        try:
            callback = callbacks.get(timeout=0.002)
        except Empty:
            continue
        callback()


def check_deep_navigation(widget):
    chain = [Function(i) for i in range(19)]
    for parent, child in zip(chain, chain[1:]):
        parent.children = [child]
        child.callers = [parent]
    for pane, root in ((widget.out_calltree, chain[0]), (widget.in_calltree, chain[-1])):
        pane.binary_view = Mock(arch=None)
        pane.update_widget(root, force=True)
        wait_for(lambda: len(pane.collect_edges()) == len(chain) - 1)
        pane.clear()
    assert all(t is not main_thread() for _, t in Function.reads)
    Function.reads.clear()
    print("OK: default navigation follows a deep chain in both directions")


def check_previews(pane, root):
    bv = pane.binary_view
    index = pane.proxy_model.index(0, 0)
    target = root.children[0]

    def callees(address, func):
        Function.reads.append(("call site", current_thread()))
        return [target.start] if address == 49999 else []

    bv.get_callees = callees
    root.call_sites = (SimpleNamespace(address=i, function=root) for i in range(50000))
    pane.goto_first_func_use(index)
    wait_for(lambda: bv.navigate.called)
    bv.navigate.assert_called_once_with(bv.view, 49999)
    assert pane.sidebar.skip_next_update
    assert all(t is not main_thread() for _, t in Function.reads)

    bv.navigate.reset_mock()
    root.call_sites = [SimpleNamespace(address=49999, function=root)]
    pane.goto_first_func_use(index)
    stale = callbacks.get(timeout=5)
    preview_reads = len(Function.reads)
    pane.goto_func(index)
    stale()
    bv.navigate.assert_called_once_with(bv.view, target.start)
    assert not pane.sidebar.skip_next_update
    # A committed navigation reads the new root name to update its header.
    assert all(kind == "name" for kind, t in Function.reads[preview_reads:]
               if t is main_thread())
    Function.reads.clear()

    bv.navigate.reset_mock()
    bv.navigate.return_value = False
    pane.goto_first_func_use(index)
    wait_for(lambda: bv.navigate.called)
    assert not pane.sidebar.skip_next_update
    bv.navigate.return_value = True
    print("OK: call-site previews run off-thread and cannot override a double click")


def check_dirty_pages(pane):
    def prepared_page():
        deadline = monotonic() + 5
        while callbacks.empty():
            QApplication.processEvents()
            assert monotonic() < deadline, "page worker did not finish"
        return callbacks.get_nowait()

    graph = pane._call_graph()
    old, new = Function(70001), Function(70002)
    root = Function(70000, [old])
    pane.update_widget(root, force=True)
    deliver = prepared_page()
    root.children = [new]
    graph.mark_dirty(root)
    deliver()
    wait_for(lambda: getattr(pane.model.item(0), "func", None) is new)
    assert graph.callees(root) == [new]
    assert old not in graph

    root = Function(71000, [Function(i) for i in range(71001, 71004)])
    pane.update_widget(root, force=True)
    deliver = prepared_page()
    with patch.object(sys.modules[type(pane).__module__], "RENDER_BATCH_SIZE", 1):
        deliver()
    assert pane.model.rowCount() == 1
    removed = root.children.pop(0)
    graph.mark_dirty(removed)
    graph.apply_dirty()  # another pane consumes the dirty notification
    wait_for(lambda: graph.is_expanded(root, "callees"))
    assert removed not in graph and graph.callees(root) == root.children
    assert [fn for _, fn in reversed(pane.collect_edges())] == root.children
    assert all(t is not main_thread() for _, t in Function.reads)
    print("OK: changes during preparation or rendering cannot restore obsolete edges")


def check_collapse(pane):
    branch = Function(100001, [Function(i) for i in range(8000, 8300)])
    pane.update_widget(Function(100000, [branch]), force=True)
    pane.do_search("func_8")
    callbacks.get(timeout=5)()
    assert 0 < len(pane._match_items) < 300
    pane.collapse_all()
    wait_for(lambda: pane.util.match_label.text() == "0 of 300")
    assert not pane.treeview.isExpanded(pane.proxy_model.index(0, 0))
    pane.prev_match()
    assert pane.util.match_label.text() == "300 of 300"
    pane.next_match()
    assert pane.util.match_label.text() == "1 of 300"
    print("OK: collapse during rendering keeps results closed and match controls usable")


def check_search_toolbar(pane):
    util = pane.util
    assert util.match_label.isHidden()
    assert not util.prev_button.isEnabled() and not util.next_button.isEnabled()
    idle_width = util.func_filter.width()

    pane.binary_view = Mock(arch=None)
    pane.update_widget(Function(1, [Function(2)]), force=True)
    util.func_filter.setText("no such function")
    util.func_filter.returnPressed.emit()
    wait_for(lambda: pane.model.item(0).text() == "No matches")
    assert util.match_label.isVisible() and util.match_label.text() == "0 of 0"
    assert not util.prev_button.isEnabled() and not util.next_button.isEnabled()
    assert idle_width > util.func_filter.width()

    util.func_filter.setText("func_2")
    util.func_filter.returnPressed.emit()
    wait_for(lambda: pane._match_index == 0)
    assert util.prev_button.isEnabled() and util.next_button.isEnabled()

    util.func_filter.clear()
    wait_for(lambda: getattr(pane.model.item(0), "func", None) is not None)
    assert util.match_label.isHidden()
    assert not util.prev_button.isEnabled() and not util.next_button.isEnabled()
    print("OK: idle search reclaims space and match controls follow the results")


def main():
    app = QApplication(["sidebar_smoke", "-platform", "offscreen"])
    plugin, settings = load_sidebar()
    sidebar = plugin.CalltreeSidebarWidget("Calltree", None, None)
    sidebar.resize(240, 520)
    sidebar.show()
    app.processEvents()
    # The Windows offscreen backend may have no fonts unless QT_QPA_FONTDIR is set.
    if QFontDatabase.families():
        assert sidebar.width() == 240, "sidebar controls overflow at a narrow width"
    root_field = sidebar.current_calltree.cur_func_text
    root_field.setText("old function")
    sidebar._clear_current_function()
    assert not root_field.text() and not root_field.toolTip()
    check_search_toolbar(sidebar.current_calltree.out_calltree)
    sidebar.hide()
    sidebar.current_calltree.out_calltree.clear()
    Function.reads.clear()
    check_deep_navigation(sidebar.current_calltree)
    settings["calltree.max_nodes"] = 10
    pane = sidebar.current_calltree.out_calltree
    pane.binary_view = Mock(arch=None)
    root = Function(0, [Function(i) for i in range(1, 50001)])
    pane.update_widget(root, force=True)
    assert not Function.reads
    wait_for(lambda: pane.model.rowCount() == 11)
    assert all(t is not main_thread() for _, t in Function.reads)
    graph = pane._call_graph()
    assert len(graph) == 11 and not graph.is_expanded(root, "callees")
    assert len(pane.collect_edges()) == 10
    assert pane.model.item(10).text() == "… 49990 more"
    print("50,000 callees: 10 rows, 11 graph nodes, no UI-thread name/neighbor reads")
    check_previews(pane, root)

    pane._load_more(pane.model.item(10))
    wait_for(lambda: pane.model.rowCount() == 511)
    assert pane.model.item(510).text() == "… 49490 more"
    assert [f.start for f in graph.callees(root)] == list(range(1, 511))

    # Finish a worker but navigate away before its queued callback runs.
    pane._load_more(pane.model.item(510))
    stale = callbacks.get(timeout=5)
    leaf = Function(60001)
    pane.update_widget(Function(60000, [leaf]), force=True)
    stale()
    wait_for(lambda: getattr(pane.model.item(0), "func", None) is leaf)
    assert pane.model.rowCount() == 1 and len(graph) == 513
    print("OK: paged expansion and stale callback rejection")

    pane.update_widget(root, force=True)
    pane.expand_all()
    deliver = callbacks.get(timeout=5)
    deliver()
    assert 0 < pane.model.rowCount() < 5000  # first turn must yield to Qt
    wait_for(lambda: pane.model.rowCount() == 5000)
    pane.do_search("func_50000")
    wait_for(lambda: pane._match_index == 0)
    assert pane.model.item(0).func is root.children[-1]
    assert pane.util.match_label.text() == "1 of 1"
    print("OK: incremental rendering and search beyond the expansion limit")

    pane.do_search("func_")
    callbacks.get(timeout=5)()
    assert 0 < pane.model.rowCount() < 20000
    pane.update_widget(leaf, force=True)
    wait_for(lambda: pane.model.item(0).text() == "No functions")
    assert pane.model.rowCount() == 1 and not pane._match_items
    assert all(t is not main_thread() for _, t in Function.reads)
    print("OK: navigating during a render discards the remaining batches")

    check_dirty_pages(pane)
    check_collapse(pane)
    pane.clear()
    app.processEvents()


if __name__ == "__main__":
    main()
