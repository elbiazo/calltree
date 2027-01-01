# Calltree — Architecture & Design

This document describes the design of the **Calltree** Binary Ninja plugin: an
alternative call-graph view that renders the incoming (callers) and outgoing
(callees) call trees for the current function, plus a headless Python API for
programmatic call-graph analysis.

- **Audience:** contributors and API users.
- **Scope:** every module, the data model, the threading model, and the control
  flow of each major operation (navigation, lazy expansion, expand-all, search,
  analysis refresh, pinning).

---

## 1. Overview

Calltree adds a sidebar to Binary Ninja with two trees for the current function:

- **Incoming Calls** — the callers of the function (and their callers, …).
- **Outgoing Calls** — the callees of the function (and their callees, …).

Both trees are views over a shared, lazily-grown call graph. The same graph is
exposed as a headless Python API (`CallGraph`) so it can be scripted from the
Binary Ninja console.

Design goals, in priority order:

1. **Never hang the UI**, even for very deep/dense call graphs.
2. **Stay responsive** — workers read call lists and prepare labels; the UI thread
   updates the shared graph and Qt models in batches.
3. **Stay correct** as analysis evolves — invalidate only what changed.
4. **Be scriptable** — the graph core is UI-free and importable headlessly.

---

## 2. Module map

```
calltree/
├── __init__.py     Package entry. Exposes the headless API; loads the UI only
│                   when Binary Ninja's UI is enabled.
├── callgraph.py    UI-free call-graph core: `CallGraph` and `DiGraph`,
│                   per-BinaryView cache, dirty tracking, worker-safe `gather_subtree`.
├── ui.py           Qt widgets: the per-tab layout, the two call trees, lazy
│                   loading, search, expand-all, and click/navigation behavior.
├── init.py         The sidebar widget: tabs (Current + pinned), view/analysis
│                   callbacks, dirty-tracking notification, settings registration.
├── demangle.py     `demangle_name(bv, name)` — MS / GNUv3 demangling helper.
├── treewalk.py     Worker-side paging, subtree search, and bounded expansion.
├── plugin.json     Plugin metadata (version, min BN version, license).
├── pyproject.toml  Maps the plugin root to the installable `calltree` package.
└── test/           Standalone tests (CMake C++ mirror + Python examples/smoke).
```

### Layering

```
        ┌──────────────────────────────────────────────┐
        │  Binary Ninja UI (Sidebar, ViewFrame, Qt)     │
        └───────────────┬──────────────────────────────┘
                        │ callbacks (notifyView*, analysis events, notifications)
        ┌───────────────▼──────────────────────────────┐
        │  init.py — CalltreeSidebarWidget              │
        │   • Current tab + pinned tabs (QTabWidget)    │
        │   • view/location/analysis callbacks          │
        │   • BinaryDataNotification (dirty tracking)    │
        └───────────────┬──────────────────────────────┘
                        │ owns / drives
        ┌───────────────▼──────────────────────────────┐
        │  ui.py — CalltreeWidget / CallTreeLayout      │
        │   • QTreeView + QStandardItemModel + proxy    │
        │   • lazy loading, search, expand-all, clicks  │
        └───────────────┬──────────────────────────────┘
                        │ reads / grows
        ┌───────────────▼──────────────────────────────┐
        │  callgraph.py — CallGraph + DiGraph           │
        │   • lazy expand + memo, per-BV cache          │
        │   • dirty tracking, query/search/path API     │
        └───────────────────────────────────────────────┘
```

`__init__.py` exposes `CallGraph` and `get_call_graph` **without** importing the
UI, so `from calltree import get_call_graph` works headlessly. `init` (the UI) is
imported only when Binary Ninja is present and `binaryninja.core_ui_enabled()`.
The UI module is named `ui.py` so running Python from the repository root
does not shadow the installed `calltree` package.

---

## 3. Data model — `CallGraph` (callgraph.py)

`CallGraph` wraps Calltree's standard-library `DiGraph`:

- **Node** = a function **start address** (`int`) — stable and unique.
- **Edge** = **caller → callee**. Therefore:
  - `graph.successors(addr)` = **callees**,
  - `graph.predecessors(addr)` = **callers**.
- **Node attributes:** `name` (raw), `demangled`, `symbol_type`, `func` (the live
  `binaryninja.Function`).

The graph stores attributes once per address and indexes each edge in both
directions. Dictionary keys preserve discovery order and collapse repeated calls.
Removing a node visits only its incident edges. `subgraph()` copies node attributes
and all edges between the selected addresses, including self-calls and back edges.

Breadth-first discovery records parents for shortest paths and can stop at a
target. Depth-first traversal and simple-path enumeration use explicit iterator
stacks, so long chains do not depend on Python's recursion limit.

Nodes accept a `Function`, an `int` address, or a `str` name anywhere a "node"
argument is expected (`_resolve_addr`).

### Lazy expansion + memoization

`expand(func, direction="both", max_depth=5, max_nodes=None)` grows the graph
around a root:

- BFS with a `visited` set → **bounded by unique functions** (linear in the
  reachable subgraph, *not* exponential).
- **Memoized** per `(root_addr, direction)` → the max depth already expanded, so
  repeated navigation is cheap.
- `apply_dirty()` runs first (see §6) so stale functions are rebuilt before use.
- `max_nodes` is an optional safety cap for bulk/whole-graph builds.

> Key distinction: the **graph** is linear in unique functions; the exponential
> blow-up only exists when unrolling the graph into a **tree** (a function on N
> paths appears N times). This is why the UI, not the graph, needs node budgets.

### Per-BinaryView cache

```python
_CACHE = weakref.WeakKeyDictionary()          # bv -> CallGraph
get_call_graph(bv, refresh=False)             # create/cached (main-thread use)
peek_call_graph(bv)                           # cached-or-None, never creates
```

`peek_call_graph` never allocates and only does a dict lookup, so it is safe to
call from worker threads (used by the dirty-tracking notification).

### Public API (headless-friendly)

| Category   | Methods |
|------------|---------|
| Grow       | `expand`, `build_all`, `ingest_subtree` |
| Query      | `callees`, `callers`, `neighbors`, `has_node`, `nodes`, `functions`, `display_name` |
| Search     | `search` (substring/regex, demangled/raw), `find` |
| Paths      | `reaches`, `shortest_path`, `all_paths` |
| Traversal  | `bfs`, `dfs`, `subgraph` |
| Export     | `to_dict`, `to_edge_list` |
| Lifecycle  | `clear`, `mark_dirty`, `apply_dirty`, `is_expanded` |

Example (Binary Ninja console):

```python
from calltree import get_call_graph
cg = get_call_graph(bv)
cg.expand(bv.get_functions_by_name("main")[0], direction="callees", max_depth=6)
cg.search("alloc")
cg.reaches("main", "malloc")
cg.shortest_path("main", "malloc")
```

---

## 4. UI structure (ui.py + init.py)

```
CalltreeSidebarWidget (init.py)                 ← Binary Ninja SidebarWidget
└── QTabWidget
    ├── "Current"  → CalltreeWidget             ← tracks the active function
    └── "<pinned>" → CalltreeWidget (snapshots) ← frozen at pin time

CalltreeWidget (ui.py)                          ← one tab
├── CurrentFunctionNameLayout   Root Function / [function name ······ [graph] [pin] [close]]
├── CallTreeLayout  is_caller=True   ("Incoming Calls")
└── CallTreeLayout  is_caller=False  ("Outgoing Calls")

CallTreeLayout (ui.py)                          ← one tree
├── CallTreeHeaderLayout: [<direction> Calls ······ [depth] [+ expand] [− collapse]]
├── QTreeView ── QSortFilterProxyModel ── QStandardItemModel
│     (header hidden — label is in the header row; content-sized column, no elision)
└── CallTreeUtilLayout: [search box ×] [x of y] [↑ prev] [↓ next]
```

The **`CallTreeHeaderLayout`** row carries the pane's `"<direction> Calls"` label plus
the depth spinbox and expand/collapse controls (the tree's own column header is hidden
via `setHeaderHidden(True)`). The **`CallTreeUtilLayout`** row below the tree keeps just
the search box, match counter and prev/next. Both rows use the same compact native
toolbar buttons. The counter takes no space when idle, and prev/next are unavailable
until there are matches to navigate.

- **`BNFuncItem`** is the tree row: it holds `func`, `level` (1-based depth),
  `loaded` (children populated?) and `expandable` (may have children?). A
  **`MoreItem`** (`is_more=True`) is the clickable "… N more" overflow row; clicking
  it loads the next page of children (see §7).
- **`CurrentFunctionNameLayout`** is the per-tab header: the clickable, read-only
  function-name field (`_FuncNameLineEdit`, single click previews / double click commits,
  full name in a tooltip) that stretches to fill the row, plus a right-aligned toolbar
  `[graph] [pin] [close]` that drives the owning sidebar
  (`create_call_graph` / `pin_current_tab` / `remove_current_tab`).
- **`CallTreeUtilLayout`** wires the search controls to `CallTreeLayout`. Search is
  triggered by **Enter** in the box (there is no search button); the box's built-in **×**
  clear button (`setClearButtonEnabled`) drops the search. The prev/next buttons use
  small QPainter-drawn, theme-colored icons (`_arrow_icon` up/down) and cycle through the
  matches (see §8); the header row's expand/collapse use `_pm_icon` (plain `+` / `−`
  glyphs). A `match_label` ("`x of y`") sits right of the search box as a persistent,
  min-width slot showing the current/total match count. The tree enables full horizontal
  scrolling via an `Interactive` column sized explicitly by `_fit_column` to
  `max(content_width, viewport_width)`. Each row contributes its size hint and
  indentation once at insertion. Resizing the pane or expanding a row does not
  have to measure the entire model again.
- **Recursion icon.** A node that repeats an ancestor on its path (a cycle, e.g.
  `_ping → _pong → _ping`) is a non-expandable leaf marked with a QPainter-drawn
  circular-arrow icon (`_recursion_icon`, cached per layout as `_recursion_qicon`).
- **Graph button** (on the current-function row, `_button_icon("graph")` in
  ui.py): `create_call_graph` builds a Binary Ninja `FlowGraph` of the functions
  currently shown in the active tab's two trees (color-coded, clickable) and opens it
  with `bv.show_graph_report`. Nodes/edges come from `CallTreeLayout.collect_edges`
  (see §9a).

---

## 5. Threading model (the central invariant)

Heavy work (walking Binary Ninja's call sites, demangling thousands of names) must
not block the UI. The rules:

1. **Binary Ninja reads** (`func.callees`, `func.callers`, `demangle_name`) may run
   on **any thread** — BN reads are safe, and these functions don't mutate shared
   state.
2. **The shared graph and Qt are mutated on the MAIN thread ONLY.** Never touch the graph
   or the item model from a worker.
3. **Cross-thread hand-off** uses:
   - a thread-safe **dirty set** (`CallGraph.mark_dirty` under a lock), and
   - `binaryninja.execute_on_main_thread(...)` to marshal results back.

Helpers:

- **`_FnTask(BackgroundTaskThread)`** / **`_run_in_background(title, fn)`** — run a
  plain callable on a BN worker thread (shows a status-bar task).
- **`treewalk.prepare_tree`** prepares a bounded navigation tree or a manual page.
- **`treewalk.collect_rows`** handles search and expand-all. Search indexes
  neighbors directly (rather than buffering a separate copy of the edges from
  `gather_subtree`), demangles + matches names, prunes, and returns **plain data**:
  a pre-order list of `(func, name, is_match, level)`. It touches **no** shared graph
  and **no** Qt, so it is safe off-thread. The main thread turns these rows into
  `BNFuncItem`s. Each `TreeRow` also carries the symbol type and recursion flag.

This split — *gather plain data on a worker, build Qt on the main thread* — is what
keeps search and expand-all responsive.

---

## 6. Freshness — dirty tracking & analysis refresh

Analysis is not complete when a file first opens, and it changes as the user edits.
Calltree keeps the graph fresh **granularly** rather than wiping it:

- **`_CalltreeFunctionNotification`** (init.py) is a `BinaryDataNotification`
  registered per BinaryView (`NotificationType.FunctionUpdates`). Its
  `function_updated/added/removed` callbacks (which may run on analysis worker
  threads) call `peek_call_graph(bv).mark_dirty(func.start)` — a lock-guarded set
  insert only. **No graph mutation off-thread.**
- **`CallGraph.apply_dirty()`** runs on the main thread (at the top of `expand`, and
  after analysis completes). For each dirty address it removes the node (dropping
  its now-stale edges) and clears the expansion memo for it **and its former
  neighbors**, so correct edges are re-read on next expansion.
- **Analysis completion**: `notifyViewChanged` arms
  `bv.add_analysis_completion_event`. On completion, `_refresh_after_analysis`
  marks the current function dirty, calls `apply_dirty()`, re-renders the Current
  tab, and **re-arms** the event (BN completion events are one-shot). Marking the
  current function guarantees the first-open "callees discovered late" case is
  handled even if no explicit `function_updated` fired for it.

---

## 7. Lazy tree rendering (the anti-hang design)

Rendering every path of a deep graph is exponential. Instead, `CallTreeLayout`
loads on demand.

### Navigation and manual pages

`update_widget` requests a page immediately. `_request_page` shows a loading row
and delays starting the worker by 35 ms to coalesce rapid navigation.
`prepare_tree` reads neighbors breadth-first on a worker. The `calltree.max_nodes`
budget applies to **all** function rows, including the root's direct neighbors.
Within one request, repeated paths to a function reuse its visible neighbors and
unique neighbor count. Each path still gets its own recursion checks and draws
from the remaining row budget. Hidden siblings need no names or graph nodes.

Each `Branch` carries prepared node attributes. A recursive branch stops at
its recursion icon. Otherwise `children=None` means a disclosure arrow is needed
for a later manual load, `[]` means a leaf, and a populated list contains the
next level to render. `_ensure_children` requests one level even if it is beyond
the automatic depth. `_load_more` requests another `MAX_CHILDREN_PER_NODE` rows
starting at the marker's offset, retaining the ancestor path for cycle detection.

`begin_page` applies pending changes and records the graph revision. Before
committing a branch, `_render_page` checks for newly dirtied endpoints and
updates applied by another pane. A stale page restarts from the root because
its offsets may no longer be valid. Otherwise the main thread installs the
prepared endpoint attributes and calls `ingest_subtree` without yielding.
Only complete neighbor lists are marked expanded.

### Rendering and cancellation

`_render_batch` advances an iterator for at most 128 steps or roughly 8 ms,
then schedules a continuation with `QTimer`. Row insertion and expansion run in
separate passes so later inserts do not undo earlier expansion. The tree only
expands loaded branches. Info rows such as "No functions", "Depth is 0" and
"Loading…" carry no function and are not exported.

Each model generation has a cancellation event. Resetting a model or destroying
its tree signals the event. Workers check it during walks; `_submit` rejects
stale results before touching Qt, and each rendering batch stops before
resuming a superseded iterator. The same mechanism covers search and expand-all.

---

## 8. Search — pruned call tree (ui.py)

Search is **explicit** (press Enter in the box), not per-keystroke, and it covers the
**entire** subtree regardless of depth or node caps. Clearing the box — via its built-in
**×** button or by deleting the text — drops the search and restores the normal tree
(`textChanged` → `do_search("")` → `_exit_search`), and switching to a different function
also clears the box.

Flow:

1. `do_search(text)` shows "Searching all calls…" and submits `collect_rows`
   with the lowercased search text.
2. The worker indexes the entire subtree, caching one name per address. It
   follows reverse edges from matches and groups their ancestors into strongly
   connected components. Inside a cycle, a branch must still reach a match
   without repeating a non-matching ancestor. A path cut short by the row
   budget is trimmed back to the last match.
3. `_insert_rows` reconstructs the tree on the main thread in batches, marks
   matches in **bold**, and expands their parent rows.

Notes:

- Branches that don't lead to a match are **pruned away**; each shown branch is the
  call path from the root down to a match, **ending at that match** (a match nested
  under a shallower match on the same branch is therefore not shown).
- The worker DFS and the main-thread reconstruction are **iterative** (no Python
  recursion-limit issues on deep chains); cycles are shown once and not recursed.
- The model cancellation event invalidates superseded searches; navigation
  and the `+` button exit search mode.
- Refreshing a pane for the **same** function (e.g. switching back to the Current tab,
  which calls `_refresh_current_tab` → `update_widget(force=True)`) is a **no-op while a
  search is active**, so the search results / counter / prev-next stay intact instead of
  being rebuilt away. Navigating to a *different* function still resets the search.
- `SEARCH_TREE_NODES` is only a **render** safety cap — the search *walk* itself is
  unbounded.
- The match rows are collected (in reading order) into `_match_items` during the
  build; the toolbar's **↑ prev / ↓ next** buttons (`prev_match`/`next_match`) cycle
  through them with wrap-around, selecting + scrolling to each (`_select_match` →
  deferred `_center_current_match` via `QTimer.singleShot(0)` so centering runs
  after layout settles) without navigating the disassembly. Centering fixes both
  axes: `scrollTo(PositionAtCenter)` centers vertically, then the horizontal scrollbar
  is set explicitly to center the match's left edge (otherwise a deeply-indented match
  jams to the far-right edge on wide trees). The first match is auto-selected when the
  search completes, and a **"cur of total"** counter (`CallTreeUtilLayout.match_label`,
  right of the search box) tracks the position.
- Zero result rows (e.g. only the root matched) show a single "No matches" row.

---

## 9. Expand-all (`+`) and collapse (`-`)

- **`+` / `expand_all`** ignores the depth setting and automatic row budget.
  `collect_rows(..., needle=None)` walks neighbors lazily in pre-order and
  stops at `EXPAND_ALL_NODES`. It does not build the search index or read names
  outside the displayed portion. `_insert_rows` renders the result in batches.
- **`-` / `collapse_all`** closes the rows and suppresses further automatic
  expansion for this render. Pending inserts finish without reopening the tree.
  Match controls still work after a collapsed search finishes.

---

## 9a. Call-graph export (`graph` button)

The **graph** button (`create_call_graph` in init.py) — on the current-function row,
right-aligned as `[graph] | [pin] [close]` — opens a Binary Ninja **FlowGraph** of the
functions currently shown in the active tab's two trees:

1. `CallTreeLayout.collect_edges()` walks its `QStandardItemModel` and yields directed
   `(caller_func, callee_func)` pairs — outgoing tree: `parent → child`; incoming
   tree: `child → parent`; the top-level parent is `cur_func`. Placeholder / `MoreItem`
   rows (no `func`) are skipped.
2. `create_call_graph` unions the edges from both trees and dedupes nodes by start
   address (including the root even if isolated). Each function becomes one
   `FlowGraphNode`:
   - **Color-coded** via `node.highlight`: root = orange, incoming callers = blue,
     outgoing callees = green (root wins; a node in both cones keeps its incoming tag).
   - **Clickable**: the node's line is a `DisassemblyTextLine` holding a
     `CodeSymbolToken` at the function's address, so double-clicking the node navigates
     the view there.
   Edges are added as `UnconditionalBranch`, then `bv.show_graph_report("Calltree:
   <root>", graph)` opens it.

Because it reads the already-built model, the graph reflects exactly what the two panes
currently show (whatever the user has expanded / searched / loaded) — no extra graph
walk and no separate filtering step. To narrow the graph, narrow the trees first (e.g.
via the tree search, which prunes each pane to the matched paths) and then open it.

---

## 10. Navigation & click semantics

Two-level click model, consistent across the trees and the function header:

- **Single click = preview.** Navigate the *main disassembly view* without
  re-rooting the Current tab.
- **Double click = commit.** Navigate *and* re-root the Current tab onto the target.

Mechanism (`skip_next_update`, centralized on the sidebar):

- Tree single click → `goto_first_func_use` searches for the **call site**
  (`ref.address`) on a worker. The UI sets `skip_next_update` before navigating
  if the address changes. The sidebar shares one preview cancellation event
  across both trees and all tabs, so a later click, tab switch or navigation
  takes priority over a slow lookup.
- Tree double click → `goto_func` navigates to the **function start** with
  `skip_next_update = False`.
- The function header (`CurrentFunctionNameLayout`) mirrors this: `preview_func`
  (single) vs `goto_func` (double). It keeps the actual function for each tab
  instead of scanning the binary for a matching demangled name. Because single
  and double click target the same address there, the header only arms
  `skip_next_update` when the navigation will
  actually move (checked via `prev_location`), and the double-click re-roots
  **explicitly** via `sidebar.set_current_function` rather than relying on a
  location event.

In `notifyViewLocationChanged` the sidebar checks `skip_next_update` **first**: if
set, it consumes the flag and returns without touching `self.cur_func` or the
Current tab (a pure preview). Movement inside the same function does not restart
a worker. `prev_location` de-dupes "same address, different InstrIndex" events.

---

## 11. Tabs & pinning (init.py)

- The sidebar hosts a `QTabWidget`: index 0 is the **Current** tab (tracks the
  active function); other tabs are **pinned snapshots**.
- **Pin** (`pin_current_tab`) builds a new `CalltreeWidget`, force-renders it for
  the current function (bypassing the visibility guard), and adds it as a tab.
- Pinned tabs are **snapshots** — they behave like the Current tab for clicks
  (single = preview, double = commit) but are not rebuilt on navigation.
- Because a hidden tab's trees are not rebuilt while hidden (visibility guard in
  `update_widget`), the Current tab is refreshed when it becomes visible again:
  `QTabWidget.currentChanged → _on_tab_changed`, and the sidebar's `showEvent`, both
  call `_refresh_current_tab`.

---

## 12. Settings (init.py)

Registered under the `calltree` group:

| Setting                 | Default | Meaning |
|-------------------------|---------|---------|
| `calltree.in_depth`     | 24      | Initial incoming (callers) depth. |
| `calltree.out_depth`    | 24      | Initial outgoing (callees) depth. |
| `calltree.pin_name_len` | 10      | Max characters shown on a pinned tab label. |
| `calltree.max_nodes`    | 3000    | Safety cap on rows auto-expanded (BFS) on navigation. `minValue` 10, `maxValue` 1,000,000. Read dynamically each navigation. |

Code-level caps (module constants in ui.py, promotable to settings):

| Constant                | Default | Meaning |
|-------------------------|---------|---------|
| `MAX_CHILDREN_PER_NODE` | 500     | Children rendered under one node before a "… N more" row. |
| `AUTO_EXPAND_NODES`     | 3000    | Fallback for the auto-expand cap if the setting is unset. |
| `EXPAND_ALL_NODES`      | 5000    | Node cap for the `+` full-tree build. |
| `SEARCH_TREE_NODES`     | 20000   | Render cap for the pruned search tree (the search walk is uncapped). |

---

## 13. Key control flows (sequences)

**Navigate to a function (Current tab visible):**
```
ViewFrame → notifyViewLocationChanged
  skip_next_update? ── yes → consume, return (preview; Current tab untouched)
                    └─ no  → set cur_func → set_current_function
                              → update_widget (each tree):
                                 clear → _request_page → [worker] prepare_tree
                                 → [main] _render_page → expand loaded rows in batches
```

**Expand a row (user clicks the arrow):**
```
QTreeView.expanded → _on_item_expanded → _ensure_children
  → _request_page → [worker] prepare_tree(depth=1) → [main] _render_page
```

**Search (Enter):**
```
do_search → show "Searching…" → _request_rows:
  [worker] collect_rows(needle): find all matches → keep ancestors → prune → rows
  → execute_on_main_thread → _insert_rows: insert and expand in batches
```

**Expand-all (`+`):**
```
expand_all → exit search → _request_rows:
  [worker] collect_rows(needle=None): stream up to EXPAND_ALL_NODES rows
  → execute_on_main_thread → _insert_rows: insert and expand in batches
```

**Analysis changes a function:**
```
[worker] BinaryDataNotification.function_updated → cg.mark_dirty(addr)   (set insert)
[main]   analysis completion → _refresh_after_analysis:
          mark current dirty → apply_dirty() (drop dirty nodes + neighbor memos)
          → re-render Current tab → re-arm completion event
```

---

## 14. Testing & validation

- **Headless graph logic** is fully testable without Binary Ninja/Qt. The core
  (`callgraph.py`) is UI-free and importable standalone (its demangle import falls
  back to identity). See `test/python/standalone_smoke.py` and
  `test/python/test_callgraph_api.py`, plus the CMake C++ mirror under `test/`.
- **UI code** (`ui.py`, `init.py`) imports Binary Ninja / `binaryninjaui` /
  PySide6 and cannot run outside Binary Ninja. It is validated statically with
  `python3 -m py_compile` and `pyflakes`. For automated checks,
  `test/python/sidebar_smoke.py` runs the actual Qt widgets offscreen with
  instrumented substitutes for Binary Ninja. `test/python/test_treewalk.py`
  checks the worker algorithms without Qt or Binary Ninja. See
  [`test/README.md`](../test/README.md#large-call-trees) for reproduction steps.
- The only expected `pyflakes` note is `__init__.py: '.init' imported but unused` —
  that import is an intentional UI-load side effect.

---

## 15. Extension notes

- **Adding a graph query/analysis:** add a method to `CallGraph`; it is
  automatically available headlessly via `get_call_graph(bv)`.
- **Adding a heavy UI action:** do the walk in a cancellable `treewalk` worker
  (BN reads → plain data), then build Qt on the main thread via
  `execute_on_main_thread`. Never mutate the shared graph or Qt off-thread.
- **Changing caps:** the constants in §12 are safe to tune; `calltree.max_nodes` is
  already a live setting and a template for promoting the others.
- **Whole-program work (search/export over everything):** `CallGraph.build_all()`
  builds the full program graph; wrap it in a background task for the UI.
