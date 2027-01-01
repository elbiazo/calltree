# Calltree

Author: **Eric Biazo**

Calltree and Callgraph generator for a function

## Description:

Generates calltree and callgraph for a function.

## Releases

* 3.3 -- Refreshed Calltree sidebar with clearer call panes, compact controls, and a new call-hierarchy icon.
* 3.2 -- Faster call trees on large binaries, a built-in call graph with no NetworkX dependency, uv installation for headless scripts, and graph, search, and navigation fixes.
* 3.1 -- Demangling compatibility and bug fixes (BFS depth expansion, transitive dirty invalidation, cycle-safe search pruning, navigation & pinning fixes).
* 3.0 -- Graph-backed call data + Python API, optimization, better search, big-binary support, call-graph export, recursion markers, colored/clickable graph nodes.
* 2.1 -- Bug Fix
* 2.0 -- Multiview Support
* 1.2 -- Bug Fixes
* 1.1 -- Refactoring
* 1.0 -- Public Release
* 0.0 -- Beta Release

## Minimum Version

This plugin requires the following minimum version of Binary Ninja:

 * 4526

## License

This plugin is released under an [MIT license](./LICENSE).

## Description

Calltree is a plugin that generates call tree for a function. It is an alternative view for callgraph. It is a multiview plugin, so you can have multiple calltree views open at the same time.

## Features

### Call trees

- **Incoming Calls** (callers) and **Outgoing Calls** (callees) panes, each rooted on
  the current function and updated as you navigate.
- **Background loading** — Calltree reads call lists and function names on a worker,
  then adds rows in small batches. Moving to a different function cancels obsolete
  work. By default, each pane expands up to **24 levels** or **3,000 function rows**,
  whichever comes first. The row limit includes direct callers and callees.
- **Recursion marker** — a call back into an ancestor (e.g. `_ping → _pong → _ping`) is
  shown as a leaf with a recursion icon, so cycles are obvious and never expand forever.
- **Clickable "… N more"** — each click loads up to 500 more children, so opening
  a function with thousands of callers doesn't build the entire list at once.
- **Manual deep-expand** — clicking a node's expand arrow drills one level deeper even
  past the auto-expand depth, so you can follow a single path arbitrarily deep without
  expanding the whole tree.
- **Horizontal scrolling** with full, un-elided names.

### Per-pane controls

Each pane has a **header row** and, below the tree, a **search row**:

- **Header row** — `[<direction> Calls ········· [depth] [+] [−]]`: the pane label plus
  the **depth** spinbox (how many levels auto-expand on navigation) and the **+**
  expand-all / **−** collapse buttons (`+` ignores the depth setting and shows up to
  5,000 rows, `−` collapses them).
- **Search row** — `[search box ×] [x of y] [↑] [↓]`: type a name and press **Enter** to
  search the **entire** call subtree by name (ignoring depth / node caps). The tree is
  pruned to just the paths leading to matches, each branch **ending at its match** (matches
  in **bold**). The built-in **×** clear button (or emptying the box) drops the search and
  restores the normal tree. The `x of y` counter (shown only while searching) and the
  **↑ / ↓** buttons cycle through matches, centering each; **"No matches"** is shown when
  nothing matches. Search checks the whole reachable subtree, but displays at
  most 20,000 rows including the paths to matches.

Panes also show explicit placeholders: **"No functions"** (no callers/callees in that
direction), **"Depth is 0"** (depth set to 0), and **"Loading…"** while the worker
prepares rows.

### Call graph export

- The **graph** button (on the current-function row, arranged as `[graph] | [pin]
  [close]`) opens a Binary Ninja flow graph of exactly what the two panes currently show.
- Nodes are **color-coded** — root (orange), incoming callers (blue), outgoing callees
  (green) — and **clickable**: double-click a node to navigate to that function. To
  narrow the graph, search or expand the trees first, then open it.

### Navigation & tabs

- **Single click** previews a call site without re-rooting the Current tab. The
  lookup runs in the background. **Double click** cancels a pending preview and
  re-roots the Current tab on the selected function.
- **Pin** the current call tree into a new tab to keep a snapshot while you keep
  navigating; remove a pinned tab with the close button.

### Settings

- Initial incoming/outgoing depth, max auto-expanded nodes, and pinned-tab name length
  are all configurable under the `Calltree` settings group.

## Headless use with uv

Add Calltree to an existing [uv](https://docs.astral.sh/uv/) project, or start
one with `uv init --bare calltree-demo` and `cd calltree-demo`:

```sh
uv add "git+https://github.com/elbiazo/calltree.git"
```

For a local checkout, use `uv add --editable /path/to/calltree` instead. If
you are working **inside** the Calltree repository, run `uv sync --locked`.

Opening binaries requires a Binary Ninja installation and a license that
supports headless analysis. Use a compatible Python version and architecture.
Binary Ninja supplies its own `binaryninja` module; the Calltree package does
not install it. Point `PYTHONPATH` at the directory containing the
`binaryninja/` package. For example, on macOS:

```sh
export PYTHONPATH="/Applications/Binary Ninja.app/Contents/Resources/python${PYTHONPATH:+:$PYTHONPATH}"
uv run python -c "import binaryninja as bn; from calltree import get_call_graph; print(bn.core_version())"
```

On Linux or Windows use the `python` directory in the Binary Ninja installation.
If your environment already imports `binaryninja`, skip the `PYTHONPATH` step.
No sidebar, GUI session, or MCP server is needed.

Save this as `calls.py` and run `uv run python calls.py /path/to/binary`:

```python
import sys

import binaryninja as bn
from calltree import get_call_graph

with bn.load(sys.argv[1]) as bv:
    root = bv.get_function_at(bv.entry_point)
    if root is None:
        raise SystemExit("No function at the entry point")
    cg = get_call_graph(bv).expand(root, direction="callees", max_depth=2)
    print(root.name, "calls", [func.name for func in cg.callees(root)])
```

## Python API

Calltree uses a lightweight directed graph built with the Python standard
library. No additional packages are needed for either the plugin manager or a
manual checkout. You can query the graph from the Binary Ninja Python console
or headlessly. Nodes are function start addresses and every edge points from
a **caller** to a **callee**.

The graph is expanded lazily around a function and cached per `BinaryView`, so it
stays cheap even on large binaries.

```python
from calltree import get_call_graph

# `bv` is the current BinaryView. `cg` is cached per BinaryView.
cg = get_call_graph(bv)

main = bv.get_functions_by_name("main")[0]

# Grow the graph around a function (direction: "callees", "callers" or "both").
cg.expand(main, direction="both", max_depth=6)

# --- Queries ---
cg.callees(main)          # functions main calls
cg.callers("malloc")      # functions that call malloc (accepts Function/addr/name)

# --- Search (substring by default; regex + mangled-name options available) ---
cg.search("alloc")
cg.search(r"^str.*cpy$", regex=True)

# --- Path finding ---
cg.reaches("main", "system")          # bool: can main reach system?
cg.shortest_path("main", "system")    # [Function, ...]
for path in cg.all_paths("main", "system", cutoff=8):
    print([f.name for f in path])

# --- Traversal ---
for func in cg.bfs(main, direction="callees", max_depth=3):
    print(func.name)

# An independent subgraph, with edges still pointing from caller to callee.
sub = cg.subgraph(main, direction="callees", max_depth=3)
print(sub.number_of_nodes(), sub.number_of_edges())

# --- Export ---
cg.to_dict()       # serializable {"nodes": [...], "edges": [...]}
cg.to_edge_list()  # [(caller_addr, callee_addr), ...]
```

`cg.graph` and `sub` are Calltree `DiGraph` objects. Use `sub.nodes[addr]` for
node attributes, iterate `sub.edges` for address pairs, or use `successors(addr)`
and `predecessors(addr)` for direct neighbors.

## Architecture

For a detailed design overview — modules, the call-graph data model, the threading
model, lazy rendering, search, dirty-tracking, and key control flows — see
[`doc/architecture.md`](doc/architecture.md).

## Contributors

Thanks everyone that have contributed to calltree!

* galenbwill
* droogie
* bambu
* crimsonskylark
* SilentVoid13
