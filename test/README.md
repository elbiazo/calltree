# Calltree tests

A CMake C++ project that builds a small binary with a **deliberately-known call
graph**, plus tests that validate both the C++ fixture and the plugin's
`CallGraph` Python API against it.

```
test/
├── CMakeLists.txt
├── src/                     # the fixture call graph (compiled -O0 -fno-inline)
│   ├── call_graph.hpp
│   ├── call_graph.cpp
│   └── sample_main.cpp      # -> builds the `calltree_sample` binary
├── tests/                   # zero-dependency C++ unit tests (CTest)
│   ├── test_framework.hpp
│   └── test_call_graph.cpp
└── python/                  # Python examples and sidebar checks
    ├── standalone_smoke.py  # no Binary Ninja required
    ├── test_treewalk.py     # worker algorithms, standard library only
    ├── sidebar_smoke.py     # offscreen Qt sidebar
    └── test_callgraph_api.py# loads calltree_sample in Binary Ninja
```

## The fixture call graph

Defined in [`src/call_graph.cpp`](src/call_graph.cpp) with C linkage so Binary
Ninja shows clean symbol names:

```
main ──► run_all ──► chain_a ──► chain_b ──► chain_c ──► leaf_add
                │                                          ▲  ▲
                ├──► diamond_top ─► diamond_left ─► diamond_bottom
                │               └─► diamond_right ┘
                ├──► factorial ─┐          (self recursion)
                │        ▲──────┘
                ├──► ping ⇄ pong           (mutual recursion / A→B→A cycle)
                └──► leaf_add
```

It intentionally covers a leaf, a linear chain, a diamond (two distinct paths),
self recursion, and a mutual-recursion cycle so every part of the API is
exercised.

## Building & running the C++ tests

Requires CMake (>= 3.15) and a C++17 compiler.

```bash
cmake -S test -B test/build
cmake --build test/build
ctest --test-dir test/build --output-on-failure
```

This produces:

* **`test/build/calltree_sample`** — the fixture binary to open in Binary Ninja.
* **`test/build/calltree_unit_tests`** — the C++ unit tests. Run all with no
  args, one with `--run <case>`, or list them with `--list`.

CTest registers each documented case (`leaf`, `callers_chain`, `diamond_paths`,
`factorial`, `mutual_recursion`, `run_all`), a full `cpp_suite`, and
`python_standalone_smoke` (below, when a Python interpreter is found).

## Python examples

### `standalone_smoke.py` — no Binary Ninja needed

Rebuilds the same call graph with stub `Function`/`BinaryView` objects and
exercises the `CallGraph` API using only the standard library. The flags below
isolate Python from user configuration and installed site packages:

```bash
python3 -I -S test/python/standalone_smoke.py
```

To test the installed package rather than loading `callgraph.py` directly:

```sh
uv run --locked python -I test/python/standalone_smoke.py --installed
```

The same command works from a separate uv project after `uv add /path/to/calltree`:
use the absolute path to `standalone_smoke.py`. It prints the imported package
location and runs the checks without loading the sidebar.

### `test_callgraph_api.py` — against the real binary

Loads `calltree_sample` in Binary Ninja and asserts the extracted graph matches
the documented structure. Use an interpreter with the Binary Ninja API and a
license that supports headless analysis.

```bash
# Headless:
python3 test/python/test_callgraph_api.py test/build/calltree_sample

# In the uv environment after the Binary Ninja API setup in the main README:
uv run --locked python test/python/test_callgraph_api.py test/build/calltree_sample

# Or, in the Binary Ninja GUI console after opening calltree_sample:
exec(open("<path>/test/python/test_callgraph_api.py").read())
```

### `example_outgoing_reach.py` — "is X in main's outgoing calls?"

A focused example: builds the outgoing call graph from `main` and checks whether
a target function (default `_chain_c`) appears in it, printing the direct-callee
check, the reachability check, and the shortest path that reaches it. Override
the target with `--target`:

```bash
python3 test/python/example_outgoing_reach.py test/build/calltree_sample
python3 test/python/example_outgoing_reach.py --target _diamond_bottom \
    test/build/calltree_sample
```

Symbol matching is tolerant of a leading underscore, so `_chain_c` and `chain_c`
both work.

## Fixture → CallGraph API mapping

| Fixture structure          | Validates                                              |
|----------------------------|--------------------------------------------------------|
| `main -> run_all -> ...`   | `callees()` / entry-point wiring                       |
| callers of `leaf_add`      | `callers()` (predecessors)                             |
| `chain_a … leaf_add`       | `reaches()`, `shortest_path()` (length 4)              |
| diamond top→bottom         | `all_paths()` (exactly 2 simple paths)                 |
| `factorial` self-call      | cycle-safe `expand()`, self-edge in `callees()`        |
| `ping ⇄ pong`              | A→B→A cycle handling, mutual `reaches()`               |
| `diamond_*`, `chain_*`     | `search()` (substring / regex)                         |
| callers-direction BFS      | `bfs(direction="callers")` reaches `main`              |

## Large call trees

Run the worker tests with no site packages or Binary Ninja installation:

```sh
python3 -I -S test/python/test_treewalk.py
```

These are also registered as `python_treewalk` in CTest. They cover a wide
caller list with a match beyond the display limit, shared call lists with
path-specific recursion and overflow, cancellation during a walk, a deep
cycle, and the difference between expanding and searching.

For an end-to-end sidebar check, use a Python environment with PySide6 and
the current checkout's plugin dependencies:

```sh
python3 test/python/sidebar_smoke.py
```

This uses real Qt widgets offscreen and instrumented stand-ins for Binary
Ninja. It follows an 18-level chain in both directions with the registered
defaults, then gives a function 50,000 callees and a 10-row navigation budget.
It checks that only 10 children enter the graph initially, no name or
neighbor reads run on the UI thread, the next page loads independently,
and stale callbacks cannot overwrite a new selection. It also searches
for the last callee, interrupts a large render, and checks that a pending
call-site preview cannot override a double click. Collapsing a partially
rendered search must leave the tree closed with usable match controls.

In Binary Ninja, lower `Calltree`'s **Max Auto-Expand Nodes** to 10, navigate
to a function with many callers, and open **… N more**. Switch functions
during **+** or a search. The new function should stay selected even after
the old worker finishes. Restore your previous setting afterward.
