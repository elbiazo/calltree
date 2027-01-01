"""Graph-backed call-graph data structure and Python API for the Calltree plugin.

This module is intentionally free of any UI (Qt / binaryninjaui) imports so that it
can be used headlessly from the Binary Ninja Python console, e.g.::

    from calltree import get_call_graph
    cg = get_call_graph(bv)
    cg.expand(bv.get_functions_by_name("main")[0], direction="callees", max_depth=6)
    cg.search("alloc")
    cg.reaches("main", "system")
    cg.shortest_path("main", "system")
    for func in cg.bfs("main", direction="callees", max_depth=3):
        print(func.name)

Each node in the graph is a function *start address*
(a stable, unique ``int``) and every edge points from a **caller** to a **callee**.
Therefore ``successors`` are callees and ``predecessors`` are callers.

Nodes are populated lazily around a root function (see :meth:`CallGraph.expand`)
and cached per :class:`~binaryninja.binaryview.BinaryView` via
:func:`get_call_graph`, which keeps the structure cheap even on large binaries.
"""

from __future__ import annotations

from collections import deque
import re
import threading
import weakref
from collections import deque

try:
    from .demangle import demangle_name
except ImportError:  # allow standalone import (tests) outside the package context
    def demangle_name(bv, function_name):  # type: ignore[misc]
        return function_name


class DiGraph:
    """Address-keyed nodes with insertion-ordered, duplicate-free adjacency."""

    def __init__(self):
        self.nodes = {}
        self._succ = {}
        self._pred = {}

    def add_node(self, addr, **data):
        if addr in self.nodes:
            self.nodes[addr].update(data)
            return
        self.nodes[addr] = data
        self._succ[addr] = {}
        self._pred[addr] = {}

    def add_edge(self, caller, callee):
        """Connect two existing function nodes, including recursive calls."""
        outgoing, incoming = self._succ[caller], self._pred[callee]
        outgoing[callee] = None
        incoming[caller] = None

    def remove_node(self, addr):
        for callee in self._succ[addr]:
            del self._pred[callee][addr]
        for caller in self._pred[addr]:
            del self._succ[caller][addr]
        del self._succ[addr], self._pred[addr], self.nodes[addr]

    def has_node(self, addr):
        return addr in self.nodes

    def has_edge(self, caller, callee):
        return callee in self._succ.get(caller, ())

    def successors(self, addr):
        return iter(self._succ[addr])

    def predecessors(self, addr):
        return iter(self._pred[addr])

    @property
    def edges(self):
        for caller, callees in self._succ.items():
            for callee in callees:
                yield caller, callee

    def number_of_nodes(self):
        return len(self.nodes)

    def number_of_edges(self):
        return sum(map(len, self._succ.values()))

    def subgraph(self, addrs):
        """Copy the nodes and every edge between them, not just traversal edges."""
        result = DiGraph()
        for addr in addrs:
            result.add_node(addr, **self.nodes[addr])
        for caller in result.nodes:
            for callee in self._succ[caller]:
                if callee in result.nodes:
                    result.add_edge(caller, callee)
        return result

    def clear(self):
        self.nodes.clear()
        self._succ.clear()
        self._pred.clear()


def _safe_demangle(bv, name):
    try:
        return demangle_name(bv, name)
    except Exception:
        return name


def _addr_of(node):
    """Extract a function start address from a Function or int (rejecting bool)."""
    if isinstance(node, bool):
        return None
    if isinstance(node, int):
        return node
    return getattr(node, "start", None)


def describe_function(bv, func):
    """Read node attributes without touching the shared graph or the UI."""
    name = func.name
    return {
        "name": name,
        "demangled": _safe_demangle(bv, name),
        "symbol_type": getattr(getattr(func, "symbol", None), "type", None),
        "func": func,
    }


def _dedup_by_addr(funcs):
    """Deduplicate function-like objects by start address (order-preserving)."""
    seen = {}
    for func in funcs:
        addr = getattr(func, "start", None)
        if addr is not None and addr not in seen:
            seen[addr] = func
    return list(seen.values())


def gather_subtree(root_func, is_caller, max_depth, max_nodes=None):
    """Walk a call subtree using only Binary Ninja reads (no shared graph or Qt).

    Returns ``(edges, expanded)`` where ``edges`` is a list of ``(parent, child)``
    Function pairs (parent calls child for the callees direction; child calls parent
    for callers) and ``expanded`` is the set of start addresses whose neighbors were
    fully walked. ``max_nodes`` is an optional safety cap (``None`` = unlimited).
    Because it never touches shared state, this is safe to run on a Binary Ninja
    worker thread; feed the result to :meth:`CallGraph.ingest_subtree` on the main
    thread.
    """
    edges = []
    expanded = set()
    if max_nodes is not None and max_nodes < 1:
        return edges, expanded
    visited = {root_func.start}
    frontier = deque([(root_func, 0)])
    while frontier:
        cur, depth = frontier.popleft()
        if depth >= max_depth:
            continue
        try:
            neighbors = cur.callers if is_caller else cur.callees
        except Exception:
            neighbors = []
        seen = set()
        capped = False
        for nb in neighbors:
            if nb is None or nb.start in seen:
                continue
            seen.add(nb.start)
            if max_nodes is not None and nb.start not in visited and len(visited) >= max_nodes:
                capped = True
                continue
            edges.append((cur, nb))
            if nb.start not in visited:
                visited.add(nb.start)
                frontier.append((nb, depth + 1))
        if not capped:
            expanded.add(cur.start)
    return edges, expanded


def same_function(a, b) -> bool:
    """Compare two Binary Ninja ``Function`` wrappers by value/address rather than
    Python object identity (``location.getFunction()`` returns a fresh wrapper on
    each call).
    """
    if a is b:
        return True
    if a is None or b is None:
        return False
    try:
        if a == b:
            return True
    except Exception:
        pass
    a_start, b_start = getattr(a, "start", None), getattr(b, "start", None)
    if a_start is None or a_start != b_start:
        return False
    return getattr(a, "view", None) == getattr(b, "view", None)


def _compute_sccs(keep, adj, radj):
    """Iterative Kosaraju SCC decomposition over ``keep`` nodes."""
    seen = set()
    order = []
    for start in keep:
        if start in seen:
            continue
        seen.add(start)
        stack = [[start, iter(adj.get(start, ()))]]
        while stack:
            u, it = stack[-1]
            advanced = False
            for child in it:
                v = child.start
                if v in keep and v not in seen:
                    seen.add(v)
                    stack.append([v, iter(adj.get(v, ()))])
                    advanced = True
                    break
            if not advanced:
                stack.pop()
                order.append(u)

    scc_id = {}
    scc_sizes = {}
    cid = 0
    for start in reversed(order):
        if start in scc_id:
            continue
        scc_id[start] = cid
        size = 1
        q = [start]
        while q:
            u = q.pop()
            for p in radj.get(u, ()):
                if p in keep and p not in scc_id:
                    scc_id[p] = cid
                    size += 1
                    q.append(p)
        scc_sizes[cid] = size
        cid += 1
    return scc_id, scc_sizes


def _can_reach_match(
    c_addr, path_set, matches, keep, adj, scc_id, scc_sizes, active_sccs
) -> bool:
    """True if descending into ``c_addr`` can reach a match in the cycle-bounded
    unrolled tree without traversing an already-visited non-match ancestor.
    """
    if c_addr not in keep:
        return False
    if c_addr in matches:
        return True
    if c_addr in path_set:
        return False  # non-matching cycle leaf: terminates without a match
    cid = scc_id[c_addr]
    if scc_sizes[cid] == 1 or active_sccs.get(cid, 0) == 0:
        return True
    q = deque([c_addr])
    visited_local = {c_addr}
    while q:
        u = q.popleft()
        for nb in adj.get(u, ()):
            v = nb.start
            if v not in keep:
                continue
            if v in matches or scc_id[v] != cid:
                return True
            if v not in path_set and v not in visited_local:
                visited_local.add(v)
                q.append(v)
    return False


def collect_tree_rows(bv, root_func, is_caller, budget, needle=None, demangler=None):
    """Walk the whole subtree (BN reads only) and return pre-order rows
    ``(func, name, is_match, level, is_recursive)`` for a tree bounded by ``budget``.

    With ``needle`` the tree is pruned to the paths leading to name matches
    (``is_match`` marks them) and ``found`` is False when nothing matches. With
    ``needle=None`` the full reachable tree is returned (``found`` always True).
    ``is_recursive`` marks a node that repeats an ancestor on its path (a cycle
    leaf, e.g. A -> B -> A). Touches only Binary Ninja reads, so it is safe to run
    off the main thread.
    """
    demangle_fn = demangle_name if demangler is None else demangler
    try:
        # max_nodes=None (unbounded) on purpose: the walk must visit the *entire*
        # subtree so search finds every match and every ancestor path to it. `budget`
        # is only a cap on how many rows we later emit (the DFS below), not on the walk
        # — capping the walk here (e.g. at SEARCH_TREE_NODES) would silently drop
        # matches that live beyond the cap in a large subtree.
        edges, _ = gather_subtree(root_func, is_caller, 10 ** 9, None)
    except Exception:
        edges = []

    funcs = {root_func.start: root_func}
    adj = {}
    radj = {}
    for parent, child in edges:
        funcs.setdefault(parent.start, parent)
        funcs.setdefault(child.start, child)
        adj.setdefault(parent.start, []).append(child)
        radj.setdefault(child.start, []).append(parent.start)

    names = {}
    for addr, fn in funcs.items():
        try:
            names[addr] = demangle_fn(bv, fn.name) or fn.name or f"sub_{addr:x}"
        except Exception:
            names[addr] = getattr(fn, "name", "") or f"sub_{addr:x}"

    if needle is None:
        keep = None  # keep everything (full "expand all" tree)
        matches = set()
        scc_id = {}
        scc_sizes = {}
    else:
        matches = {addr for addr, name in names.items() if needle in name.lower()}
        if not matches:
            return [], False
        # keep = matches plus every ancestor that can reach one (reverse BFS).
        keep = set(matches)
        stack = list(matches)
        while stack:
            for parent_addr in radj.get(stack.pop(), ()):
                if parent_addr not in keep:
                    keep.add(parent_addr)
                    stack.append(parent_addr)
        scc_id, scc_sizes = _compute_sccs(keep, adj, radj)

    # Iterative pre-order DFS over kept nodes (iterative to avoid deep recursion),
    # with a per-branch cycle guard.
    rows = []
    remaining = budget
    root_addr = root_func.start
    path_set = {root_addr}
    active_sccs = {}
    if keep is not None and root_addr in scc_id:
        active_sccs[scc_id[root_addr]] = 1
    dfs = [[iter(adj.get(root_addr, ())), root_addr]]
    while dfs and remaining > 0:
        it, node_addr = dfs[-1]
        child = None
        for candidate in it:
            if keep is None or _can_reach_match(
                candidate.start,
                path_set,
                matches,
                keep,
                adj,
                scc_id,
                scc_sizes,
                active_sccs,
            ):
                child = candidate
                break
        if child is None:
            dfs.pop()
            path_set.discard(node_addr)
            if keep is not None and node_addr in scc_id:
                ncid = scc_id[node_addr]
                cnt = active_sccs.get(ncid, 0)
                if cnt <= 1:
                    active_sccs.pop(ncid, None)
                else:
                    active_sccs[ncid] = cnt - 1
            continue
        is_recursive = child.start in path_set
        rows.append(
            (
                child,
                names.get(child.start, ""),
                child.start in matches,
                len(dfs),
                is_recursive,
            )
        )
        remaining -= 1
        # For a search, each branch ends at the matched function: don't descend past
        # a match. (needle is None => the full "expand all" tree, always descend.)
        ends_here = needle is not None and child.start in matches
        if not ends_here and not is_recursive:
            c_addr = child.start
            path_set.add(c_addr)
            if keep is not None and c_addr in scc_id:
                ccid = scc_id[c_addr]
                active_sccs[ccid] = active_sccs.get(ccid, 0) + 1
            dfs.append([iter(adj.get(c_addr, ())), c_addr])

    if needle is not None:
        if rows:
            # Trim any trailing non-matching ancestors cut mid-branch when `budget`
            # was exhausted before their match leaf could be emitted.
            kept_rev = []
            child_depths = set()
            for row in reversed(rows):
                _fn, _nm, is_match, level, _rec = row
                has_child = (level + 1) in child_depths
                child_depths = {d for d in child_depths if d <= level}
                if is_match or has_child:
                    kept_rev.append(row)
                    child_depths.add(level)
            rows = list(reversed(kept_rev))
        if not rows:
            return [], False
    return rows, True


class CallGraph:
    """A lazily-expanded, cached call graph backed by :class:`DiGraph`.

    Edges point from caller to callee. All query methods accept a *node* argument
    that may be a Binary Ninja ``Function``, a function start address (``int``), or
    a function name (``str``).
    """

    def __init__(self, bv):
        self.bv = bv
        self.graph = DiGraph()
        # Memo of how deep a given (address, direction) root has been expanded.
        self._expanded = {}
        # Addresses flagged changed (thread-safe); applied on the main thread.
        self._dirty = set()
        self._dirty_lock = threading.Lock()
        self._revision = 0

    # ------------------------------------------------------------------ #
    # Node / resolution helpers
    # ------------------------------------------------------------------ #
    def add_function(self, func, data=None):
        """Add ``func`` as a node (if new) and return its start address."""
        addr = func.start
        if not self.graph.has_node(addr):
            if data is None:
                data = describe_function(self.bv, func)
            self.graph.add_node(addr, **data)
        return addr

    def _resolve_addr(self, node):
        """Return the start address for a Function / int / name, or ``None``."""
        if isinstance(node, bool):
            return None
        if isinstance(node, int):
            return node
        if isinstance(node, str):
            func = self.find(node)
            return func.start if func is not None else self._lookup_addr_by_name(node)
        return getattr(node, "start", None)

    def _lookup_addr_by_name(self, name):
        getter = getattr(self.bv, "get_functions_by_name", None)
        if getter is None:
            return None
        try:
            matches = getter(name)
        except Exception:
            return None
        return matches[0].start if matches else None

    def _func_for(self, addr):
        if self.graph.has_node(addr):
            return self.graph.nodes[addr].get("func")
        getter = getattr(self.bv, "get_function_at", None)
        if getter is not None:
            try:
                return getter(addr)
            except Exception:
                return None
        return None

    def _live_func_for(self, addr):
        getter = getattr(self.bv, "get_function_at", None)
        if getter is not None:
            try:
                return getter(addr)
            except Exception:
                return None
        if self.graph.has_node(addr):
            return self.graph.nodes[addr].get("func")
        return None

    def _funcs_for(self, addrs):
        return [self._func_for(a) for a in addrs]

    @staticmethod
    def _neighbor_funcs(func, direction):
        if direction == "callers":
            return func.callers
        return func.callees

    # ------------------------------------------------------------------ #
    # Lazy expansion
    # ------------------------------------------------------------------ #
    def expand(self, func, direction="both", max_depth=5, max_nodes=None):
        """Expand the graph around ``func`` up to ``max_depth`` hops.

        ``direction`` is one of ``"callees"``, ``"callers"`` or ``"both"``.
        Expansion is memoized so repeated navigation is cheap, and cycles are
        handled via a visited set. ``max_nodes`` optionally caps total graph size
        (a safety valve for bulk/whole-graph builds). Returns ``self`` for chaining.
        """
        self.apply_dirty()
        if direction == "both":
            directions = ("callers", "callees")
        elif direction in ("callers", "callees"):
            directions = (direction,)
        else:
            raise ValueError("direction must be 'callers', 'callees' or 'both'")

        for one in directions:
            self._expand_one(func, one, max_depth, max_nodes)
        return self

    def _add_within_limit(self, func, max_nodes):
        # The cap limits new nodes, not edges between already cached nodes.
        if (
            max_nodes is not None
            and len(self) >= max_nodes
            and not self.graph.has_node(func.start)
        ):
            return None
        return self.add_function(func)

    def _expand_one(self, func, direction, max_depth, max_nodes=None):
        root_addr = self._add_within_limit(func, max_nodes)
        if root_addr is None:
            return
        key = (root_addr, direction)
        if self._expanded.get(key, -1) >= max_depth:
            return
        if max_depth <= 0:
            self._expanded[key] = 0
            return

        truncated = False
        visited = {root_addr}
        frontier = deque([(func, 0)])
        while frontier:
            cur_func, depth = frontier.popleft()
            if depth >= max_depth:
                continue
            node_truncated = False
            for neighbor in _dedup_by_addr(self._neighbor_funcs(cur_func, direction)):
                nb_addr = self._add_within_limit(neighbor, max_nodes)
                if nb_addr is None:
                    node_truncated = True
                    truncated = True
                    continue
                if direction == "callees":
                    self.graph.add_edge(cur_func.start, nb_addr)
                else:  # neighbor calls cur_func -> caller -> callee edge
                    self.graph.add_edge(nb_addr, cur_func.start)
                if nb_addr not in visited:
                    visited.add(nb_addr)
                    frontier.append((neighbor, depth + 1))
            if not node_truncated:
                cur_key = (cur_func.start, direction)
                if self._expanded.get(cur_key, -1) < 1:
                    self._expanded[cur_key] = 1

        if not truncated:
            self._expanded[key] = max(self._expanded.get(key, -1), max_depth)

    # ------------------------------------------------------------------ #
    # Dirty tracking (granular invalidation)
    # ------------------------------------------------------------------ #
    def mark_dirty(self, node):
        """Flag a function (``Function`` or start address) as changed. Thread-safe.

        Only records the address; the graph is mutated later by :meth:`apply_dirty`
        on the main thread, so this is safe to call from analysis worker threads.
        """
        addr = _addr_of(node)
        if addr is not None:
            with self._dirty_lock:
                self._dirty.add(addr)

    def apply_dirty(self):
        """Rebuild-on-next-use any functions flagged dirty (MAIN thread only).

        Removes each dirtied node (dropping its now-stale edges) and clears the
        expansion memo for it and any transitively affected callers/callees (both
        former edges in the graph and newly discovered live neighbors), so the
        correct edges are re-read from analysis the next time those nodes are
        expanded.
        """
        with self._dirty_lock:
            if not self._dirty:
                return
            self._revision += 1
            dirty = list(self._dirty)
            self._dirty.clear()

        callee_seeds = set()
        caller_seeds = set()
        for addr in dirty:
            if self.graph.has_node(addr):
                callee_seeds.add(addr)
                caller_seeds.add(addr)
            live_func = self._live_func_for(addr)
            if live_func is not None:
                try:
                    for caller in live_func.callers:
                        c_addr = getattr(caller, "start", None)
                        if c_addr is not None and self.graph.has_node(c_addr):
                            callee_seeds.add(c_addr)
                except Exception:
                    pass
                try:
                    for callee in live_func.callees:
                        c_addr = getattr(callee, "start", None)
                        if c_addr is not None and self.graph.has_node(c_addr):
                            caller_seeds.add(c_addr)
                except Exception:
                    pass

        # Walk backward (predecessors) from callee_seeds to clear stale "callees" memos.
        seen_anc = set(callee_seeds)
        work = deque(callee_seeds)
        while work:
            cur = work.popleft()
            self._expanded.pop((cur, "callees"), None)
            for pred in self.graph.predecessors(cur):
                if pred not in seen_anc:
                    seen_anc.add(pred)
                    work.append(pred)

        # Walk forward (successors) from caller_seeds to clear stale "callers" memos.
        seen_desc = set(caller_seeds)
        work = deque(caller_seeds)
        while work:
            cur = work.popleft()
            self._expanded.pop((cur, "callers"), None)
            for succ in self.graph.successors(cur):
                if succ not in seen_desc:
                    seen_desc.add(succ)
                    work.append(succ)

        for addr in dirty:
            if self.graph.has_node(addr):
                self.graph.remove_node(addr)
            self._expanded.pop((addr, "callees"), None)
            self._expanded.pop((addr, "callers"), None)

    def begin_page(self):
        """Apply older updates before a worker starts reading this view."""
        self.apply_dirty()
        return self._revision

    def page_is_current(self, revision, addresses):
        """Check both pending notifications and updates consumed by another pane."""
        with self._dirty_lock:
            return revision == self._revision and self._dirty.isdisjoint(addresses)

    def is_expanded(self, func, direction, min_depth=1):
        """True if ``func``'s ``direction`` neighbors are already in the graph.

        Lets callers avoid a Binary Ninja read when the answer is already known.
        """
        addr = _addr_of(func)
        return addr is not None and self._expanded.get((addr, direction), -1) >= min_depth

    def ingest_subtree(self, edges, expanded, is_caller):
        """Merge gathered ``(parent, child)`` pairs into the graph (MAIN thread).

        Companion to :func:`gather_subtree`: the worker gathers the edges without
        touching the graph, and this adds them and marks the walked nodes expanded.
        """
        direction = "callers" if is_caller else "callees"
        for parent, child in edges:
            self.add_function(parent)
            self.add_function(child)
            if is_caller:  # child calls parent
                self.graph.add_edge(child.start, parent.start)
            else:
                self.graph.add_edge(parent.start, child.start)
        for addr in expanded:
            if self._expanded.get((addr, direction), -1) < 1:
                self._expanded[(addr, direction)] = 1

    def build_all(self, progress=None, is_cancelled=None):
        """Populate the graph with every function's direct call edges (whole program).

        Intended for bulk/whole-graph work (search, export). ``progress(done,
        total)`` and ``is_cancelled()`` are optional callbacks. This reads analysis
        and mutates the graph, so run it on the thread that owns the graph (or on a
        private CallGraph that is swapped in on the main thread).
        """
        self.apply_dirty()
        funcs = list(getattr(self.bv, "functions", None) or [])
        total = len(funcs)
        cancelled = False
        for i, func in enumerate(funcs):
            if is_cancelled is not None and is_cancelled():
                cancelled = True
                break
            self.add_function(func)
            for callee in _dedup_by_addr(self._neighbor_funcs(func, "callees")):
                self.add_function(callee)
                self.graph.add_edge(func.start, callee.start)
            if self._expanded.get((func.start, "callees"), -1) < 1:
                self._expanded[(func.start, "callees")] = 1
            if progress is not None:
                progress(i + 1, total)
        if not cancelled:
            # The whole graph is present now, so every node's callers are known too.
            for addr in list(self.graph.nodes):
                self._expanded.setdefault((addr, "callers"), 1)
                self._expanded.setdefault((addr, "callees"), 1)
        return self

    # ------------------------------------------------------------------ #
    # Queries
    # ------------------------------------------------------------------ #
    def callees(self, node):
        """Functions called by ``node`` (graph successors)."""
        addr = self._resolve_addr(node)
        if addr is None or not self.graph.has_node(addr):
            return []
        return self._funcs_for(self.graph.successors(addr))

    def callers(self, node):
        """Functions that call ``node`` (graph predecessors)."""
        addr = self._resolve_addr(node)
        if addr is None or not self.graph.has_node(addr):
            return []
        return self._funcs_for(self.graph.predecessors(addr))

    def neighbors(self, node, direction="callees"):
        """Directional neighbors of ``node`` (``"callees"`` or ``"callers"``)."""
        if direction == "callers":
            return self.callers(node)
        return self.callees(node)

    def has_node(self, node):
        addr = self._resolve_addr(node)
        return addr is not None and self.graph.has_node(addr)

    def nodes(self):
        """All function start addresses currently in the graph."""
        return list(self.graph.nodes)

    def functions(self):
        """All ``Function`` objects currently in the graph."""
        return [data.get("func") for data in self.graph.nodes.values()]

    def display_name(self, func, demangled=True):
        """Return a non-empty (demangled) display name for ``func``.

        Reuses the name computed when the node was added so the UI does not
        re-demangle on every rendered row; falls back to demangling on the fly, and
        finally to ``sub_<addr>`` so a row is never blank (e.g. unnamed thunks).
        """
        addr = _addr_of(func)
        name = ""
        if addr is not None and self.graph.has_node(addr):
            data = self.graph.nodes[addr]
            name = (data.get("demangled") if demangled else data.get("name")) or data.get(
                "name"
            ) or ""
        if not name:
            raw = getattr(func, "name", "") or ""
            name = (_safe_demangle(self.bv, raw) if demangled else raw) or raw
        if not name and isinstance(addr, int):
            name = f"sub_{addr:x}"
        return name or "(unnamed)"

    # ------------------------------------------------------------------ #
    # Search
    # ------------------------------------------------------------------ #
    def search(self, pattern, regex=False, demangled=True):
        """Return functions whose name matches ``pattern``.

        By default this is a case-insensitive substring match against the
        demangled name. Set ``regex=True`` for a regular-expression search, or
        ``demangled=False`` to match the raw (mangled) symbol name.
        """
        if regex:
            compiled = re.compile(pattern)

            def matches(name):
                return bool(compiled.search(name))
        else:
            needle = pattern.lower()

            def matches(name):
                return needle in name.lower()

        results = []
        for data in self.graph.nodes.values():
            name = data.get("demangled") if demangled else data.get("name")
            if not name:
                name = data.get("name") or ""
            if matches(name):
                results.append(data.get("func"))
        return results

    def find(self, name, demangled=True):
        """Return the first function whose (demangled or raw) name equals ``name``."""
        for data in self.graph.nodes.values():
            candidate = data.get("demangled") if demangled else data.get("name")
            if candidate == name or data.get("name") == name:
                return data.get("func")
        return None

    # ------------------------------------------------------------------ #
    # Path finding
    # ------------------------------------------------------------------ #
    def _adjacent(self, addr, direction):
        if direction == "callers":
            return self.graph.predecessors(addr)
        return self.graph.successors(addr)

    def _bfs(self, root, direction="callees", max_depth=None, target=None):
        """Map each address to its shortest-path parent, in discovery order."""
        addr = self._resolve_addr(root)
        if not self.graph.has_node(addr):
            return {}
        parents = {addr: None}
        if addr == target:
            return parents
        queue = deque([(addr, 0)])
        while queue:
            cur, depth = queue.popleft()
            if max_depth is not None and depth >= max_depth:
                break
            for child in self._adjacent(cur, direction):
                if child not in parents:
                    parents[child] = cur
                    if child == target:
                        return parents
                    queue.append((child, depth + 1))
        return parents

    def reaches(self, src, dst):
        """True if ``dst`` is reachable from ``src`` following call edges."""
        target = self._resolve_addr(dst)
        return self.graph.has_node(target) and target in self._bfs(src, target=target)

    def shortest_path(self, src, dst):
        """Shortest call path from ``src`` to ``dst`` as a list of functions."""
        target = self._resolve_addr(dst)
        if not self.graph.has_node(target):
            return []
        parents = self._bfs(src, target=target)
        if target not in parents:
            return []
        path = []
        while target is not None:
            path.append(target)
            target = parents[target]
        return self._funcs_for(reversed(path))

    def all_paths(self, src, dst, cutoff=None):
        """Yield every simple call path from ``src`` to ``dst`` (lists of functions)."""
        s, d = self._resolve_addr(src), self._resolve_addr(dst)
        if not (self.graph.has_node(s) and self.graph.has_node(d)):
            return
        if cutoff is not None and cutoff < 0:
            return
        if s == d:
            yield self._funcs_for([s])
            return
        if cutoff == 0:
            return

        # Only exclude ancestors of the current path: a diamond may revisit a node.
        path = {s: None}
        stack = [self.graph.successors(s)]
        while stack:
            child = next(stack[-1], None)
            if child is None:
                stack.pop()
                path.popitem()
            elif child in path:
                continue
            elif child == d:
                yield self._funcs_for([*path, d])
            elif cutoff is None or len(path) < cutoff:
                path[child] = None
                stack.append(self.graph.successors(child))

    # ------------------------------------------------------------------ #
    # Traversal / export
    # ------------------------------------------------------------------ #
    def bfs(self, root, direction="callees", max_depth=None):
        """Breadth-first traversal from ``root`` (root included as first element)."""
        return self._funcs_for(self._bfs(root, direction, max_depth))

    def dfs(self, root, direction="callees", max_depth=None):
        """Depth-first traversal from ``root`` (root included as first element)."""
        addr = self._resolve_addr(root)
        if addr is None or not self.graph.has_node(addr):
            return []
        seen = {addr: None}
        stack = [self._adjacent(addr, direction)]
        while stack:
            if max_depth is not None and len(stack) > max_depth:
                stack.pop()
                continue
            child = next(stack[-1], None)
            if child is None:
                stack.pop()
            elif child not in seen:
                seen[child] = None
                stack.append(self._adjacent(child, direction))
        return self._funcs_for(seen)

    def subgraph(self, root, direction="callees", max_depth=None):
        """Return an independent :class:`DiGraph` of nodes reachable from ``root``.

        Edge directions in the result are preserved as caller->callee regardless
        of the traversal ``direction``.
        """
        return self.graph.subgraph(self._bfs(root, direction, max_depth))

    def to_dict(self):
        """Serializable dict of nodes/edges (addresses + names only)."""
        return {
            "nodes": [
                {
                    "address": addr,
                    "name": data.get("name"),
                    "demangled": data.get("demangled"),
                }
                for addr, data in self.graph.nodes.items()
            ],
            "edges": [{"caller": u, "callee": v} for u, v in self.graph.edges],
        }

    def to_edge_list(self):
        """Return call edges as a list of ``(caller_addr, callee_addr)`` tuples."""
        return list(self.graph.edges)

    def clear(self):
        """Drop all nodes/edges, the expansion memo and pending dirty flags."""
        self.graph.clear()
        self._expanded.clear()
        with self._dirty_lock:
            self._dirty.clear()
            self._revision += 1

    # ------------------------------------------------------------------ #
    # Dunder conveniences
    # ------------------------------------------------------------------ #
    def __len__(self):
        return self.graph.number_of_nodes()

    def __contains__(self, node):
        return self.has_node(node)

    def __repr__(self):
        return (
            f"<CallGraph nodes={self.graph.number_of_nodes()} "
            f"edges={self.graph.number_of_edges()}>"
        )


# Per-BinaryView cache so the graph is shared/grown across navigations.
_CACHE = weakref.WeakKeyDictionary()


def discard_call_graph(bv):
    """Release the cached graph and its strong references to the closed view."""
    if bv is not None:
        _CACHE.pop(bv, None)


def get_call_graph(bv, refresh=False):
    """Return the cached :class:`CallGraph` for ``bv``, creating it if needed.

    Pass ``refresh=True`` to discard any cached graph and start fresh (useful
    after analysis has changed).
    """
    if not refresh:
        existing = _CACHE.get(bv)
        if existing is not None:
            return existing
    call_graph = CallGraph(bv)
    try:
        _CACHE[bv] = call_graph
    except TypeError:
        # bv is not weak-referenceable (e.g. a stub); skip caching.
        pass
    return call_graph


def peek_call_graph(bv):
    """Return the cached CallGraph for ``bv`` if one exists, else ``None``.

    Unlike :func:`get_call_graph` this never creates a graph, so it is safe to call
    from non-main threads (e.g. analysis notifications) purely to flag dirty
    functions via :meth:`CallGraph.mark_dirty`.
    """
    return _CACHE.get(bv)
