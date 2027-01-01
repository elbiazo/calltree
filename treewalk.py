"""Worker-side call tree preparation. No Qt objects or shared graph mutations."""

from collections import deque
from dataclasses import dataclass
from typing import NamedTuple


@dataclass
class Branch:
    func: object
    data: dict
    children: list = None  # None: expandable but not loaded; []: leaf
    remaining: int = 0
    recursive: bool = False


def _neighbors(func, is_caller):
    try:
        return func.callers if is_caller else func.callees
    except Exception:
        return ()


def _unique_neighbors(func, is_caller, cancelled):
    seen = set()
    for child in _neighbors(func, is_caller):
        if cancelled():
            return
        if child is not None and child.start not in seen:
            seen.add(child.start)
            yield child


def prepare_tree(
    root, is_caller, depth, budget, page_size, describe, cancelled, ancestors=(), offset=0
):
    """Prepare a breadth-first, row-budgeted tree or one page of a manual expansion."""
    descriptions = {}
    expandable = {}
    pages = {}

    def branch(func):
        addr = func.start
        if addr not in descriptions:
            descriptions[addr] = describe(func)
        return Branch(func, descriptions[addr])

    if cancelled():
        return None
    tree = branch(root)
    pending = deque([(tree, 0, frozenset(ancestors) | {root.start})])
    while pending:
        if cancelled():
            return None
        parent, level, path = pending.popleft()
        addr = parent.func.start
        if level >= depth or budget <= 0:
            if addr not in expandable:
                expandable[addr] = any(
                    f is not None for f in _neighbors(parent.func, is_caller)
                )
            if not expandable[addr]:
                parent.children = []
            continue

        start = offset if parent is tree else 0
        stop = start + min(page_size, budget)
        if addr not in pages:
            # Only the root can have an offset. Later paths to a shared function
            # have less budget, so its first visible prefix is always enough.
            visible = []
            total = 0
            neighbors = _unique_neighbors(parent.func, is_caller, cancelled)
            for total, func in enumerate(neighbors, 1):
                if start < total <= stop:
                    visible.append(func)
            pages[addr] = visible, total
            expandable[addr] = bool(total)

        visible, total = pages[addr]
        parent.children = []
        for func in visible[:budget]:
            if cancelled():
                return None
            child = branch(func)
            parent.children.append(child)
            budget -= 1
            if func.start in path:
                child.recursive = True
            else:
                pending.append((child, level + 1, path | {func.start}))
        parent.remaining = max(0, total - start - len(parent.children))
    return None if cancelled() else tree


class TreeRow(NamedTuple):
    func: object
    name: str
    symbol_type: object
    level: int
    matched: bool
    recursive: bool


def _match_components(children, parents, matches, cancelled):
    """Iterative Kosaraju, starting on reverse edges at matches to prune unrelated nodes."""
    seen = set()
    order = []
    for start in matches:
        if start in seen:
            continue
        seen.add(start)
        stack = [(start, iter(parents.get(start, ())))]
        while stack:
            if cancelled():
                return {}
            addr, it = stack[-1]
            parent = next(it, None)
            if parent is None:
                order.append(addr)
                stack.pop()
            elif parent not in seen:
                seen.add(parent)
                stack.append((parent, iter(parents.get(parent, ()))))

    components = {}
    for start in reversed(order):
        if start in components:
            continue
        components[start] = start
        pending = [start]
        while pending:
            for child in children[pending.pop()]:
                if cancelled():
                    return {}
                if child in seen and child not in components:
                    components[child] = start
                    pending.append(child)
    return components


def _has_exit(start, children, components, matches, path, cancelled):
    """Can this cycle reach a match without revisiting a non-matching ancestor?"""
    component = components[start]
    seen = {start}
    pending = [start]
    while pending:
        for child in children[pending.pop()]:
            if cancelled():
                return False
            if child not in components:
                continue
            if child in matches or components[child] != component:
                return True
            if child not in path and child not in seen:
                seen.add(child)
                pending.append(child)
    return False


def _search(root, is_caller, needle, label, cancelled):
    """Read each reachable function once, using addresses for subsequent walks."""
    children = {}
    parents = {}
    matches = set()
    functions = {root.start: root}
    pending = [root]
    while pending and not cancelled():
        func = pending.pop()
        addr = func.start
        if needle in label(func).lower():
            matches.add(addr)
        children[addr] = []
        for child in _unique_neighbors(func, is_caller, cancelled):
            child_addr = child.start
            if child_addr not in functions:
                functions[child_addr] = child
                pending.append(child)
            children[addr].append(child_addr)
            parents.setdefault(child_addr, []).append(addr)

    components = _match_components(children, parents, matches, cancelled)
    return functions, children, matches, components


def collect_rows(root, is_caller, budget, get_name, cancelled, needle=None):
    """Return pre-order rows. Only search needs to visit the entire graph."""
    names = {}

    def label(func):
        if func.start not in names:
            names[func.start] = get_name(func)
        return names[func.start]

    path = {root.start}
    if needle is None:
        matches = set()

        def neighbors(func):
            return _unique_neighbors(func, is_caller, cancelled)
    else:
        functions, children, matches, components = _search(
            root, is_caller, needle, label, cancelled
        )
        if cancelled() or not matches:
            return []

        def neighbors(func):
            addr = func.start
            for child in children[addr]:
                if cancelled():
                    return
                if child not in components:
                    continue
                if child not in matches:
                    if child in path:
                        continue
                    # Only a choice inside the same component can lead back to a
                    # blocked ancestor. A sole successor inherits the parent's exit.
                    if (
                        components[child] == components[addr]
                        and len(children[addr]) > 1
                        and not _has_exit(child, children, components, matches, path, cancelled)
                    ):
                        continue
                yield functions[child]

    rows = []
    stack = [(root.start, neighbors(root))]
    while stack and len(rows) < budget and not cancelled():
        addr, it = stack[-1]
        child = next(it, None)
        if child is None:
            stack.pop()
            path.remove(addr)
            continue
        recursive = child.start in path
        matched = child.start in matches
        symbol_type = getattr(getattr(child, "symbol", None), "type", None)
        rows.append(TreeRow(child, label(child), symbol_type, len(stack), matched, recursive))
        if not recursive and not matched and len(rows) < budget:
            path.add(child.start)
            stack.append((child.start, neighbors(child)))
    if needle is not None:
        # The row budget may have cut the last branch before its match.
        while rows and not rows[-1].matched:
            rows.pop()
    return [] if cancelled() else rows
