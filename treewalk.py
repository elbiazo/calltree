"""Worker-side call tree preparation. No Qt objects or shared graph mutations."""

from collections import deque
from dataclasses import dataclass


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


def prepare_tree(root, is_caller, depth, budget, page_size, describe, cancelled,
                 ancestors=(), offset=0):
    """Prepare a breadth-first, row-budgeted tree or one page of a manual expansion."""
    descriptions = {}
    expandable = {}

    def branch(func):
        addr = func.start
        if addr not in descriptions:
            descriptions[addr] = describe(func)
        return Branch(func, descriptions[addr])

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
        parent.children = []
        seen = set()
        for func in _neighbors(parent.func, is_caller):
            if cancelled():
                return None
            if func is None or func.start in seen:
                continue
            seen.add(func.start)
            # Count overflow by address only. Do not demangle or cache hidden rows.
            if not start < len(seen) <= stop:
                continue
            child = branch(func)
            parent.children.append(child)
            budget -= 1
            if func.start in path:
                child.recursive = True
            else:
                pending.append((child, level + 1, path | {func.start}))
        expandable[addr] = bool(seen)
        parent.remaining = max(0, len(seen) - stop)
    return tree
