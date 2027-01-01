#!/usr/bin/env python3
"""Test the sidebar's worker algorithms without Binary Ninja or Qt."""

import importlib.util
from pathlib import Path
from threading import Event
import unittest


spec = importlib.util.spec_from_file_location(
    "treewalk", Path(__file__).resolve().parents[2] / "treewalk.py"
)
treewalk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(treewalk)


class Function:
    def __init__(self, addr, callees=()):
        self.start = addr
        self.callees = callees
        self.callers = ()


def name(func):
    return f"func_{func.start}"


class TreeWalkTests(unittest.TestCase):
    def test_budget_covers_all_levels_and_leaves_manual_expansion_available(self):
        left, right = Function(1), Function(2)
        root = Function(0, [left, None, left, right])
        left.callees = [root, Function(3)]
        right.callees = [Function(4)]
        seen = []
        tree = treewalk.prepare_tree(
            root, False, 10, 3, 500, lambda f: seen.append(f.start), Event().is_set
        )
        self.assertEqual(seen, [0, 1, 2])
        a, b = tree.children
        self.assertTrue(a.children[0].recursive)
        self.assertEqual(a.remaining, 1)
        self.assertIsNone(b.children)

    def test_shared_call_list_is_read_once_but_paths_have_separate_limits_and_cycles(self):
        left, right = Function(1), Function(2)

        class Shared:
            start = 3
            reads = 0

            @property
            def callees(self):
                self.reads += 1
                return [left, Function(4), Function(5)]

        shared = Shared()
        left.callees = right.callees = [shared]
        tree = treewalk.prepare_tree(
            Function(0, [left, right]), False, 24, 7, 2, name, Event().is_set
        )
        first, second = (side.children[0] for side in tree.children)
        self.assertEqual(shared.reads, 1)
        self.assertEqual([c.func.start for c in first.children], [1, 4])
        self.assertEqual([c.func.start for c in second.children], [1])
        self.assertEqual((first.remaining, second.remaining), (1, 2))
        self.assertTrue(first.children[0].recursive)
        self.assertFalse(second.children[0].recursive)

    def test_expand_stops_reading_at_the_last_visible_row(self):
        def wide():
            for i in range(1, 5001):
                yield Function(i)
            self.fail("expand-all requested an invisible neighbor")

        rows = treewalk.collect_rows(Function(0, wide()), False, 5000, name, Event().is_set)
        self.assertEqual(len(rows), 5000)
        self.assertEqual(rows[-1].name, "func_5000")

    def test_search_checks_callers_beyond_the_render_limit(self):
        root, target = Function(0), Function(50001)
        root.callers = [Function(i) for i in range(1, 50001)] + [target]
        rows = treewalk.collect_rows(root, True, 1, name, Event().is_set, "func_50001")
        self.assertEqual([row.func for row in rows if row.matched], [target])

    def test_dead_cycles_do_not_consume_the_search_budget(self):
        group = [Function(i) for i in range(1, 13)]
        for node in group:
            node.callees = [other for other in group if other is not node]
        target = Function(42)
        group[0].callees.append(target)
        root = Function(0, [group[0]])
        rows = treewalk.collect_rows(root, False, 2, name, Event().is_set, "func_42")
        self.assertEqual([row.func for row in rows], [group[0], target])
        self.assertTrue(rows[-1].matched)

    def test_search_keeps_distinct_cycle_exits_and_recursive_matches(self):
        root, left, right, target = [Function(i) for i in range(4)]
        root.callees = [left, right]
        left.callees = [right, root]
        right.callees = [left, target]
        rows = treewalk.collect_rows(root, False, 10, name, Event().is_set, "func_3")
        self.assertEqual([r.func for r in rows], [left, right, target, right, target])
        self.assertEqual([r.level for r in rows], [1, 2, 3, 1, 2])
        rows = treewalk.collect_rows(root, False, 10, name, Event().is_set, "func_0")
        self.assertEqual([r.func for r in rows if r.recursive and r.matched], [root, root])

    def test_search_does_not_leave_an_unmatched_trailing_path(self):
        target = Function(42)
        root = Function(0, [target, Function(1, [target])])
        rows = treewalk.collect_rows(root, False, 2, name, Event().is_set, "func_42")
        self.assertEqual([row.func for row in rows], [target])

    def test_superseded_search_stops_inside_a_wide_call_list(self):
        cancel = Event()

        def interrupted():
            yield Function(1)
            cancel.set()
            yield Function(2)
            self.fail("cancelled search kept walking")

        root = Function(0, interrupted())
        self.assertEqual(treewalk.collect_rows(root, False, 10, name, cancel.is_set, "func"), [])

    def test_deep_cycle_ends_at_a_recursion_marker(self):
        chain = [Function(i) for i in range(1500)]
        for parent, child in zip(chain, chain[1:] + chain[:1]):
            parent.callees = [child]
        rows = treewalk.collect_rows(chain[0], False, 5000, name, Event().is_set)
        self.assertEqual(len(rows), len(chain))
        self.assertIs(rows[-1].func, chain[0])
        self.assertTrue(rows[-1].recursive)


if __name__ == "__main__":
    unittest.main()
