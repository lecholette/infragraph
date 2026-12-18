"""Condensed reachability over a directed graph with fixed-size summaries.

The access graph can hold thousands of identities that all reach each other through interned hubs. Asking "what can
X reach" by walking out from every X is quadratic. Here the graph is condensed into strongly connected components
(iterative Tarjan, linear), and one pass in reverse topological order gives every component a fixed-size summary:

  caps      bitmask of capability bits held by any member reachable from it (itself included)
  accounts  known accounts of the identities reachable from it

Paths are not stored. `witness(bit)` builds, once per bit, a next-hop pointer for every node that can reach a holder
(reverse breadth-first search from the holders); a path is then reconstructed on demand by following pointers.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

Node = str


def condense(nodes: Sequence[Node], succ: Callable[[Node], Iterable[Node]]) -> tuple[dict[Node, int], list[list[Node]]]:
    """Tarjan's strongly connected components, iteratively. Components come out sinks first: every component
    reachable from component i has an index below i."""
    index: dict[Node, int] = {}
    low: dict[Node, int] = {}
    on_stack: set[Node] = set()
    stack: list[Node] = []
    comp_of: dict[Node, int] = {}
    comps: list[list[Node]] = []
    counter = 0
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        work: list[tuple[Node, Iterable[Node]]] = [(root, iter(succ(root)))]
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, iter(succ(w))))
                    advanced = True
                    break
                if w in on_stack:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                comp: list[Node] = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp_of[w] = len(comps)
                    comp.append(w)
                    if w == v:
                        break
                comps.append(comp)
    return comp_of, comps


@dataclass
class Condensed:
    """Summaries of one graph (all edges, or only the certain ones)."""
    succ: dict[Node, list[Node]]
    comp_of: dict[Node, int]
    comps: list[list[Node]]
    caps: list[int]
    accounts: list[frozenset[str]]
    _witness: dict[int, dict[Node, Node]] = field(default_factory=dict, repr=False)
    _pred: dict[Node, list[Node]] | None = field(default=None, repr=False)
    _local: dict[Node, int] = field(default_factory=dict, repr=False)

    def caps_from(self, node: Node) -> int:
        c = self.comp_of.get(node)
        return 0 if c is None else self.caps[c]

    def accounts_from(self, node: Node) -> frozenset[str]:
        c = self.comp_of.get(node)
        return frozenset() if c is None else self.accounts[c]

    def witness(self, bit: int) -> dict[Node, Node]:
        """next[u] = the node after u on a shortest path to the nearest holder of `bit`; holders have no entry."""
        hit = self._witness.get(bit)
        if hit is not None:
            return hit
        if self._pred is None:
            pred: dict[Node, list[Node]] = {}
            for u, vs in self.succ.items():
                for v in vs:
                    pred.setdefault(v, []).append(u)
            self._pred = pred
        nxt: dict[Node, Node] = {}
        seen = {n for n, mask in self._local.items() if mask >> bit & 1}
        queue = deque(seen)
        while queue:
            v = queue.popleft()
            for u in self._pred.get(v, ()):
                if u not in seen:
                    seen.add(u)
                    nxt[u] = v
                    queue.append(u)
        self._witness[bit] = nxt
        return nxt

    def is_holder(self, node: Node, bit: int) -> bool:
        return bool(self._local.get(node, 0) >> bit & 1)

    def walk(self, start: Node, bit: int) -> list[Node] | None:
        """Nodes from `start` to the nearest holder of `bit` (start first), or None when none is reachable."""
        if not self.caps_from(start) >> bit & 1:
            return None
        nxt = self.witness(bit)
        out = [start]
        while out[-1] in nxt:
            out.append(nxt[out[-1]])
        return out if self.is_holder(out[-1], bit) else None


def summarize(nodes: Sequence[Node], succ: dict[Node, list[Node]], local_caps: dict[Node, int],
              account_of: dict[Node, str | None]) -> Condensed:
    comp_of, comps = condense(nodes, lambda n: succ.get(n, ()))
    caps = [0] * len(comps)
    accounts: list[frozenset[str]] = [frozenset()] * len(comps)
    for i, members in enumerate(comps):
        mask = 0
        accts: set[str] = set()
        for m in members:
            mask |= local_caps.get(m, 0)
            a = account_of.get(m)
            if a is not None:
                accts.add(a)
        for m in members:
            for v in succ.get(m, ()):
                j = comp_of[v]
                if j == i:
                    continue
                mask |= caps[j]
                accts.update(accounts[j])
        caps[i], accounts[i] = mask, frozenset(accts)
    return Condensed(succ, comp_of, comps, caps, accounts, _local=dict(local_caps))

