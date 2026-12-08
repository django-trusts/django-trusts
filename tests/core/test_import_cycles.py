"""Import cycles in trusts/ are broken by a shared module, not a lazy import.

The conditions/trivalent cycle hid ``relation_hops`` inside a function
while ``trivalent`` imported ``ModelIdentity`` from ``conditions``.
``trusts.plan.identity`` is the module both can import.
"""

import ast
import pathlib

from django.test import SimpleTestCase


ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'trusts'

_FIX = (
    'Move the shared name to a module both can import, the way '
    'ModelIdentity lives in trusts.plan.identity. A function-level '
    'import still counts as an edge.'
)


class ImportCycleTests(SimpleTestCase):
    def test_trusts_import_graph_has_no_cycles(self):
        graph = _package_graph()
        lines = [_format(cycle) for cycle in _cycles(graph)]
        if lines:
            self.fail(
                'import cycles in trusts/ (%d):\n%s'
                % (len(lines), '\n'.join(lines))
            )

    def test_conditions_trivalent_cycle_is_reported(self):
        graph = {
            'trusts.plan.conditions': {'trusts.plan.trivalent'},
            'trusts.plan.trivalent': {'trusts.plan.conditions'},
        }
        found = _cycles(graph)
        self.assertEqual(found, ((
            'trusts.plan.conditions',
            'trusts.plan.trivalent',
            'trusts.plan.conditions',
        ),))
        self.assertIn(_FIX, _format(found[0]))

    def test_function_level_import_is_an_edge(self):
        source = (
            'def validate(node):\n'
            '    from trusts.plan.trivalent import relation_hops\n'
            '    return relation_hops\n'
        )
        modules = {
            'trusts.plan.conditions',
            'trusts.plan.trivalent',
        }
        edges = _edges(
            ast.parse(source),
            module='trusts.plan.conditions',
            package='trusts.plan',
            modules=modules,
        )
        self.assertEqual(edges, frozenset({'trusts.plan.trivalent'}))


def _package_graph():
    files = {}
    for path in sorted(PACKAGE.rglob('*.py')):
        files[_module_name(path)] = path
    modules = frozenset(files)
    graph = {}
    for module, path in files.items():
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        graph[module] = _edges(
            tree,
            module=module,
            package=_package_name(path),
            modules=modules,
        )
    return graph


def _edges(tree, *, module, package, modules):
    found = set()

    def add(name):
        dest = _known(name, modules)
        if dest and dest != module:
            found.add(dest)

    class Walker(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                add(alias.name)
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.module == '__future__':
                return
            source = _resolve(package, node.level, node.module)
            dest = _known(source, modules)
            add(source)
            base = dest or source
            for alias in node.names:
                if alias.name == '*':
                    continue
                add('%s.%s' % (base, alias.name) if base else alias.name)
            self.generic_visit(node)

    Walker().visit(tree)
    return frozenset(found)


def _cycles(graph):
    color = {}
    found = []

    def walk(node, stack):
        color[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            state = color.get(nxt, 0)
            if state == 1:
                start = stack.index(nxt)
                found.append(_normalize(tuple(stack[start:] + [nxt])))
            elif state == 0:
                walk(nxt, stack)
        stack.pop()
        color[node] = 2

    for node in sorted(graph):
        if color.get(node, 0) == 0:
            walk(node, [])
    return tuple(sorted(set(found)))


def _normalize(cycle):
    body = cycle[:-1]
    start = min(range(len(body)), key=lambda index: body[index])
    rotated = body[start:] + body[:start]
    return rotated + (rotated[0],)


def _format(cycle):
    return '%s. %s' % (' -> '.join(cycle), _FIX)


def _known(name, modules):
    if not name or not name.startswith('trusts'):
        return None
    parts = name.split('.')
    for length in range(len(parts), 0, -1):
        candidate = '.'.join(parts[:length])
        if candidate in modules:
            return candidate
    return None


def _resolve(package, level, module):
    if not level:
        return module or ''
    parts = package.split('.')
    if level > 1:
        parts = parts[:-(level - 1)]
    base = '.'.join(parts)
    if module:
        return '%s.%s' % (base, module) if base else module
    return base


def _module_name(path):
    rel = path.relative_to(PACKAGE).as_posix()
    if rel == '__init__.py':
        return 'trusts'
    dotted = 'trusts.' + rel[:-3].replace('/', '.')
    if dotted.endswith('.__init__'):
        return dotted[:-len('.__init__')]
    return dotted


def _package_name(path):
    rel = path.parent.relative_to(PACKAGE).as_posix()
    if rel == '.':
        return 'trusts'
    return 'trusts.' + rel.replace('/', '.')
