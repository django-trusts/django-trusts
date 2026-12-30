"""trusts/ imports a name only when that module uses it.

A local variable or parameter with the same spelling does not count.
``trusts/compile/compilers.py`` imported ``content_model`` from
``trusts.plan.hops`` while methods bound their own ``content_model``.
A side-effect import stays when the line carries ``noqa``.
"""

import ast
import pathlib

from django.test import SimpleTestCase


ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'trusts'

_FIX = (
    'Drop the unused import, or use the imported name. '
    'A side-effect import needs noqa on that line.'
)


class UnusedImportTests(SimpleTestCase):
    def test_trusts_has_no_unused_imports(self):
        lines = []
        for path in sorted(PACKAGE.rglob('*.py')):
            rel = path.relative_to(ROOT).as_posix()
            source = path.read_text(encoding='utf-8')
            for lineno, desc in _unused_imports(source, rel):
                lines.append('%s:%d %s' % (rel, lineno, desc))
        if lines:
            self.fail(
                'unused imports in trusts/ (%d):\n%s\n%s'
                % (len(lines), '\n'.join(lines), _FIX)
            )

    def test_compilers_content_model_import_is_unused_when_shadowed(self):
        # compilers.py imported content_model while methods bound their
        # own content_model. The local name is not a use of the import.
        source = (
            'from trusts.plan.hops import content_model, lookup_text\n'
            'def resolve(path):\n'
            '    content_model = path\n'
            '    return lookup_text(content_model)\n'
        )
        unused = _unused_imports(source, 'trusts/compile/compilers.py')
        self.assertEqual(
            unused,
            [(1, 'from trusts.plan.hops import content_model')],
        )
        self.assertIn('Drop the unused import', _FIX)

    def test_noqa_keeps_a_side_effect_import(self):
        source = 'import trusts.inspect.checks  # noqa: F401\n'
        self.assertEqual(_unused_imports(source, 'trusts/compile/appbuild.py'), [])

    def test_used_import_is_kept(self):
        source = (
            'from trusts.plan.hops import lookup_text\n'
            'def resolve(path):\n'
            '    return lookup_text(path)\n'
        )
        self.assertEqual(_unused_imports(source, 'sample.py'), [])


def _unused_imports(source, filename):
    tree = ast.parse(source, filename=filename)
    lines = source.splitlines()
    scopes = _scopes(tree)
    unused = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            aliases = [
                (alias.asname or alias.name.split('.')[0], 'import %s' % alias.name)
                for alias in node.names
            ]
        elif isinstance(node, ast.ImportFrom):
            if node.module == '__future__':
                continue
            aliases = []
            module = ('.' * node.level) + (node.module or '')
            for alias in node.names:
                if alias.name == '*':
                    continue
                bound = alias.asname or alias.name
                aliases.append(
                    (bound, 'from %s import %s' % (module, alias.name))
                )
        else:
            continue
        stmt_line = lines[node.lineno - 1] if node.lineno <= len(lines) else ''
        if 'noqa' in stmt_line:
            continue
        for bound, desc in aliases:
            alias_lineno = node.lineno
            if not _name_used(scopes, bound):
                unused.append((alias_lineno, desc))
    return unused


class _Scope(object):
    def __init__(self, parent=None, kind='module'):
        self.parent = parent
        self.kind = kind
        self.assigned = set()
        self.loaded = set()
        self.children = []


def _scopes(tree):
    module = _Scope(kind='module')
    _visit(tree, module)
    return module


def _visit(node, scope):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for decorator in node.decorator_list:
            _visit(decorator, scope)
        _visit(node.args, scope)
        if node.returns is not None:
            _visit(node.returns, scope)
        child = _Scope(scope, 'function')
        scope.children.append(child)
        _bind_args(node.args, child)
        for stmt in node.body:
            _visit(stmt, child)
        return
    if isinstance(node, ast.Lambda):
        _visit(node.args, scope)
        child = _Scope(scope, 'function')
        scope.children.append(child)
        _bind_args(node.args, child)
        _visit(node.body, child)
        return
    if isinstance(node, ast.ClassDef):
        for decorator in node.decorator_list:
            _visit(decorator, scope)
        for base in node.bases:
            _visit(base, scope)
        for keyword in node.keywords:
            _visit(keyword, scope)
        child = _Scope(scope, 'class')
        scope.children.append(child)
        for stmt in node.body:
            _visit(stmt, child)
        return
    if isinstance(node, ast.Import):
        for alias in node.names:
            scope.assigned.add(alias.asname or alias.name.split('.')[0])
        return
    if isinstance(node, ast.ImportFrom):
        for alias in node.names:
            if alias.name != '*':
                scope.assigned.add(alias.asname or alias.name)
        return
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, ast.Load):
            scope.loaded.add(node.id)
        elif isinstance(node.ctx, (ast.Store, ast.Del)):
            scope.assigned.add(node.id)
        return
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return
    if isinstance(node, ast.ExceptHandler):
        if node.type is not None:
            _visit(node.type, scope)
        if node.name:
            scope.assigned.add(node.name)
        for stmt in node.body:
            _visit(stmt, scope)
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        child = _Scope(scope, 'function')
        scope.children.append(child)
        first = True
        for generator in node.generators:
            if first:
                _visit(generator.iter, scope)
                first = False
            else:
                _visit(generator.iter, child)
            for target in ast.walk(generator.target):
                if isinstance(target, ast.Name):
                    child.assigned.add(target.id)
            for clause in generator.ifs:
                _visit(clause, child)
        if isinstance(node, ast.DictComp):
            _visit(node.key, child)
            _visit(node.value, child)
        else:
            _visit(node.elt, child)
        return
    for child in ast.iter_child_nodes(node):
        _visit(child, scope)


def _bind_args(args, scope):
    for arg in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
        scope.assigned.add(arg.arg)
    if args.vararg is not None:
        scope.assigned.add(args.vararg.arg)
    if args.kwarg is not None:
        scope.assigned.add(args.kwarg.arg)


def _name_used(scope, name):
    if name in scope.loaded and (
        scope.kind == 'module' or name not in scope.assigned
    ):
        return True
    for child in scope.children:
        if child.kind != 'module' and name in child.assigned:
            if _nested_uses_outer(child, name):
                return True
            continue
        if _name_used(child, name):
            return True
    return False


def _nested_uses_outer(scope, name):
    for child in scope.children:
        if name in child.assigned:
            if _nested_uses_outer(child, name):
                return True
            continue
        if name in child.loaded or _nested_uses_outer(child, name):
            return True
    return False
