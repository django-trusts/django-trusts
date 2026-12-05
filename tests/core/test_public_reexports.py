"""A re-export is allowed only when it is documented public API.

``PUBLIC_REEXPORTS`` is the allowlist. Each entry is ``(module, name)``
and ``docs/source`` must contain ``from <module> import <name>``.
``trusts/__init__.py`` publishes no ``__all__``; the guide imports the
defining modules, so the allowlist is empty.
"""

import ast
import pathlib
import re

from django.test import SimpleTestCase


ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'trusts'
DOCS = ROOT / 'docs' / 'source'

# (module, name). Example, once the guide imports it from the package:
# ('trusts', 'permission_required')
PUBLIC_REEXPORTS = frozenset()

_MESSAGE = (
    "re-export only if it's documented public API, "
    'and add it to the allowlist.'
)

_FROM_IMPORT = re.compile(
    r'^[ \t]*from[ \t]+(\w+(?:\.\w+)*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)',
    re.MULTILINE,
)


class PublicReexportTests(SimpleTestCase):
    def test_package_reexports_are_the_allowlist(self):
        rows = _package_rows()
        found = {(module, name) for _path, module, name, _source in rows}
        extra = sorted(PUBLIC_REEXPORTS - found)
        lines = []
        if extra:
            lines.append(
                'allowlist entries are not re-exported: %s' % (extra,)
            )
        for path, module, name, source in rows:
            if (module, name) not in PUBLIC_REEXPORTS:
                lines.append(_format(path, name, source))
        if lines:
            self.fail(
                'PUBLIC_REEXPORTS is the allowlist (%d):\n%s'
                % (len(lines), '\n'.join(lines))
            )

    def test_allowlist_entries_are_documented(self):
        undocumented = _undocumented(PUBLIC_REEXPORTS, _documented_imports(DOCS))
        if undocumented:
            self.fail('\n'.join(undocumented))

    def test_guide_imports_the_defining_modules(self):
        docs = _documented_imports(DOCS)
        self.assertIn(('trusts.decorators', 'permission_required'), docs)
        self.assertIn(
            ('trusts.decorators', 'filter_by_permitted_content'), docs,
        )
        self.assertNotIn(('trusts', 'permission_required'), docs)

    def test_deleted_core_shim_is_an_undocumented_reexport(self):
        # trusts/core.py at 4fd06cf^ (deleted again in bcd3ccb). The
        # module defined nothing; every import was a re-export.
        found = _reexports(
            ast.parse(_CORE_SHIM),
            module='trusts.core',
            package='trusts',
            package_init=False,
        )
        self.assertEqual(set(found), _CORE_NAMES)
        text = '\n'.join(
            _format('trusts/core.py', name, source)
            for _module, name, source in sorted(found)
        )
        self.assertIn(
            'trusts/core.py re-exports PlanQueryCompiler from '
            'trusts.plan.relations: %s' % _MESSAGE,
            text,
        )

    def test_package_init_reexport_needs_the_allowlist(self):
        source = 'from trusts.decorators import permission_required\n'
        found = _reexports(
            ast.parse(source),
            module='trusts',
            package='trusts',
            package_init=True,
        )
        self.assertEqual(
            found,
            frozenset({('trusts', 'permission_required', 'trusts.decorators')}),
        )
        _module, name, source = next(iter(found))
        self.assertEqual(
            _format('trusts/__init__.py', name, source),
            'trusts/__init__.py re-exports permission_required from '
            'trusts.decorators: %s' % _MESSAGE,
        )

    def test_published_imports_are_reexports_and_private_modules_are_not(self):
        published = (
            'from trusts.decorators import permission_required\n'
            '__all__ = ["permission_required"]\n'
            'def build():\n'
            '    return permission_required\n'
        )
        found = _reexports(
            ast.parse(published),
            module='trusts',
            package='trusts',
            package_init=False,
        )
        self.assertEqual(
            {item[1] for item in found},
            {'permission_required'},
        )

        used = (
            'from trusts.errors import TrustsConfigurationError\n'
            'def build():\n'
            '    raise TrustsConfigurationError("x")\n'
        )
        self.assertEqual(
            _reexports(
                ast.parse(used),
                module='trusts.plan.conditions',
                package='trusts.plan',
                package_init=False,
            ),
            frozenset(),
        )

        private = (
            'from django.db.models import Q\n'
            '__all__ = []\n'
            'def build():\n'
            '    return 1\n'
        )
        self.assertEqual(
            _reexports(
                ast.parse(private),
                module='trusts.plan.aggregates',
                package='trusts.plan',
                package_init=False,
            ),
            frozenset(),
        )

    def test_allowlist_entry_missing_from_the_docs_fails(self):
        docs = _documented_imports_from(
            'from trusts.decorators import permission_required\n'
        )
        allow = frozenset({('trusts', 'permission_required')})
        text = '\n'.join(_undocumented(allow, docs))
        self.assertIn('from trusts import permission_required', text)
        self.assertIn('docs/source', text)


def _package_rows():
    rows = []
    for path in sorted(PACKAGE.rglob('*.py')):
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=rel)
        for module, name, source in _reexports(
            tree,
            module=_module_name(path),
            package=_package_name(path),
            package_init=path.name == '__init__.py',
        ):
            rows.append((rel, module, name, source))
    return rows


def _reexports(tree, *, module, package, package_init):
    published = _published_names(tree)
    if published == 'unreadable':
        return frozenset({(module, '__all__', module)})
    bindings = _bindings(tree, package)
    used = _loaded_names(tree)
    shim = _is_shim(tree)
    found = set()
    for name, source in bindings.items():
        if published is not None:
            if name in published:
                found.add((module, name, source))
            continue
        if (package_init or shim) and name not in used:
            found.add((module, name, source))
    return frozenset(found)


def _format(path, name, source):
    return '%s re-exports %s from %s: %s' % (path, name, source, _MESSAGE)


def _undocumented(allowlist, docs):
    lines = []
    for module, name in sorted(allowlist):
        if (module, name) in docs:
            continue
        lines.append(
            '%s is on the re-export allowlist, but docs/source has no '
            '"from %s import %s".'
            % ('%s.%s' % (module, name), module, name)
        )
    return lines


def _documented_imports(root):
    found = set()
    for path in sorted(root.rglob('*')):
        if path.suffix not in ('.rst', '.md'):
            continue
        found.update(_documented_imports_from(
            path.read_text(encoding='utf-8')
        ))
    return found


def _documented_imports_from(text):
    found = set()
    for match in _FROM_IMPORT.finditer(text):
        module = match.group(1)
        for name in _imported_names(match.group(2)):
            found.add((module, name))
    return found


def _imported_names(fragment):
    fragment = fragment.strip()
    if fragment.startswith('('):
        fragment = fragment[1:]
    if fragment.endswith(')'):
        fragment = fragment[:-1]
    names = []
    for part in fragment.split(','):
        token = part.strip().split()
        if not token or token[0] == '*':
            continue
        names.append(token[0])
    return names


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


def _published_names(tree):
    published = None
    for node in tree.body:
        target = None
        value = None
        if isinstance(node, ast.Assign):
            for candidate in node.targets:
                if _is_all(candidate):
                    target = candidate
                    value = node.value
        elif isinstance(node, ast.AnnAssign) and _is_all(node.target):
            target = node.target
            value = node.value
        elif isinstance(node, ast.AugAssign) and _is_all(node.target):
            return 'unreadable'
        if target is None:
            continue
        names = _string_list(value)
        if names is None:
            return 'unreadable'
        published = names
    return published


def _is_all(node):
    return isinstance(node, ast.Name) and node.id == '__all__'


def _string_list(node):
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    names = set()
    for elt in node.elts:
        if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
            return None
        names.add(elt.value)
    return names


def _bindings(tree, package):
    bindings = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings.pop(node.name, None)
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
            for target in targets:
                _pop_assigned(bindings, target)
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split('.')[0]
                bindings[local] = alias.name
            continue
        if not isinstance(node, ast.ImportFrom) or node.module == '__future__':
            continue
        source = _resolve(package, node.level, node.module)
        for alias in node.names:
            if alias.name == '*':
                bindings['*'] = source
                continue
            bindings[alias.asname or alias.name] = source
    return bindings


def _pop_assigned(bindings, target):
    if isinstance(target, ast.Name):
        bindings.pop(target.id, None)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _pop_assigned(bindings, elt)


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


def _loaded_names(tree):
    used = set()

    class Visitor(ast.NodeVisitor):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load):
                used.add(node.id)
            self.generic_visit(node)

    Visitor().visit(tree)
    return used


def _is_shim(tree):
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Expr, ast.Pass)):
            continue
        if isinstance(node, ast.Assign) and all(_is_all(t) for t in node.targets):
            continue
        return False
    return True


_CORE_SHIM = '''
from trusts.compile.factory import RegistryFactory
from trusts.compile.nodes import All, Equal, PermissionIn, Ref, permission_in
from trusts.errors import TrustsCompilerError, TrustsConfigurationError
from trusts.plan.aggregates import (
    any_plan_records,
    common_permissions,
    compiler_for_class,
)
from trusts.plan.contents import filter_authorized_scopes, granted
from trusts.plan.registry import Registry as _FrozenRegistry
from trusts.plan.relations import (
    ConditionLookup,
    PlanQueryCompiler,
    RelationPlan,
)
'''

_CORE_NAMES = frozenset({
    ('trusts.core', 'RegistryFactory', 'trusts.compile.factory'),
    ('trusts.core', 'All', 'trusts.compile.nodes'),
    ('trusts.core', 'Equal', 'trusts.compile.nodes'),
    ('trusts.core', 'PermissionIn', 'trusts.compile.nodes'),
    ('trusts.core', 'Ref', 'trusts.compile.nodes'),
    ('trusts.core', 'permission_in', 'trusts.compile.nodes'),
    ('trusts.core', 'TrustsCompilerError', 'trusts.errors'),
    ('trusts.core', 'TrustsConfigurationError', 'trusts.errors'),
    ('trusts.core', 'any_plan_records', 'trusts.plan.aggregates'),
    ('trusts.core', 'common_permissions', 'trusts.plan.aggregates'),
    ('trusts.core', 'compiler_for_class', 'trusts.plan.aggregates'),
    ('trusts.core', 'filter_authorized_scopes', 'trusts.plan.contents'),
    ('trusts.core', 'granted', 'trusts.plan.contents'),
    ('trusts.core', '_FrozenRegistry', 'trusts.plan.registry'),
    ('trusts.core', 'ConditionLookup', 'trusts.plan.relations'),
    ('trusts.core', 'PlanQueryCompiler', 'trusts.plan.relations'),
    ('trusts.core', 'RelationPlan', 'trusts.plan.relations'),
})
