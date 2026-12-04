"""Trusts must not use lazy imports or import shims (AST guard)."""

import ast
import pathlib

from django.test import SimpleTestCase

# (path under repo root, enclosing callable, imported module name)
_LAZY_IMPORT_ALLOWLIST = (
    # conditions -> trivalent -> conditions (ModelIdentity)
    (
        'trusts/plan/conditions.py',
        'require_lowerable_operand',
        'trusts.plan.trivalent',
    ),
)


class NoFunctionImportsInTrustsTest(SimpleTestCase):
    def test_trusts_has_no_function_imports_or_import_shims(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        violations = []
        allowlist_seen = {entry: False for entry in _LAZY_IMPORT_ALLOWLIST}

        for path in sorted((root / 'trusts').rglob('*.py')):
            rel = path.relative_to(root).as_posix()
            tree = ast.parse(path.read_text(encoding='utf-8'), filename=rel)
            violations.extend(_scan_file(rel, tree, allowlist_seen))

        for entry, seen in allowlist_seen.items():
            if not seen:
                violations.append(
                    'allowlist entry no longer matches any import: %r' % (entry,)
                )

        if violations:
            self.fail(
                'lazy import guard (%d):\n%s'
                % (len(violations), '\n'.join(sorted(violations)))
            )


def _scan_file(rel, tree, allowlist_seen):
    walker = _TrustsImportWalker()
    walker.visit(tree)
    violations = []
    for imp in walker.function_imports:
        if _allowlisted(rel, imp, allowlist_seen):
            continue
        violations.append(
            '%s:%d inside %s: %s'
            % (rel, imp.lineno, imp.owner, _import_desc(imp.node))
        )
    for item in walker.shim_violations:
        violations.append('%s:%d %s' % (rel, item.lineno, item.message))
    return violations


def _allowlisted(rel, imp, allowlist_seen):
    module = _import_module_name(imp.node)
    for entry in _LAZY_IMPORT_ALLOWLIST:
        path, owner, allowed_module = entry
        if path != rel or owner != imp.owner or module != allowed_module:
            continue
        allowlist_seen[entry] = True
        return True
    return False


def _import_desc(node):
    if isinstance(node, ast.ImportFrom):
        names = ', '.join(alias.name for alias in node.names)
        if node.level:
            return 'from %s%s import %s' % (
                '.' * node.level, node.module or '', names,
            )
        return 'from %s import %s' % (node.module, names)
    return 'import %s' % ', '.join(alias.name for alias in node.names)


def _import_module_name(node):
    if isinstance(node, ast.Import):
        return node.names[0].name.split('.')[0]
    return node.module or ''


def _handler_catches_import_error(handler):
    targets = handler.type
    if targets is None:
        return False
    if isinstance(targets, ast.Tuple):
        targets = targets.elts
    else:
        targets = (targets,)
    for target in targets:
        if isinstance(target, ast.Name) and target.id in (
            'ImportError', 'ModuleNotFoundError',
        ):
            return True
        if isinstance(target, ast.Attribute) and target.attr in (
            'ImportError', 'ModuleNotFoundError',
        ):
            return True
    return False


class _ImportHit(object):
    __slots__ = ('lineno', 'owner', 'node')

    def __init__(self, lineno, owner, node):
        self.lineno = lineno
        self.owner = owner
        self.node = node


class _ShimHit(object):
    __slots__ = ('lineno', 'message')

    def __init__(self, lineno, message):
        self.lineno = lineno
        self.message = message


class _TrustsImportWalker(ast.NodeVisitor):
    def __init__(self):
        self.function_imports = []
        self.shim_violations = []
        self._class_stack = []
        self._function_depth = 0
        self._type_checking_depth = 0
        self._try_shim_depth = 0
        self._current_callable = None

    def visit_If(self, node):
        if _is_type_checking_test(node.test) and self._function_depth == 0:
            self._type_checking_depth += 1
            self.generic_visit(node)
            self._type_checking_depth -= 1
            return
        self.generic_visit(node)

    def visit_Try(self, node):
        shim = any(
            _handler_catches_import_error(handler) for handler in node.handlers
        )
        if shim:
            self._try_shim_depth += 1
            self.generic_visit(node)
            self._try_shim_depth -= 1
            return
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def visit_FunctionDef(self, node):
        if self._function_depth == 0 and not self._class_stack:
            if node.name == '__getattr__':
                self.shim_violations.append(_ShimHit(
                    node.lineno,
                    'module-level def __getattr__ (lazy module attributes)',
                ))
        self._enter_callable(node)
        self.generic_visit(node)
        self._leave_callable()

    def visit_AsyncFunctionDef(self, node):
        self._enter_callable(node)
        self.generic_visit(node)
        self._leave_callable()

    def visit_Import(self, node):
        self._record_import(node)

    def visit_ImportFrom(self, node):
        self._record_import(node)

    def visit_Call(self, node):
        if _is_forbidden_dynamic_import(node):
            self.shim_violations.append(_ShimHit(
                node.lineno,
                'dynamic import via importlib.import_module or __import__',
            ))
        self.generic_visit(node)

    def _enter_callable(self, node):
        self._function_depth += 1
        self._current_callable = node.name

    def _leave_callable(self):
        self._function_depth -= 1

    def _owner_label(self):
        if not self._class_stack:
            return self._current_callable
        return '%s.%s' % (self._class_stack[-1], self._current_callable)

    def _record_import(self, node):
        if self._function_depth:
            if not self._type_checking_depth:
                self.function_imports.append(_ImportHit(
                    node.lineno, self._owner_label(), node,
                ))
            return
        if self._try_shim_depth and not self._type_checking_depth:
            self.shim_violations.append(_ShimHit(
                node.lineno,
                'import inside try that catches ImportError/ModuleNotFoundError: %s'
                % _import_desc(node),
            ))


def _is_type_checking_test(test):
    if isinstance(test, ast.Name) and test.id == 'TYPE_CHECKING':
        return True
    if isinstance(test, ast.Attribute) and test.attr == 'TYPE_CHECKING':
        return True
    return False


def _is_forbidden_dynamic_import(node):
    func = node.func
    if isinstance(func, ast.Name) and func.id == '__import__':
        return True
    if (
        isinstance(func, ast.Attribute)
        and func.attr == 'import_module'
        and isinstance(func.value, ast.Name)
        and func.value.id == 'importlib'
    ):
        return True
    return False