"""Internal line breaks for policy-lock SQL.

The formatter accepts only tokens that Django's SQLite, PostgreSQL, and
MySQL compilers and ``along=`` SQL emit for policy queries. Anything else
raises. Breaks are inserted only between accepted tokens. The formatted
text must tokenize back to that same stream. No formatter library is
involved. Schema version 1 is unchanged.
"""

from __future__ import annotations

__all__ = []

from trusts.errors import TrustsConfigurationError

# Unquoted words the compilers and ``along=`` SQL emit. Any other bare
# word is rejected. Quoted identifiers are a separate token class.
_KEYWORDS = frozenset((
    'ALL', 'AND', 'AS', 'ASC', 'BY', 'CASE', 'CAST', 'COALESCE', 'CROSS',
    'CURRENT_TIMESTAMP', 'CYCLE', 'DECIMAL', 'DESC', 'DISTINCT', 'DATETIME',
    'ELSE', 'END', 'EXISTS', 'FALSE', 'FROM', 'FULL', 'GROUP', 'HAVING', 'IN',
    'INNER', 'IS', 'JOIN', 'LEFT', 'LIMIT', 'LOWER', 'NATURAL', 'NOT', 'NULL',
    'OFFSET', 'ON', 'OR', 'ORDER', 'OUTER', 'REAL', 'RECURSIVE', 'RIGHT',
    'SELECT', 'SET', 'STATEMENT_TIMESTAMP', 'STRFTIME', 'THEN', 'TRUE',
    'UNION', 'USING', 'WHEN', 'WHERE', 'WITH',
))
# Clause and boolean keywords that start a new line. ``AND`` and ``OR``
# are the boolean connectives of the group that contains them. ``JOIN``
# and its leading modifier (``LEFT OUTER``, ``INNER``, ...) share one line.
_CLAUSE_WORDS = frozenset((
    'FROM', 'WHERE', 'UNION', 'EXISTS', 'ORDER', 'GROUP', 'HAVING',
    'LIMIT', 'OFFSET', 'CYCLE', 'SELECT', 'WITH',
    'INNER', 'CROSS', 'NATURAL',
))
_JOIN_MODIFIERS = frozenset((
    'INNER', 'CROSS', 'NATURAL', 'LEFT', 'RIGHT', 'FULL', 'OUTER',
))
# Longest match first. These are the symbol operators in the three
# compilers' comparison lookups and in the ``along=`` depth expression.
_OPERATORS = ('<=', '>=', '=', '<', '>', '+')
_STRUCTURAL = frozenset('(),.')


def _format_lockfile_sql(sql):
    """Return ``sql`` with predictable breaks between accepted tokens.

    Whitespace between tokens is a single space, or a newline and indent
    at a break. ``EXISTS (`` is always written with that space. ``AND``
    and ``OR`` keep their operand on the same line, including
    ``EXISTS (``, ``NOT EXISTS (``, and ``( EXISTS (``, at the same indent
    as the sibling operand. A run of closing parens that finishes that
    group is ``) )`` on one line. Token texts are unchanged. The result
    has no trailing newline.
    A comment, dollar quote,
    E-string, backslash escape, adjacent string literals, unknown operator,
    or other unrecognized token raises ``TrustsConfigurationError`` and
    names the query and the token. Adjacent string literals are rejected
    before emission: a newline between them is not the same SQL as a space,
    and token texts alone cannot tell those apart. The formatted text is
    checked against the original token stream.
    """
    if not isinstance(sql, str):
        raise TrustsConfigurationError(
            'Lockfile formatter expected text, not %s.'
            % type(sql).__name__
        )
    tokens = _tokenize_lockfile_sql(sql)
    if not tokens:
        return ''
    _reject_adjacent_strings(sql, tokens)
    formatted = _emit(tokens)
    try:
        again = _tokenize_lockfile_sql(formatted)
    except TrustsConfigurationError:
        _reject_round_trip(sql)
    if [text for text, _spaced in tokens] != [text for text, _spaced in again]:
        _reject_round_trip(sql)
    return formatted


def _reject(sql, token, kind):
    raise TrustsConfigurationError(
        'Lockfile formatter rejected %s %r in query %r.'
        % (kind, token, sql)
    )


def _reject_adjacent_strings(sql, tokens):
    """Reject string literals that have only whitespace between them.

    ``'a'\\n'b'`` and ``'a' 'b'`` tokenize as two plain strings. Emitting
    them puts a space between the literals. Token texts still match, but
    PostgreSQL treats a newline between them as continuation and a space
    as invalid syntax. The narrow contract rejects the construct.
    """
    previous = None
    for text, _spaced in tokens:
        if (
            previous is not None
            and previous.startswith("'")
            and text.startswith("'")
        ):
            _reject(
                sql, '%s %s' % (previous, text),
                'adjacent string literals',
            )
        previous = text


def _reject_round_trip(sql):
    raise TrustsConfigurationError(
        'Lockfile formatter could not preserve the token stream of query %r.'
        % (sql,)
    )


def _tokenize_lockfile_sql(sql):
    """Return ``(text, spaced)`` pairs. ``spaced`` is whitespace before."""
    tokens = []
    length = len(sql)
    index = 0
    while index < length:
        start = index
        while index < length and sql[index] in ' \t\r\n':
            index += 1
        if index >= length:
            break
        spaced = bool(tokens) and index > start
        token, index = _one_token(sql, index)
        tokens.append((token, spaced))
    return tokens


def _one_token(sql, index):
    char = sql[index]
    if char == '-' and sql.startswith('--', index):
        _reject(sql, _until_newline(sql, index), 'line comment')
    if char == '/' and sql.startswith('/*', index):
        end = sql.find('*/', index + 2)
        if end == -1:
            _reject(sql, sql[index:], 'block comment')
        _reject(sql, sql[index:end + 2], 'block comment')
    if char == '#':
        _reject(sql, _until_newline(sql, index), 'hash comment')
    if char == '\\':
        nxt = sql[index + 1] if index + 1 < len(sql) else ''
        _reject(sql, '\\' + nxt, 'backslash escape')
    if char == '$':
        _reject_dollar(sql, index)
    if char in 'eE' and index + 1 < len(sql) and sql[index + 1] == "'":
        _reject_e_string(sql, index)
    if char == '"':
        return _quoted(sql, index, '"', 'identifier')
    if char == '`':
        return _quoted(sql, index, '`', 'identifier')
    if char == "'":
        return _quoted(sql, index, "'", 'string')
    if char == '[':
        end = sql.find(']', index + 1)
        if end == -1:
            _reject(sql, sql[index:], 'token')
        _reject(sql, sql[index:end + 1], 'token')
    if char == '%':
        if sql.startswith('%s', index):
            return '%s', index + 2
        _reject(sql, _unrecognized_percent(sql, index), 'placeholder')
    if char == '?':
        if index + 1 < len(sql) and _is_operator_char(sql[index + 1]):
            _reject(sql, _operator_run(sql, index), 'operator')
        return '?', index + 1
    if char.isalpha() or char == '_':
        end = index + 1
        while end < len(sql) and (sql[end].isalnum() or sql[end] == '_'):
            end += 1
        word = sql[index:end]
        if word.upper() not in _KEYWORDS:
            _reject(sql, word, 'keyword')
        return word, end
    if char.isdigit():
        return _number(sql, index)
    if char in _STRUCTURAL:
        return char, index + 1
    return _operator(sql, index)


def _until_newline(sql, index):
    end = sql.find('\n', index)
    if end == -1:
        return sql[index:]
    return sql[index:end]


def _reject_dollar(sql, index):
    if sql.startswith('$$', index):
        end = sql.find('$$', index + 2)
        if end == -1:
            _reject(sql, sql[index:], 'dollar-quoted string')
        _reject(sql, sql[index:end + 2], 'dollar-quoted string')
    tag_end = index + 1
    while tag_end < len(sql) and (sql[tag_end].isalnum() or sql[tag_end] == '_'):
        tag_end += 1
    if (
        tag_end > index + 1
        and tag_end < len(sql)
        and sql[tag_end] == '$'
    ):
        closer = sql[index:tag_end + 1]
        end = sql.find(closer, tag_end + 1)
        if end == -1:
            _reject(sql, sql[index:], 'dollar-quoted string')
        _reject(sql, sql[index:end + len(closer)], 'dollar-quoted string')
    end = index + 1
    while end < len(sql) and (sql[end].isalnum() or sql[end] in '_$'):
        end += 1
    _reject(sql, sql[index:end], 'token')


def _reject_e_string(sql, index):
    try:
        _text, end = _quoted(sql, index + 1, "'", 'string')
    except TrustsConfigurationError:
        _reject(sql, sql[index:], 'E-string')
    _reject(sql, sql[index:end], 'E-string')


def _unrecognized_percent(sql, index):
    if sql.startswith('%(', index):
        end = sql.find(')s', index + 2)
        if end != -1:
            return sql[index:end + 2]
        end = index + 2
        while end < len(sql) and sql[end] not in ' \t\r\n':
            end += 1
        return sql[index:end]
    end = index + 1
    while end < len(sql) and (sql[end].isalnum() or sql[end] in '%_'):
        end += 1
    return sql[index:end]


def _quoted(sql, index, quote, kind):
    end = index + 1
    length = len(sql)
    while end < length:
        if sql[end] == '\\':
            nxt = sql[end + 1] if end + 1 < length else ''
            _reject(sql, '\\' + nxt, 'backslash escape')
        if sql[end] == quote:
            if end + 1 < length and sql[end + 1] == quote:
                end += 2
                continue
            return sql[index:end + 1], end + 1
        end += 1
    _reject(sql, sql[index:], 'unclosed %s' % kind)


def _is_operator_char(char):
    if char.isalnum() or char == '_' or char.isspace():
        return False
    return char not in '\'"`$%?(),.'


def _operator_run(sql, index):
    end = index + 1
    length = len(sql)
    while end < length and _is_operator_char(sql[end]):
        if sql.startswith(('--', '/*'), end):
            break
        end += 1
    return sql[index:end]


def _operator(sql, index):
    for operator in _OPERATORS:
        if not sql.startswith(operator, index):
            continue
        end = index + len(operator)
        if end < len(sql) and _is_operator_char(sql[end]):
            _reject(sql, _operator_run(sql, index), 'operator')
        return operator, end
    _reject(sql, _operator_run(sql, index), 'operator')


def _number(sql, index):
    end = index + 1
    length = len(sql)
    while end < length and sql[end].isdigit():
        end += 1
    if (
        end < length and sql[end] == '.'
        and end + 1 < length and sql[end + 1].isdigit()
    ):
        end += 2
        while end < length and sql[end].isdigit():
            end += 1
    if end < length and sql[end] in 'eE':
        exponent = end + 1
        if exponent < length and sql[exponent] in '+-':
            exponent += 1
        if exponent >= length or not sql[exponent].isdigit():
            _reject(sql, sql[index:exponent], 'number')
        end = exponent + 1
        while end < length and sql[end].isdigit():
            end += 1
    return sql[index:end], end


def _bare_upper(text):
    """Uppercase an unquoted keyword. Operators and quotes are not words."""
    if not text or not (text[0].isalpha() or text[0] == '_'):
        return None
    return text.upper()


def _group_opens_exists(tokens, index):
    """True when this ``(`` group's first word is ``EXISTS`` or ``NOT EXISTS``."""
    rest = tokens[index + 1:]
    cursor = 0
    if cursor < len(rest) and _bare_upper(rest[cursor][0]) == 'NOT':
        cursor += 1
    return (
        cursor < len(rest) and _bare_upper(rest[cursor][0]) == 'EXISTS'
    )


def _exists_operand(tokens, index):
    """Return ``(count, parenthesized)`` when ``AND``/``OR`` owns an EXISTS.

    ``count`` is how many following tokens stay on the connective's line:
    an optional ``NOT``, an optional opening parenthesis, ``EXISTS``, and
    its parenthesis. ``parenthesized`` is true when that opening
    parenthesis is present (``AND ( EXISTS (``). ``(0, False)`` means the
    operand is not an EXISTS form.
    """
    rest = tokens[index + 1:]
    cursor = 0
    parenthesized = False
    if cursor < len(rest) and _bare_upper(rest[cursor][0]) == 'NOT':
        cursor += 1
    if cursor < len(rest) and rest[cursor][0] == '(':
        parenthesized = True
        cursor += 1
        if cursor < len(rest) and _bare_upper(rest[cursor][0]) == 'NOT':
            cursor += 1
    if (
        cursor < len(rest)
        and _bare_upper(rest[cursor][0]) == 'EXISTS'
        and cursor + 1 < len(rest)
        and rest[cursor + 1][0] == '('
    ):
        return cursor + 2, parenthesized
    return 0, False


def _wants_break(bare, prev_bare, next_bare, line_open):
    """Return ``(break, extra_indent)`` for one bare word."""
    if not line_open or bare is None:
        return False, 0
    if bare == 'JOIN' and prev_bare in _JOIN_MODIFIERS:
        return False, 0
    if bare == 'OUTER' and prev_bare in ('LEFT', 'RIGHT', 'FULL'):
        return False, 0
    if bare == 'ALL' and prev_bare == 'UNION':
        return False, 0
    if bare == 'BY' and prev_bare in ('ORDER', 'GROUP'):
        return False, 0
    if bare == 'EXISTS' and prev_bare == 'NOT':
        return False, 0
    if bare in ('AND', 'OR'):
        return True, 2
    if bare in ('LEFT', 'RIGHT', 'FULL') and next_bare in ('OUTER', 'JOIN'):
        return True, 0
    if bare == 'JOIN' or bare in _CLAUSE_WORDS:
        return True, 0
    return False, 0


def _emit(tokens):
    lines = []
    parts = []
    depth = 0
    stack = [False]
    prev_bare = None
    # Depths of the ``(`` tokens in ``AND ( EXISTS (`` / ``OR ( EXISTS (``.
    # Their closing parens share one line when they are adjacent.
    join_close = set()
    # Depths whose first word is EXISTS, so a sibling OR EXISTS lines up
    # with that EXISTS instead of taking the comparison indent.
    exists_group = set()
    skip = 0
    stick = 0

    def line_open():
        return any(not char.isspace() for char in ''.join(parts))

    def newline(extra):
        nonlocal parts
        lines.append(''.join(parts).rstrip())
        stack[depth] = True
        parts = [' ' * (depth * 2 + extra)]

    def emit(text, spaced):
        if spaced and line_open():
            parts.append(' ')
        parts.append(text)

    for index, (text, spaced) in enumerate(tokens):
        if index < skip:
            continue
        if stick:
            if text == '(':
                emit('(', True)
                depth += 1
                stack.append(False)
                join_close.add(depth)
                if _group_opens_exists(tokens, index):
                    exists_group.add(depth)
                prev_bare = None
                stick -= 1
                continue
            if _bare_upper(text) in ('EXISTS', 'NOT'):
                emit(text, True)
                prev_bare = _bare_upper(text)
                stick -= 1
                continue
            stick = 0
        if text == '(':
            if prev_bare == 'EXISTS':
                spaced = True
            emit('(', spaced)
            depth += 1
            stack.append(False)
            if _group_opens_exists(tokens, index):
                exists_group.add(depth)
            prev_bare = None
            continue
        if text == ')':
            if (
                depth in join_close
                and stack[depth]
                and index + 1 < len(tokens)
                and tokens[index + 1][0] == ')'
            ):
                run = 1
                while (
                    index + run < len(tokens)
                    and tokens[index + run][0] == ')'
                    and depth - run >= 0
                ):
                    run += 1
                # Keep the indent of the first close so the group that
                # opened with AND/OR stays put. Later closes share the line.
                close_indent = (depth - 1) * 2
                if line_open():
                    lines.append(''.join(parts).rstrip())
                for _step in range(run):
                    join_close.discard(depth)
                    exists_group.discard(depth)
                    stack.pop()
                    depth -= 1
                stack[depth] = True
                parts = [' ' * close_indent]
                emit(')', False)
                for _step in range(run - 1):
                    parts.append(' ')
                    parts.append(')')
                prev_bare = None
                skip = index + run
                continue
            if depth == 0:
                emit(')', spaced)
            else:
                join_close.discard(depth)
                exists_group.discard(depth)
                inner = stack.pop()
                depth -= 1
                if inner:
                    if line_open():
                        lines.append(''.join(parts).rstrip())
                        stack[depth] = True
                    parts = [' ' * (depth * 2)]
                    emit(')', False)
                else:
                    emit(')', spaced)
            prev_bare = None
            continue
        bare = _bare_upper(text)
        next_bare = None
        if index + 1 < len(tokens):
            next_bare = _bare_upper(tokens[index + 1][0])
        should, extra = _wants_break(bare, prev_bare, next_bare, line_open())
        if bare in ('AND', 'OR') and line_open():
            count, parenthesized = _exists_operand(tokens, index)
            if count:
                # ``AND ( EXISTS (`` keeps the comparison indent. A bare
                # ``EXISTS (`` / ``NOT EXISTS (`` operand, and any sibling
                # already inside that group, uses the group's own indent
                # so the EXISTS body stays nested under the connective.
                if (
                    not parenthesized
                    or depth in join_close
                    or depth in exists_group
                ):
                    extra = 0
                stick = count
        elif (
            bare == 'NOT' and next_bare == 'EXISTS'
            and depth in exists_group and not stack[depth]
        ):
            # ``WHERE (NOT EXISTS (`` opens the group. Put NOT EXISTS on
            # the group's line so a sibling OR EXISTS can share it.
            should = True
        if should:
            newline(extra)
            spaced = False
        emit(text, spaced)
        prev_bare = bare
    if line_open():
        lines.append(''.join(parts).rstrip())
    return '\n'.join(lines)
