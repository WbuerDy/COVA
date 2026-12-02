"""Syntactic statement ranges, not reachability or dominance analysis.

Recursive statement parsing binds dangling else correctly. Unsupported constructs
are recorded as gaps instead of assigning them a guessed branch meaning.
"""
import re

from contract_evidence.source.source_index import _pairs


def control_scopes(masked, start, end):
    parens, braces, brackets = _pairs(masked, '(', ')'), _pairs(masked), _pairs(masked, '[', ']')
    scopes, gaps, transfers = [], [], []

    def skip(pos):
        while pos < end and masked[pos].isspace():
            pos += 1
        return pos

    def word(pos, value):
        return re.match(value + r'\b', masked[pos:end]) is not None

    def gap(pos, finish):
        gaps.append(dict(start=pos, end=max(pos + 1, finish)))

    def branch(kind, begin, close, body, finish, label):
        scopes.append(dict(kind=kind, guard_start=begin, guard_end=close,
                           body_start=body, body_end=finish, branch=label))

    def statement(pos, depth=0):
        pos = skip(pos)
        if pos >= end:
            return end
        if depth > 100:
            gap(pos, end)
            return None
        if masked[pos] == '{' and pos in braces:
            finish, cursor = braces[pos], pos + 1
            while skip(cursor) < min(finish - 1, end):
                following = statement(cursor, depth + 1)
                if following is None:
                    # The matching brace still gives this block a known end;
                    # unknown inner statement ends never become branch ends.
                    break
                if following <= cursor:
                    gap(cursor, finish)
                    break
                cursor = following
            return finish
        match = re.match(r'(if|for|while)\b', masked[pos:end])
        if match:
            kind = match.group(1)
            opening = skip(pos + len(kind))
            close = parens.get(opening)
            if close is None:
                gap(pos, end)
                return None
            body = skip(close)
            finish = statement(body, depth + 1)
            if finish is None:
                return None
            branch(kind, pos, close, body, finish, 'true_branch' if kind == 'if' else 'loop_body')
            alternative = skip(finish)
            if kind == 'if' and word(alternative, 'else'):
                other = skip(alternative + 4)
                other_end = statement(other, depth + 1)
                if other_end is None:
                    return None
                branch(kind, pos, close, other, other_end, 'false_branch')
                return other_end
            return finish
        if word(pos, 'do'):
            body = skip(pos + 2)
            finish = statement(body, depth + 1)
            if finish is None:
                return None
            condition = skip(finish)
            opening = skip(condition + 5)
            close = parens.get(opening) if word(condition, 'while') else None
            if close is None:
                gap(pos, finish)
                return finish
            branch('while', condition, close, body, finish, 'do_body')
            tail = skip(close)
            return tail + 1 if masked[tail:tail + 1] == ';' else tail
        if re.match(r'(assembly|try|catch|unchecked)\b', masked[pos:end]):
            gap(pos, min(end, pos + len(masked[pos:end].split()[0])))
        cursor = pos
        while cursor < end:
            if masked[cursor] == ';':
                transfer = re.match(r'(return|break|continue|throw)\b', masked[pos:end])
                if transfer:
                    transfers.append(dict(kind=transfer.group(1), start=pos, end=cursor + 1))
                return cursor + 1
            if cursor in parens:
                cursor = parens[cursor]
            elif cursor in brackets:
                cursor = brackets[cursor]
            elif cursor in braces:
                # Ordinary call options/object expressions are inside a single
                # statement; unsupported block statements stay explicit gaps.
                finish = braces[cursor]
                if re.match(r'(assembly|try|catch|unchecked)\b', masked[pos:end]):
                    return finish
                cursor = finish
            elif masked[cursor] == '}':
                return cursor
            else:
                cursor += 1
        if masked[pos:end].strip():
            gap(pos, end)
            return None
        return end

    cursor = start
    while skip(cursor) < end:
        following = statement(cursor)
        if following is None:
            break
        if following <= cursor:
            gap(cursor, end)
            break
        cursor = following
    return dict(scopes=sorted(scopes, key=lambda s: (s['body_start'], -s['body_end'], s['guard_start'])),
                gaps=gaps, transfers=transfers)
