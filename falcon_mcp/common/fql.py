"""Shared FQL (Falcon Query Language) syntax constants and filter scoping.

Provides a base operators section for interpolation into per-module FQL documentation,
a compact suffix for dynamic mode filter hints, and a helper that combines a tool's own
filter with the caller's.
"""

FQL_BASE_OPERATORS = """=== BASIC SYNTAX ===
property_name:[operator]'value'

=== AVAILABLE OPERATORS ===
• No operator = equals (default)
• ! = not equal to
• > = greater than
• >= = greater than or equal
• < = less than
• <= = less than or equal
• ~ = text match (ignores case, spaces, punctuation)
• * = wildcard matching (not supported on all fields — see endpoint-specific notes below)

=== DATA TYPES & SYNTAX ===
• Strings: 'value' or ['exact_value'] for exact match
• Dates: 'YYYY-MM-DDTHH:MM:SSZ' (UTC format) or relative: 'now-7d', 'now-24h' (lowercase, single-quoted)
• Booleans: true or false (no quotes)
• Numbers: 123 (no quotes)
• Wildcards: 'partial*' or '*partial' or '*partial*'

=== COMBINING CONDITIONS ===
• + = AND condition (e.g., platform_name:'Windows'+status:'normal')
• , = OR condition (e.g., severity_name:'Critical',severity_name:'High')
• ( ) = Group expressions

IMPORTANT: Use + for AND and , for OR — do NOT use the words AND/OR.
Values must be single-quoted. Relative dates must be lowercase ('now-7d' not 'NOW-7d')."""

def scope_fql_filter(scope: str, caller_filter: str | None) -> str:
    """AND a tool's own FQL scope with the caller's filter, keeping the caller inside it.

    In FQL ``+`` binds tighter than ``,``, so ``scope+a,b`` means ``(scope AND a) OR b``.
    The caller's filter is parenthesized so an OR in it can't widen the result.

    Args:
        scope: The filter the tool always applies
        caller_filter: The caller's FQL, if any

    Returns:
        The combined filter, or the scope alone when the caller gave no filter

    Raises:
        ValueError: If the caller's filter has an unclosed quote or unmatched
            parentheses, either of which could end the added group early.
    """
    if not caller_filter:
        return scope
    if not _is_self_contained(caller_filter):
        raise ValueError(
            "Invalid FQL filter: it has an unclosed quote or unmatched parentheses."
        )
    return f"{scope}+({caller_filter})"


def _is_self_contained(fql: str) -> bool:
    """Whether every quote is closed and every parenthesis outside quotes is matched.

    Counting isn't enough: ``a),b+(c`` has one of each but closes a group it didn't open.
    """
    depth = 0
    in_quotes = False
    chars = iter(fql)
    for char in chars:
        if in_quotes:
            if char == "\\":
                next(chars, None)  # An escaped character can't close the quote
            elif char == "'":
                in_quotes = False
        elif char == "'":
            in_quotes = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_quotes


FQL_FILTER_HINT_SUFFIX = (
    "FQL uses + for AND and , for OR (not the words AND/OR). "
    "Values must be single-quoted."
)
