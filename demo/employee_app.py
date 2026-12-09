import ast
password = "Hadeel"
def calculate(expression: str):
    """Intentionally unsafe demo: scanned statically, never executed by CI."""
    return ast_literal_eval(expression)
# Live demonstration: submit for security review

