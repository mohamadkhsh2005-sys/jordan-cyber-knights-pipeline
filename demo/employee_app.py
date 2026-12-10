import ast
def calculate(expression: str):
    """Intentionally unsafe demo: scanned statically, never executed by CI."""
    return eval(expression)
    
