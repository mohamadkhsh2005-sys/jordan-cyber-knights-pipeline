import ast


def calculate(expression: str):
    """Demo parser accepts Python literals without executing source code."""
    return ast.literal_eval(expression)
#winter
