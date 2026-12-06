import ast


def safe_eval_number(expr: str):
    return ast.literal_eval(expr)