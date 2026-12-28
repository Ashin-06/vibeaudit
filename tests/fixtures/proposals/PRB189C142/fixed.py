import ast


def tool(model_output):
    return ast.literal_eval(model_output)
