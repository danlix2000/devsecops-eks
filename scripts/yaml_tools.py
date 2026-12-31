"""Parse CI and GitOps YAML without implicit conversions or ambiguous keys."""
import yaml


def parse(text):
    for event in yaml.parse(text, Loader=yaml.BaseLoader):
        if getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise ValueError("YAML anchors, aliases and explicit tags are unsupported")
    root = yaml.compose(text, Loader=yaml.BaseLoader)

    def visit(node):
        if isinstance(node, yaml.MappingNode):
            result = {}
            for key, value in node.value:
                if not isinstance(key, yaml.ScalarNode) or key.value in result or key.value == "<<":
                    raise ValueError(f"Invalid or duplicate key at line {key.start_mark.line + 1}")
                result[key.value] = visit(value)
            return result
        if isinstance(node, yaml.SequenceNode):
            return [visit(item) for item in node.value]
        return node

    if not isinstance(root, yaml.MappingNode):
        raise ValueError("Expected a YAML mapping")
    return visit(root)


def replace_scalars(text, changes):
    """Edit by parser offsets, preserving unrelated formatting and comments."""
    for node, value in sorted(changes, key=lambda pair: pair[0].start_mark.index, reverse=True):
        if node.style not in (None, "'", '"'):
            raise ValueError("Use plain or quoted single-line values")
        quote = node.style or ""
        text = text[:node.start_mark.index] + quote + value + quote + text[node.end_mark.index:]
    return text
