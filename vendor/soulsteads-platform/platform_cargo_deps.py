"""Pure linked dependency traversal from reviewed Cargo metadata.

Caller must obtain locked, target-filtered Cargo metadata for the intended
application and keep native build invocation, source/notice/license/provenance
qualification separate. This unchanged shared traversal is not a metadata
validator or complete package/license audit; it reads no file or process.
"""

def linked_dependencies(metadata):
    graph = metadata["resolve"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    root = graph["root"]
    if root not in nodes:
        raise ValueError("Use the application manifest with a single root package.")
    pending = [root]
    included = set()
    while pending:
        current = pending.pop()
        if current in included:
            continue
        included.add(current)
        pending.extend(
            item["pkg"] for item in nodes[current]["deps"]
            if any(kind["kind"] != "dev" for kind in item["dep_kinds"])
        )
    return included - {root}
