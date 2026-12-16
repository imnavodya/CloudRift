"""
Directed graph for modeling IAM privilege escalation paths.

Nodes are principals (users, roles, groups) or privilege targets.
Edges represent escalation techniques that connect them.
"""

from collections import defaultdict, deque


class EscalationGraph:

    def __init__(self):
        self.nodes = {}
        self.edges = defaultdict(list)
        self.reverse_edges = defaultdict(list)

    def add_node(self, node_id, **attrs):
        self.nodes[node_id] = attrs

    def add_edge(self, source, target, technique, **attrs):
        edge = {
            "source": source,
            "target": target,
            "technique": technique,
            **attrs,
        }
        self.edges[source].append(edge)
        self.reverse_edges[target].append(edge)

    def find_paths_to(self, target_id, max_depth=5):
        """BFS to find all paths from any node to a target (e.g., admin)."""
        paths = []
        queue = deque()
        queue.append((target_id, []))

        visited = set()

        while queue:
            current, path = queue.popleft()

            if len(path) > max_depth:
                continue

            for edge in self.reverse_edges.get(current, []):
                source = edge["source"]
                if source in visited:
                    continue
                visited.add(source)

                new_path = [edge] + path
                paths.append({
                    "source": source,
                    "target": target_id,
                    "chain": new_path,
                    "depth": len(new_path),
                })
                queue.append((source, new_path))

        return paths

    def find_paths_from(self, source_id, max_depth=5):
        """BFS to find all escalation paths from a specific principal."""
        paths = []
        queue = deque()
        queue.append((source_id, []))

        visited = set()

        while queue:
            current, path = queue.popleft()

            if len(path) > max_depth:
                continue

            for edge in self.edges.get(current, []):
                target = edge["target"]
                if target in visited:
                    continue
                visited.add(target)

                new_path = path + [edge]
                target_node = self.nodes.get(target, {})

                paths.append({
                    "source": source_id,
                    "target": target,
                    "chain": new_path,
                    "depth": len(new_path),
                    "reaches_admin": target_node.get("is_admin", False),
                })

                queue.append((target, new_path))

        return paths

    def get_admin_nodes(self):
        """Get all nodes marked as admin/high-privilege."""
        return [nid for nid, attrs in self.nodes.items() if attrs.get("is_admin")]

    def get_node(self, node_id):
        return self.nodes.get(node_id, {})

    def to_dot(self):
        """Export graph in DOT format for Graphviz visualization."""
        lines = ["digraph CloudRift {"]
        lines.append('  rankdir=LR;')
        lines.append('  node [shape=box, style=filled];')

        severity_colors = {
            "CRITICAL": "#ff4444",
            "HIGH": "#ff8800",
            "MEDIUM": "#ffcc00",
            "LOW": "#88cc88",
        }

        for node_id, attrs in self.nodes.items():
            label = attrs.get("label", node_id)
            color = "#dddddd"
            if attrs.get("is_admin"):
                color = "#ff4444"
            elif attrs.get("type") == "user":
                color = "#4488ff"
            elif attrs.get("type") == "role":
                color = "#44cc44"
            safe_label = label.replace('"', '\\"')
            lines.append(f'  "{node_id}" [label="{safe_label}", fillcolor="{color}"];')

        for source, edge_list in self.edges.items():
            for edge in edge_list:
                target = edge["target"]
                technique = edge["technique"]
                severity = edge.get("severity", "LOW")
                color = severity_colors.get(severity, "#888888")
                safe_tech = technique.replace('"', '\\"')
                lines.append(
                    f'  "{source}" -> "{target}" '
                    f'[label="{safe_tech}", color="{color}", '
                    f'fontcolor="{color}"];'
                )

        lines.append("}")
        return "\n".join(lines)

    def stats(self):
        edge_count = sum(len(v) for v in self.edges.values())
        return {
            "nodes": len(self.nodes),
            "edges": edge_count,
            "admin_nodes": len(self.get_admin_nodes()),
        }
