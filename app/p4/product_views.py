from html import escape
import textwrap


def diagram(design):
    """A sequence view uses the decision's actual component IDs and interface labels."""
    components = design["components"]
    width = max(530, 225 * len(components))
    height = 160 + 64 * len(design["edges"])
    pos = {c["id"]: int((i + .5) * width / len(components)) for i, c in enumerate(components)}
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img">',
           '<title>Architecture interactions</title><defs><marker id="arrow" viewBox="0 0 10 10" '
           'refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
           '<path d="M 0 0 L 10 5 L 0 10 z" fill="#24655e"/></marker></defs>',
           '<rect width="100%" height="100%" fill="#fafaf6"/><g font-family="Arial,sans-serif" text-anchor="middle">']
    for c in components:
        x = pos[c["id"]]
        svg += [f'<line x1="{x}" y1="90" x2="{x}" y2="{height-20}" stroke="#919b9b" stroke-dasharray="4 5"/>',
                f'<rect x="{x-105}" y="18" width="210" height="74" rx="6" fill="#e4eee9" stroke="#7a9c90"/>']
        for line, label in enumerate(textwrap.wrap(c["name"], 25)[:3]):
            svg.append(f'<text x="{x}" y="{42+line*17}" font-size="14" fill="#132b23">{escape(label)}</text>')
    for i, edge in enumerate(design["edges"]):
        a, b = pos[edge["from"]], pos[edge["to"]]
        y = 145 + i * 64
        d = f"M {a} {y} H {b}" if a != b else f"M {a} {y-10} h 38 v 20 h -38"
        svg.append(f'<path d="{d}" fill="none" stroke="#24655e" stroke-width="2" marker-end="url(#arrow)"/>')
        for j, label in enumerate(textwrap.wrap(edge["label"], max(24, abs(a-b)//7))[:2]):
            svg.append(f'<text x="{(a+b)//2}" y="{y-23+j*16}" font-size="13" fill="#163c35">{escape(label)}</text>')
    return "\n".join(svg + ["</g></svg>"])
