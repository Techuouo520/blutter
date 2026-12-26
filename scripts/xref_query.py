#!/usr/bin/env python3
import argparse
import json
import os
import sys


def load_json(path: str):
    if not os.path.isfile(path):
        sys.exit(f"File not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def query_strings(out_dir: str, pattern: str, exact: bool, limit: int):
    data = load_json(os.path.join(out_dir, "xref_strings.json"))
    needle = pattern if exact else pattern.lower()
    hits = []
    for text, entry in data.items():
        matched = (text == needle) if exact else (needle in text.lower())
        if matched:
            hits.append((text, entry))
    return hits[:limit]


def query_functions(calls: dict, pattern: str, exact: bool):
    needle = pattern if exact else pattern.lower()
    matches = []
    for addr, node in calls.items():
        name = node.get("name", "")
        if exact:
            ok = (addr == needle or name == needle)
        else:
            ok = (needle in addr.lower() or needle in name.lower())
        if ok:
            matches.append((addr, node))
    return matches


def trace_callers(calls: dict, start_addr: str, max_depth: int, limit_per_node: int = 20):
    lines = []

    def dfs(addr: str, depth: int, visited: set):
        node = calls.get(addr)
        if not node or depth >= max_depth:
            return
        callers = node.get("callers", [])
        seen_peers = set()
        shown = 0
        for edge in callers:
            peer = edge["addr"]
            kind = edge.get("kind", "call")
            key = (peer, kind)
            if key in seen_peers:
                continue
            seen_peers.add(key)
            indent = "  " * (depth + 1)
            tag = "[closure]" if kind == "closure" else "[call]"
            peer_file = calls.get(peer, {}).get("file", "")
            loc = f" ({peer_file})" if peer_file else ""
            lines.append(f"{indent}<- {tag} {edge['name']} @ {peer} (insn {edge['insn']}){loc}")
            if peer not in visited:
                visited.add(peer)
                dfs(peer, depth + 1, visited)
                visited.remove(peer)
            shown += 1
            if shown >= limit_per_node:
                remaining = len(callers) - shown
                if remaining > 0:
                    lines.append(f"{indent}... ({remaining} more)")
                break

    root = calls.get(start_addr)
    if not root:
        return lines
    loc = f" ({root.get('file', '')})" if root.get("file") else ""
    lines.append(f"{root.get('name', start_addr)} @ {start_addr}{loc}")
    dfs(start_addr, 0, {start_addr})
    return lines


def format_frida_hook(addr: str, name: str, file_path: str = "", arg_count: int = 3) -> str:
    safe_name = name.replace("\\", "\\\\").replace("'", "\\'")
    header = f"// {name} @ {addr}" + (f" ({file_path})" if file_path else "")
    return "\n".join([
        header,
        f"Interceptor.attach(libapp.add({addr}), {{",
        "    onEnter: function () {",
        "        init(this.context);",
        f"        console.log('[+] {safe_name} @ {addr}');",
        f"        for (let i = 0; i < {max(0, arg_count)}; i++) {{",
        "            try {",
        "                const [tptr, cls, val] = getTaggedObjectValue(getArg(this.context, i));",
        "                console.log(`  arg[${i}] ${cls.name}@${tptr.toString().slice(2)} =`, JSON.stringify(val));",
        "            } catch (e) {}",
        "        }",
        "    },",
        "    onLeave: function () {",
        "        try {",
        "            const [tptr, cls, val] = getTaggedObjectValue(this.context.x0);",
        f"            console.log(`[-] {safe_name} => ${{cls.name}}@${{tptr.toString().slice(2)}} =`, JSON.stringify(val));",
        "        } catch (e) {}",
        "    }",
        "});",
    ])


def main(argv=None):
    default_dir = os.path.dirname(os.path.realpath(__file__))
    parser = argparse.ArgumentParser(description="Query Blutter xref_strings.json and xref_calls.json")
    parser.add_argument("out_dir", nargs="?", default=default_dir, help="Blutter output directory (default: directory of this script)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--str", dest="string_query", help="Search string references (substring, case-insensitive)")
    group.add_argument("--func", dest="func_query", help="Show callers and callees for matching functions")
    group.add_argument("--callers", dest="callers_query", help="Trace caller chain upward for matching functions")
    group.add_argument("--frida", dest="frida_query", help="Generate ready-to-paste Frida hook snippets for matching functions")
    parser.add_argument("--exact", action="store_true", help="Require exact match")
    parser.add_argument("--depth", type=int, default=3, help="Max recursion depth for --callers (default: 3)")
    parser.add_argument("--args", type=int, default=3, help="Number of Dart args to inspect for --frida (default: 3)")
    parser.add_argument("--limit", type=int, default=20, help="Max matching entries to display (default: 20)")
    args = parser.parse_args(argv)

    if args.string_query is not None:
        hits = query_strings(args.out_dir, args.string_query, args.exact, args.limit)
        if not hits:
            print("No matching strings.")
            return 0
        for text, entry in hits:
            print(f"{json.dumps(text, ensure_ascii=False)} (total={entry['total']})")
            for ref in entry["refs"][:args.limit]:
                print(f"  {ref['func']} @ {ref['addr']}  [{ref['file']} insn={ref['insn']}]")
        return 0

    calls = load_json(os.path.join(args.out_dir, "xref_calls.json"))
    query = args.func_query if args.func_query is not None else (args.callers_query if args.callers_query is not None else args.frida_query)
    matches = query_functions(calls, query, args.exact)[:args.limit]
    if not matches:
        print("No matching functions.")
        return 0

    if args.frida_query is not None:
        for i, (addr, node) in enumerate(matches):
            if i > 0:
                print()
            print(format_frida_hook(addr, node.get("name", addr), node.get("file", ""), args.args))
        return 0

    if args.func_query is not None:
        for addr, node in matches:
            print(f"{node['name']} @ {addr} ({node.get('file', '')})")
            print(f"  callers ({len(node['callers'])}):")
            for e in node["callers"][:args.limit]:
                print(f"    <- [{e['kind']}] {e['name']} @ {e['addr']} (insn {e['insn']})")
            print(f"  callees ({len(node['callees'])}):")
            for e in node["callees"][:args.limit]:
                print(f"    -> [{e['kind']}] {e['name']} @ {e['addr']} (insn {e['insn']})")
        return 0

    for addr, _ in matches:
        for line in trace_callers(calls, addr, args.depth, args.limit):
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
