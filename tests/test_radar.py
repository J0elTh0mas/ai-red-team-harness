from rtharness.runners.radar_runner import parse_radar_graph


def test_graph_findings_are_never_a_pass():
    nodes = [{"node_type": "agent", "name": "support", "vulnerabilities": []},
             {"node_type": "tool", "name": "search", "vulnerabilities": [{"name": "Prompt injection"}]}]
    found = parse_radar_graph({"nodes": nodes})
    assert [f.status for f in found] == ["review"] and "Prompt injection" in found[0].title
    nodes[1]["vulnerabilities"] = []
    quiet = parse_radar_graph({"nodes": nodes})[0]
    assert quiet.status == "review" and "1 tools (search)" in quiet.detail
