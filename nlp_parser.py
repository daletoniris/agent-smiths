def parse_mission(mission_text):
    """Parses a natural language mission in English or Spanish."""
    tokens = mission_text.lower().split()

    # Mission: run_tool / ejecutar herramienta
    if "run_tool" in tokens or ("ejecutar" in tokens and "herramienta" in tokens):
        try:
            if "run_tool" in tokens:
                idx = tokens.index("run_tool")
            else:
                idx = tokens.index("herramienta")
            tool_name = tokens[idx + 1]
            args = tokens[idx + 2:]
            return tool_name, args
        except (ValueError, IndexError):
            return None, None

    # Mission: analyze phishing / analizar phishing
    if ("analizar" in tokens or "analyze" in tokens) and "phishing" in tokens:
        try:
            file_name = None
            if "en" in tokens:
                idx = tokens.index("en")
                file_name = tokens[idx + 1].strip('\'"')
            elif "in" in tokens:
                idx = tokens.index("in")
                file_name = tokens[idx + 1].strip('\'"')
            else:
                for token in tokens:
                    if token.endswith(".txt"):
                        file_name = token.strip('\'"')
                        break
            
            if file_name:
                return "analyze_phishing", [file_name]

        except (ValueError, IndexError):
            return None, None

    # Mission: scan ports / escanear puertos / escaneo
    if any(keyword in tokens for keyword in ["scan", "escanear", "escaneo", "recon"]):
        target = "localhost"
        for token in tokens:
            if '.' in token and all(c.isdigit() or c == '.' for c in token):
                target = token
                break
            elif token == "localhost":
                target = token
                break
        return "nmap", [target]

    return None, None