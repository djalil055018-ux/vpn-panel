"""Add authenticated client-IP headers to one explicitly selected local proxy."""
import re

MARKER = "# PAUK authenticated commerce proxy v1"


def patch(source, kind, secret, port=8088):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", secret) or not 1 <= port <= 65535:
        raise ValueError("Invalid private proxy credential or backend port")
    if MARKER in source or re.search(r"(?i)(?:header_up|proxy_set_header)\s+[+-]?X-Pauk-(?:Proxy-Secret|Client-IP)",source):
        raise ValueError("Proxy headers already exist; preserve their configured credential")
    lines = source.splitlines(keepends=True)
    newline = "\r\n" if "\r\n" in source else "\n"
    if kind == "caddy":
        pattern = re.compile(r"^(\s*)reverse_proxy\s+(?:127\.0\.0\.1|localhost):"+str(port)+r"\s*(\{)?\s*$")
    elif kind == "nginx":
        pattern = re.compile(r"^(\s*)proxy_pass\s+http://127\.0\.0\.1:"+str(port)+r"(?:/[^;\s]*)?;\s*$")
    else:
        raise ValueError("Supported proxy types are caddy and nginx")
    matches = [(i, pattern.fullmatch(line.rstrip("\r\n"))) for i,line in enumerate(lines)]
    matches = [(i,m) for i,m in matches if m]
    if len(matches) != 1:
        raise ValueError("Expected exactly one unambiguous local commerce proxy route")
    index, match = matches[0]
    indent = match.group(1)
    if kind == "nginx":
        injected = [indent+MARKER+newline,
                    indent+f'proxy_set_header X-Pauk-Proxy-Secret "{secret}";'+newline,
                    indent+'proxy_set_header X-Pauk-Client-IP $remote_addr;'+newline]
        lines[index:index] = injected
    else:
        content = [indent+"    "+MARKER+newline,
                   indent+f'    header_up X-Pauk-Proxy-Secret "{secret}"'+newline,
                   indent+"    header_up X-Pauk-Client-IP {http.request.remote.host}"+newline]
        if match.group(2):
            # Only line-delimited blocks are modified. Placeholders inside
            # directive values are not Caddyfile block delimiters.
            depth, end = 1, None
            for i in range(index+1,len(lines)):
                value=lines[i].strip()
                if value == "}":
                    depth-=1
                    if depth == 0:
                        end=i
                        break
                elif value.endswith("{") and not value.startswith("#"):
                    depth+=1
            if end is None:
                raise ValueError("Could not identify the selected Caddy block")
            lines[end:end] = content
        else:
            opening=lines[index].rstrip("\r\n")+" {"+newline
            lines[index:index+1]=[opening,*content,indent+"}"+newline]
    return "".join(lines)
