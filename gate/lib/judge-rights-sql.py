"""Judge a kerberos_admin_rights history claim.

psql -At prints an INSERT command tag before each select result. Those lines
are not rows. MySQL --batch does not print them. Tabs are normalized to pipes.
"""

import sys

def rows(path):
    out = []
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.strip().replace("\t", "|")
        if not line or line.startswith("INSERT "):
            continue
        out.append(line)
    return out

def main():
    lines = rows(sys.argv[1])
    ok = False
    detail = "short"
    if lines and lines[0] == "21" and lines[-1] == "v21":
        body = lines[1:-1]
        if len(body) == 20 and body[0].startswith("21|") and body[-1].startswith("2|"):
            ok = True
            detail = "newest 21, 20 shown, bottom 2, text v21"
        else:
            detail = "body %s" % (body[:2] + body[-2:])
    else:
        detail = "ends %s" % lines[:3]
    print(detail)
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
