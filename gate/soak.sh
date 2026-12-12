#!/usr/bin/env bash
# The long soak at a release candidate (WP-G, I085-34): the lab plan's H1 mix against one realm's server and its
# clients for two to three days, unattended, with a record each hour laid out as H1's hourly record was.
#
#   gate/soak.sh [plan]   the default, DRY: reads every setting and prints what a run would do; sends nothing
#   gate/soak.sh go       detaches itself (setsid nohup) and runs until SOAK_HOURS, a guard, or the stop file
#   gate/soak.sh stop     makes the stop file; the runner writes its last record, stops the load and cleans up
#   gate/soak.sh status   the runner's pid, the newest record, the stop file
#   gate/soak.sh clean    after a runner that died: stops the load and the sampler, deletes the soak's users and group,
#                         and shreds their password files on every machine
#
# The load, each rate a setting; the defaults are H1's mix plus one membership add and one remove every 10 minutes:
#   logins      SOAK_LOGINS_PER_MIN (1) on each client: getent, kinit, one password ssh to 127.0.0.1; with two
#               clients the first cycles PREFIX-kl-001..010 and the second -011..020
#   binds       SOAK_BINDS_PER_S (5) a second in all, spread over SOAK_BIND_CLIENTS (default: the first client):
#               one StartTLS ldapsearch, base scope, the user's own DN; cycling PREFIX-kl-001..029 and -lo-001..010
#   password    every SOAK_PWCHG_MIN (10) minutes the admin sets a new random password for PREFIX-kl-030 through
#               the API; the first client then logs in with it
#   membership  every SOAK_MEMBER_MIN (10) minutes the one added before leaves PREFIX-group and the next lo- user joins
# Each tick is one admin sign-in on the server: the change and the membership share it when both are due, and
# each record adds one more. `plan` prints the sign-ins an hour; the records count the admin's own rows apart.
# The soak makes its own 40 users, as H1 used 40 (kl- with principals, lo- without), and deletes them at the end
# unless SOAK_KEEP_USERS=1. Their passwords are random, made on the server and kept in a root-only file there. They
# reach a client by pipe only, into files of mode 0600 that the client's own helper shreds when it stops.
# None is printed or put on a command line.
#
# Environment (this file names no host, address or path):
#   SOAK_RESULTS        results directory on this host, absent or empty for go (required)
#   SOAK_SSH_KEY, SOAK_KNOWN_HOSTS     ssh key and known-hosts file (required)
#   SOAK_SERVER         user@host of the server (required)
#   SOAK_CLIENTS        user@host of each client, space-separated (required)
#   SOAK_REMOTE_DIR     an absolute folder the run makes on each machine for its helpers and counts (required)
#   SOAK_API            the web address as the server itself reaches it, e.g. http://<addr>:17170 (required)
#   SOAK_ADMIN_FILE     the admin password file on the server (required)
#   SOAK_LDAP_URI       the URI the clients bind to with StartTLS (required)
#   SOAK_CA             the CA file on the clients (required)
#   SOAK_BASE_DN        the directory's base DN (required)
#   SOAK_USER_DN        the users' DN, {user} and {base} filled (required; e.g. uid={user},ou=<ou>,{base})
#   SOAK_DB_FILE        the database file on the server, read for its size by stat only (required)
#   SOAK_UID_BASE       uidnumbers UID_BASE+1..+40 are the users'; all must be free (required)
#   SOAK_GID            the users' gidnumber (required)
#   SOAK_USER_OU        the users' ou attribute (optional)
#   SOAK_KL_GROUPS, SOAK_LO_GROUPS     groups the kl- and lo- users join, space-separated (optional)
#   SOAK_ADMIN_USER     the admin's name (default admin)
#   SOAK_PW_FILE        the soak's password file on the server (default REMOTE_DIR/passwords; root, 0600)
#   SOAK_CONTAINER, SOAK_UNIT, SOAK_PORTS    the server's container, unit, and the ports whose established
#                       connections are counted inside the container (default lldap, lldap, "3890 6360 88")
#   SOAK_PREFIX (soak), SOAK_HOURS (60), SOAK_RECORD_MIN (60), SOAK_SAMPLE_S (5), the rates above
#   SOAK_STOP_ZRAM_GROW_KB (2097152), SOAK_STOP_AVAIL_KB (6291456)   guards on this host, checked each minute
#                       with the server's health. Zram is zramctl's compressed TOTAL, re-based at the start
#                       of the run; MemAvailable under the line stays the main guard. 0 turns a guard off
#   SOAK_SSH            the ssh command (default ssh)
# A short trial, with a shorter SOAK_HOURS and SOAK_RECORD_MIN, runs only on D's order with O's word.
set -uo pipefail

MODE="${1:-plan}"
SELF="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
PREFIX="${SOAK_PREFIX:-soak}"
RDIR="${SOAK_REMOTE_DIR:-}"
PWFILE="${SOAK_PW_FILE:-$RDIR/passwords}"
ADMIN_USER="${SOAK_ADMIN_USER:-admin}"
CONTAINER="${SOAK_CONTAINER:-lldap}"
UNIT="${SOAK_UNIT:-lldap}"
PORTS="${SOAK_PORTS:-3890 6360 88}"
HOURS="${SOAK_HOURS:-60}"
RECORD_MIN="${SOAK_RECORD_MIN:-60}"
SAMPLE_S="${SOAK_SAMPLE_S:-5}"
LOGINS_PER_MIN="${SOAK_LOGINS_PER_MIN:-1}"
BINDS_PER_S="${SOAK_BINDS_PER_S:-5}"
PWCHG_MIN="${SOAK_PWCHG_MIN:-10}"
MEMBER_MIN="${SOAK_MEMBER_MIN:-10}"
STOP_ZRAM="${SOAK_STOP_ZRAM_GROW_KB:-2097152}"
STOP_AVAIL="${SOAK_STOP_AVAIL_KB:-6291456}"
SSH_CMD="${SOAK_SSH:-ssh}"
read -r -a CLIENTS <<< "${SOAK_CLIENTS:-}"
read -r -a BIND_CLIENTS <<< "${SOAK_BIND_CLIENTS:-${CLIENTS[0]:-}}"
CHANGE_USER="$PREFIX-kl-030"
GROUP="$PREFIX-group"
ZRAM0=0
USERS_END=''

say() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
die() { say "REFUSED: $*"; exit 2; }

settings() {  # every required setting present, every rate a number, the folder a plain absolute path
    local v b bad=0
    for v in SOAK_RESULTS SOAK_SSH_KEY SOAK_KNOWN_HOSTS SOAK_SERVER SOAK_CLIENTS SOAK_REMOTE_DIR SOAK_API SOAK_ADMIN_FILE \
             SOAK_LDAP_URI SOAK_CA SOAK_BASE_DN SOAK_USER_DN SOAK_DB_FILE SOAK_UID_BASE SOAK_GID; do
        [ -n "${!v:-}" ] || { say "missing setting: $v"; bad=1; }
    done
    for v in HOURS RECORD_MIN SAMPLE_S LOGINS_PER_MIN BINDS_PER_S PWCHG_MIN MEMBER_MIN STOP_ZRAM STOP_AVAIL; do
        [[ ${!v} =~ ^[0-9]+([.][0-9]+)?$ ]] || { say "not a number: $v=${!v}"; bad=1; }
    done
    for v in HOURS RECORD_MIN SAMPLE_S; do
        awk -v x="${!v}" 'BEGIN{exit !(x + 0 > 0)}' || { say "$v must be above 0"; bad=1; }
    done
    [[ ${SOAK_UID_BASE:-x} =~ ^[0-9]+$ && ${SOAK_GID:-x} =~ ^[0-9]+$ ]] || { say "SOAK_UID_BASE and SOAK_GID must be numbers"; bad=1; }
    [[ $RDIR =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ && $RDIR != *..* ]] || { say "SOAK_REMOTE_DIR must be a plain absolute path two levels deep or more"; bad=1; }
    [[ $PREFIX =~ ^[a-z][a-z0-9]*$ ]] || { say "SOAK_PREFIX must be lower-case letters and digits"; bad=1; }
    [ "${#CLIENTS[@]}" -ge 1 ] && [ "${#CLIENTS[@]}" -le 2 ] || { say "one or two clients"; bad=1; }
    for b in "${BIND_CLIENTS[@]}"; do [[ " ${CLIENTS[*]} " == *" $b "* ]] || { say "bind client $b is not a client"; bad=1; }; done
    return $bad
}

remote() {  # <user@host> <command>: one ssh; stdin passes through
    local h=$1; shift
    "$SSH_CMD" -i "$SOAK_SSH_KEY" -o UserKnownHostsFile="$SOAK_KNOWN_HOSTS" -o BatchMode=yes -o ConnectTimeout=15 \
        -o ServerAliveInterval=30 "$h" "$@"
}
api() {  # <args>: the server helper as root; one admin sign-in; its status lines on stderr, a password line on stdout
    remote "$SOAK_SERVER" "sudo -n env SOAK_API=$(printf %q "$SOAK_API") SOAK_ADMIN_FILE=$(printf %q "$SOAK_ADMIN_FILE") \
SOAK_ADMIN_USER=$(printf %q "$ADMIN_USER") SOAK_PW_FILE=$(printf %q "$PWFILE") python3 -I $RDIR/soak-api.py $(printf '%q ' "$@")" < /dev/null
}

# ---- the server helper: as root, through the API as the admin
server_helper() { cat <<'PYEOF'
import json, os, secrets, subprocess, sys, urllib.error, urllib.request
API, ADMIN, WHO, PWF = (os.environ[k] for k in ("SOAK_API", "SOAK_ADMIN_FILE", "SOAK_ADMIN_USER", "SOAK_PW_FILE"))
def say(line):
    print(line, file=sys.stderr, flush=True)
def post(path, body, tok=None):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return {"errors": [{"message": f"HTTP {err.code}"}]}
    except (urllib.error.URLError, OSError) as err:
        return {"errors": [{"message": f"no answer: {err}"}]}
def login():
    with open(ADMIN, encoding="utf-8") as f:
        out = post("/auth/simple/login", {"username": WHO, "password": f.read().rstrip("\n")})
    if "token" not in out:
        say("admin sign-in refused: " + json.dumps(out.get("errors", "no token"))[:200])
        sys.exit(1)
    return out["token"]
def gql(q, v=None):
    out = post("/api/graphql", {"query": q, "variables": v or {}}, TOK)
    return out.get("data") or {}, out.get("errors")
def must(q, v=None):
    data, err = gql(q, v)
    if err:
        say("error: " + json.dumps(err)[:300])
        sys.exit(1)
    return data
def names(prefix):
    return [f"{prefix}-kl-{i:03d}" for i in range(1, 31)] + [f"{prefix}-lo-{i:03d}" for i in range(1, 11)]
def read_pw():
    if not os.path.exists(PWF):
        return {}
    with open(PWF, encoding="utf-8") as f:
        return dict(line.rstrip("\n").split("\t", 1) for line in f if "\t" in line)
def write_pw(pw):
    old = os.umask(0o077)
    with open(PWF + ".new", "w", encoding="utf-8") as f:
        f.writelines(f"{u}\t{p}\n" for u, p in sorted(pw.items()))
    os.umask(old)
    os.replace(PWF + ".new", PWF)
def group_ids():
    return {g["displayName"]: g["id"] for g in must("{ groups { id displayName } }")["groups"]}
def set_password(uid):
    # the one place the change's path lives
    new = secrets.token_urlsafe(18)
    _, err = gql("mutation($i:String!,$p:String!){setUserPassword(userId:$i,password:$p){ok}}", {"i": uid, "p": new})
    return None if err else new
def member(op, uid, gid):
    name = "addUserToGroup" if op == "add" else "removeUserFromGroup"
    _, err = gql(f"mutation($u:String!,$g:Int!){{{name}(userId:$u,groupId:$g){{ok}}}}", {"u": uid, "g": gid})
    say(f"member {op} {uid}: " + ("ok" if not err else "refused " + json.dumps(err)[:160]))
def count(filt, label):
    by = must("query($f:LogFilter){logSummary(filter:$f,groupBy:[KIND],limit:200){kind count}}", {"f": filt})["logSummary"]
    total = must("query($f:LogFilter){logSummary(filter:$f){count}}", {"f": filt})["logSummary"]
    print(f"{label}: " + " ".join(f"{b['kind']}={b['count']}" for b in sorted(by, key=lambda b: b["kind"]))
          + f" TOTAL={total[0]['count'] if total else 0}")
cmd, a = sys.argv[1], sys.argv[2:]
if cmd == "clean" and os.path.exists(PWF):
    subprocess.run(["shred", "-u", PWF], check=False)   # first, so that a server that does not answer keeps no passwords
TOK = login()
def make_all(prefix, base, gid, ou, kl_groups, lo_groups, gids):
    must("mutation($n:String!){createGroup(name:$n){id}}", {"n": prefix + "-group"})
    pw = {}
    for i, uid in enumerate(names(prefix), 1):
        kl = "-kl-" in uid
        attrs = [{"name": "uidnumber", "value": [str(base + i)]}, {"name": "gidnumber", "value": [gid]},
                 {"name": "homedirectory", "value": [f"/home/{uid}"]}, {"name": "loginshell", "value": ["/bin/bash"]}]
        if ou:
            attrs.append({"name": "ou", "value": [ou]})
        if kl:
            attrs.append({"name": "kerberossync", "value": ["1"]})
        must("mutation($u:CreateUserInput!){createUser(user:$u){id}}",
             {"u": {"id": uid, "email": f"{uid}@{prefix}.invalid", "displayName": uid, "attributes": attrs}})
        new = set_password(uid)
        if new is None:
            say(f"password for {uid} refused")
            sys.exit(1)
        pw[uid] = new
        write_pw(pw)       # after each user, so a failure part way leaves a file that clean shreds
        for g in kl_groups if kl else lo_groups:
            must("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", {"u": uid, "g": gids[g]})
if cmd == "make":          # make PREFIX UID_BASE GID OU "KL GROUPS" "LO GROUPS"; exit 3 refused, 4 failed after a write
    prefix, base, gid, ou, kl_groups, lo_groups = a[0], int(a[1]), a[2], a[3], a[4].split(), a[5].split()
    users = must("{ users { id attributes { name value } } }")["users"]
    mine = [u["id"] for u in users if u["id"] in names(prefix)]
    nums = set(range(base + 1, base + 41))
    clash = [u["id"] for u in users for x in u["attributes"]
             if x["name"] == "uidnumber" and any(v.isdigit() and int(v) in nums for v in x["value"])]
    gids = group_ids()
    missing = [g for g in kl_groups + lo_groups if g not in gids]
    if mine or clash or missing or prefix + "-group" in gids or os.path.exists(PWF):
        say(f"refused: {len(mine)} soak users exist; uidnumbers {base + 1}-{base + 40} held by: {' '.join(clash) or '-'}; "
            f"no such group: {' '.join(missing) or '-'}; {prefix}-group exists: {prefix + '-group' in gids}; "
            f"password file exists: {os.path.exists(PWF)}")
        sys.exit(3)        # 3: refused, nothing made
    try:
        make_all(prefix, base, gid, ou, kl_groups, lo_groups, gids)
    except SystemExit as stop:
        if stop.code not in (0, None):
            say("make failed after its first write: exit 4")
            sys.exit(4)    # 4: something was made; the runner cleans it
        raise
    say(f"made 40 users, group {prefix}-group; password file {len(read_pw())} lines, mode {oct(os.stat(PWF).st_mode & 0o777)}")
elif cmd == "lines":       # lines USER...: user<TAB>password for each, to stdout, which is a pipe
    pw = read_pw()
    for u in a:
        print(f"{u}\t{pw[u]}")
elif cmd == "tick":        # tick PREFIX [change USER] [member OLD|- NEW]: one sign-in for what is due
    gid = group_ids().get(a[0] + "-group")
    rest = a[1:]
    while rest:
        if rest[0] == "change":
            pw = read_pw()
            new = set_password(rest[1])
            if new is None:
                say("change failed")
            else:
                pw[rest[1]] = new
                write_pw(pw)
                say("change ok")
                print(f"{rest[1]}\t{new}", flush=True)
            rest = rest[2:]
        elif rest[0] == "member":
            if rest[1] != "-":
                member("remove", rest[1], gid)
            member("add", rest[2], gid)
            rest = rest[3:]
        else:
            say("tick: unknown " + rest[0])
            sys.exit(2)
elif cmd == "count":       # count: the stored rows by kind, the admin's own rows by kind, the newest and oldest ids
    count(None, "logs")
    count({"actor": WHO}, "admin_rows")
    signins = must("query($f:LogFilter){logSummary(filter:$f){count}}",
                   {"f": {"target": WHO, "kinds": ["BIND"], "protocol": "HTTP", "success": True}})["logSummary"]
    print(f"admin_signins: {signins[0]['count'] if signins else 0} (stored BIND rows over HTTP with target {WHO})")
    newest = must("{logs(limit:1){id}}")["logs"]
    oldest = must("{logs(afterId:\"0\",limit:1){id}}")["logs"]
    print(f"ids: newest={newest[0]['id'] if newest else '-'} oldest={oldest[0]['id'] if oldest else '-'}")
elif cmd == "clean":       # clean PREFIX: the 40 users and the group deleted by name, the password file shredded
    present = {u["id"] for u in must("{ users { id } }")["users"]}
    gone = 0
    for u in names(a[0]):
        if u in present:
            _, err = gql("mutation($u:String!){deleteUser(userId:$u){ok}}", {"u": u})
            gone += not err
    gid = group_ids().get(a[0] + "-group")
    if gid is not None:
        gql("mutation($g:Int!){deleteGroup(groupId:$g){ok}}", {"g": gid})
    left = [u["id"] for u in must("{ users { id } }")["users"] if u["id"] in names(a[0])]
    group_left = a[0] + "-group" in group_ids()
    say(f"clean: {gone} users deleted, {len(left)} left, group left: {group_left}, "
        f"password file left: {os.path.exists(PWF)}")
    if left or group_left:
        sys.exit(1)
else:
    say("usage: make | lines | tick | count | clean")
    sys.exit(2)
PYEOF
}

# ---- the server sampler: one line every SAMPLE_S seconds until its stop file or its deadline
sampler() { cat <<'SHEOF'
set -u
dir=$1 container=$2 unit=$3 every=$4 ports=$5 deadline=$6
rm -f "$dir/sampler.stop"
hz=$(getconf CLK_TCK); prev_ticks='' prev_t=''
while [ ! -e "$dir/sampler.stop" ] && [ "$(date +%s)" -lt "$deadline" ]; do
    pid=$(podman inspect -f '{{.State.Pid}}' "$container" 2>/dev/null)
    ns=$(readlink "/proc/${pid:-0}/ns/pid" 2>/dev/null)
    # the server: comm lldap, first argument run, in the container's pid namespace (the health check is lldap too)
    srv=''
    for p in $(pgrep -x lldap); do
        [ "$(readlink "/proc/$p/ns/pid" 2>/dev/null)" = "$ns" ] || continue
        [ "$(tr '\0' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 2p)" = run ] && { srv=$p; break; }
    done
    rss=$(awk '/^VmRSS:/{print $2}' "/proc/${srv:-0}/status" 2>/dev/null)
    fds=$(find "/proc/${srv:-0}/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
    ticks=$(awk '{print $14 + $15}' "/proc/${srv:-0}/stat" 2>/dev/null); t=$(date +%s.%N)
    cpu=$(awk -v a="$prev_ticks" -v b="$ticks" -v ta="$prev_t" -v tb="$t" -v hz="$hz" \
          'BEGIN{ if (a == "" || b == "" || tb <= ta) print "na"; else printf "%.2f", (b - a) / hz / (tb - ta) * 100 }')
    prev_ticks=$ticks prev_t=$t
    health=$(podman inspect -f '{{.State.Health.Status}}' "$container" 2>/dev/null)
    conns=$(nsenter -t "${pid:-0}" -n ss -H -tn state established 2>/dev/null | awk -v ports="$ports" \
        'BEGIN{n=split(ports,p," ")} {k=split($3,a,":"); c[a[k]]++} END{for(i=1;i<=n;i++) printf "c%s=%d ", p[i], c[p[i]]+0}')
    echo "$(date +%s) active=$(systemctl is-active "$unit") health=${health:-none} srv=${srv:-none} rss_kb=${rss:-na} fds=$fds cpu=$cpu $conns"
    sleep "$every"
done
SHEOF
}

# ---- the client load: logins, binds, the change user's login; a line of counts each minute; shreds its files at the end
client_load() { cat <<'PYEOF'
import glob, json, os, pty, select, signal, subprocess, sys, threading, time
def shred(d):
    files = glob.glob(os.path.join(d, "pw", "*"))
    if files:
        subprocess.run(["shred", "-u"] + files, check=False)
    for f in glob.glob(os.path.join(d, "cc-*")) + [os.path.join(d, "known")]:
        if os.path.exists(f):
            os.remove(f)
    print(f"client {os.uname().nodename.split('.')[0]}: password files left {len(glob.glob(os.path.join(d, 'pw', '*')))}", flush=True)
if sys.argv[1] == "--clean":
    shred(sys.argv[2]); sys.exit(0)
cfg = json.load(open(sys.argv[1]))
D, STOP = cfg["dir"], os.path.join(cfg["dir"], "client.stop")
lock = threading.Lock()
KEYS = ("bind_ok", "bind_busy", "bind_fail", "skipped_binds", "login_ok", "login_fail", "login_noticket", "change_login_ok", "change_login_fail")
c = dict.fromkeys(KEYS, 0); ms = {"bind": [], "login": []}
def done():
    return os.path.exists(STOP) or time.time() >= cfg["deadline"]
def pwfile(u):
    return os.path.join(D, "pw", u)
def ssh_login(u, secret):
    # one password ssh to 127.0.0.1 on a pty; the prompt is answered from the file; nothing it echoes is kept
    argv = ["ssh", "-tt", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=" + os.path.join(D, "known"), f"{u}@127.0.0.1", "id; klist"]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    buf, sent, end = b"", False, time.time() + 60
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.5)
        if fd in r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if not sent and b"assword" in buf:
                os.write(fd, secret + b"\n"); sent = True
    else:
        os.kill(pid, signal.SIGKILL)
    _, st = os.waitpid(pid, 0)
    os.close(fd)
    return (os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1), (b"krbtgt/" in buf)
def login(u, change=False):
    t0 = time.monotonic()
    ok, ticket = False, False
    try:
        secret = open(pwfile(u), "rb").read()
        ok = subprocess.run(["getent", "passwd", u], stdout=subprocess.DEVNULL, timeout=30).returncode == 0
        if ok:
            e = dict(os.environ, KRB5CCNAME="FILE:" + os.path.join(D, "cc-" + u))
            ok = subprocess.run(["kinit", u], input=secret + b"\n", env=e, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30).returncode == 0
            subprocess.run(["kdestroy", "-q"], env=e, stderr=subprocess.DEVNULL, timeout=30)
        if ok:
            rc, ticket = ssh_login(u, secret)
            ok = rc == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    with lock:
        k = "change_login" if change else "login"
        c[k + ("_ok" if ok else "_fail")] += 1
        if ok and not change:
            ms["login"].append((time.monotonic() - t0) * 1000)
            c["login_noticket"] += not ticket
def logins():
    if cfg["logins_per_min"] <= 0 or not cfg["login_users"]:
        return
    i, every, nxt = 0, 60.0 / cfg["logins_per_min"], time.monotonic()
    while not done():
        threading.Thread(target=login, args=(cfg["login_users"][i % len(cfg["login_users"])],), daemon=True).start()
        i += 1; nxt += every
        while not done() and time.monotonic() < nxt:
            time.sleep(min(1.0, max(0.0, nxt - time.monotonic())))
def reap(proc, t0):
    out = proc.stdout.read()
    proc.stdout.close()
    good = proc.returncode == 0 and out.count(b"\ndn:") + out.startswith(b"dn:") == 1
    with lock:
        # 51 is the server busy (no stretching slot within 2 s), counted apart from other failures
        c["bind_ok" if good else "bind_busy" if proc.returncode == 51 else "bind_fail"] += 1
        if good:
            ms["bind"].append((time.monotonic() - t0) * 1000)
def binds():
    rate = cfg["binds_per_s"]
    if rate <= 0:
        return
    env = dict(os.environ, LDAPTLS_CACERT=cfg["ca"], LDAPTLS_REQCERT="demand")
    i, nxt, running = 0, time.monotonic(), []
    while not done():
        still = []
        for p in running:
            if p[0].poll() is None:
                still.append(p)
            else:
                reap(*p)
        running = still
        if len(running) >= 200:
            with lock:
                c["skipped_binds"] += 1
        else:
            u = cfg["bind_users"][i % len(cfg["bind_users"])]; i += 1
            dn = cfg["user_dn"].replace("{user}", u).replace("{base}", cfg["base"])
            argv = ["ldapsearch", "-LL", "-o", "ldif-wrap=no", "-o", "nettimeout=10", "-l", "10", "-H", cfg["uri"], "-ZZ",
                    "-D", dn, "-y", pwfile(u), "-s", "base", "-b", dn, "(objectClass=*)", "1.1"]
            try:
                running.append((subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                                 stdin=subprocess.DEVNULL, env=env), time.monotonic()))
            except OSError:
                with lock:
                    c["bind_fail"] += 1
        nxt += 1.0 / rate
        time.sleep(max(0.0, nxt - time.monotonic()))
    for p in running:
        p[0].wait(); reap(*p)
def pct(v, q):
    return round(sorted(v)[min(len(v) - 1, int(len(v) * q))]) if v else 0
def flush():
    with lock:
        line = {"t": int(time.time()), **c}      # "t" first: the record picks its window with awk
        for k in ("bind", "login"):
            line.update({f"{k}_p50": pct(ms[k], .5), f"{k}_p95": pct(ms[k], .95), f"{k}_max": round(max(ms[k], default=0))})
            ms[k] = []
        for k in KEYS:
            c[k] = 0
    with open(os.path.join(D, "client.counts"), "a") as f:
        f.write(json.dumps(line) + "\n")
def watch_change():
    # the runner pipes the new password and then makes change.go; one login follows
    go = os.path.join(D, "change.go")
    while not done():
        if os.path.exists(go):
            os.remove(go)
            login(cfg["change_user"], change=True)
        time.sleep(1)
workers = [threading.Thread(target=f, daemon=True) for f in (logins, binds, watch_change)]
for w in workers:
    w.start()
nxt = time.monotonic() + 60
while not done():
    time.sleep(1)
    if time.monotonic() >= nxt:
        flush(); nxt += 60
for w in workers:
    w.join(timeout=90)
time.sleep(5)
flush()
shred(D)
PYEOF
}

# ---- the sums for one record: the server samples and each client's minute lines
record_sums() { cat <<'PYEOF'
import json, statistics, sys
samples, clients = sys.argv[1], sys.argv[2:]
rows = []
for line in open(samples):
    parts = line.split()
    if parts and parts[0].isdigit():
        rows.append(dict(p.split("=", 1) for p in parts[1:] if "=" in p))
def stat(k):
    v = [float(r[k]) for r in rows if r.get(k, "na") not in ("na", "")]
    return f"min={min(v):.2f} median={statistics.median(v):.2f} max={max(v):.2f} n={len(v)}" if v else "n=0"
print("sample_cpu: " + stat("cpu"))
print("sample_rss_kb: " + stat("rss_kb"))
print("sample_fds: " + stat("fds"))
for k in sorted({k for r in rows for k in r if k.startswith("c") and k[1:].isdigit()}):
    print(f"sample_{k}: " + stat(k))
bad = sum(1 for r in rows if r.get("active") != "active" or r.get("health") != "healthy")
print(f"sample_n: {len(rows)} health_no: {bad}")
rss = [float(r["rss_kb"]) for r in rows if r.get("rss_kb", "na") != "na"]
print(f"mem_floor_kb: {int(min(rss)) if rss else 'unread'}")
keys = ("bind_ok", "bind_busy", "bind_fail", "skipped_binds", "login_ok", "login_fail", "login_noticket", "change_login_ok", "change_login_fail")
for i, path in enumerate(clients):
    mins = [json.loads(l) for l in open(path) if l.strip()]
    s = lambda k: sum(m.get(k, 0) for m in mins)
    mx = lambda k: max((m.get(k, 0) for m in mins), default=0)
    print(f"client_{i}: minutes={len(mins)} " + " ".join(f"{k}={s(k)}" for k in keys)
          + f" bind_p95_max={mx('bind_p95')} login_p95_max={mx('login_p95')}")
PYEOF
}

# ---- one record
host_mem() {  # this host's MemAvailable and zram compressed TOTAL, kB
    local total
    total=$(zramctl -b -n -o TOTAL 2>/dev/null | awk '{s+=$1} END{printf "%d", (s+0)/1024}')
    printf '%s %s\n' "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" "${total:-0}"
}
grew_line() {  # <previous logs and ids lines> <these>: each kind's change (signed; past the cap a kind can fall),
              # and how far the newest id moved, which counts rows written even when as many were evicted
    python3 -I -c 'import re, sys
a, b = (dict(re.findall(r"([A-Z_]+)=(\d+)", s)) for s in sys.argv[1:3])
print("grew: " + " ".join(f"{k}={int(b.get(k, 0)) - int(a.get(k, 0)):+d}" for k in sorted(set(a) | set(b)) if k != "TOTAL")
      + " TOTAL=%+d" % (int(b.get("TOTAL", 0)) - int(a.get("TOTAL", 0))))
ia, ib = (re.search(r"newest=(\d+)", s) for s in sys.argv[3:5])
print(f"written: {int(ib.group(1)) - int(ia.group(1)):+d} (the newest id moved)" if ia and ib else "written: unread")' "$1" "$2" "$3" "$4"
}
row_bytes() {  # <logs line> <db bytes> <hour-00 total and bytes>: stored rows and bytes for each row
    python3 -I -c 'import re, sys
t = re.search(r"TOTAL=(\d+)", sys.argv[1]); db = sys.argv[2]; base = sys.argv[3].split()
if t and db.isdigit() and int(t.group(1)) > 0:
    t = int(t.group(1)); print(f"stored_rows: {t}"); print(f"bytes_per_row: {int(db) / t:.1f}")
    if len(base) == 2 and t > int(base[0]):
        print(f"bytes_per_row_since_00: {(int(db) - int(base[1])) / (t - int(base[0])):.1f}")
else:
    print("stored_rows: unread")' "$1" "$2" "$3"
}
record() {  # <record number> <from epoch> <to epoch> <partial yes|no>
    local n=$1 from=$2 to=$3 partial=$4 f nn counts logs db avail zram i ok bad cf=()
    nn=$(printf %02d "$n"); f="$SOAK_RESULTS/hour-$nn.md"
    counts=$(api count 2>&1); logs=$(printf '%s\n' "$counts" | sed -n 's/^logs: //p')
    db=$(remote "$SOAK_SERVER" "sudo -n stat -c %s $(printf %q "$SOAK_DB_FILE")" < /dev/null 2>/dev/null)
    read -r avail zram < <(host_mem)
    remote "$SOAK_SERVER" "awk -v a=$from -v b=$to '\$1>=a && \$1<b' $RDIR/samples" < /dev/null > "$SOAK_RESULTS/.samples" 2>/dev/null
    for i in "${!CLIENTS[@]}"; do
        cf+=("$SOAK_RESULTS/.client-$i")
        remote "${CLIENTS[$i]}" "awk -F'[:,]' -v a=$from -v b=$to '\$2+0>=a && \$2+0<b' $RDIR/client.counts" < /dev/null > "${cf[$i]}" 2>/dev/null
    done
    {
        echo "# soak record $nn"; echo
        echo "partial: $partial"
        echo "from: $(date -d "@$from" '+%F %T')"
        echo "to: $(date -d "@$to" '+%F %T')"
        echo "settings: logins_per_min=$LOGINS_PER_MIN binds_per_s=$BINDS_PER_S bind_clients=${#BIND_CLIENTS[@]} pwchg_min=$PWCHG_MIN member_min=$MEMBER_MIN record_min=$RECORD_MIN"
        printf '%s\n' "$counts" | grep -E '^(logs|admin_rows|admin_signins|ids): ' || echo "logs: unread ($(printf '%s' "$counts" | tail -n 1 | cut -c1-120))"
        [ -n "$logs" ] && [ -s "$SOAK_RESULTS/.prev-logs" ] && grew_line "$(sed -n 1p "$SOAK_RESULTS/.prev-logs")" "logs: $logs" \
            "$(sed -n 2p "$SOAK_RESULTS/.prev-logs")" "$(printf '%s\n' "$counts" | grep '^ids: ')"
        echo "db_bytes: ${db:-unread}"
        echo "host_mem_available_kb: ${avail:-unread}"
        echo "host_zram_total_kb: ${zram:-unread}"
        remote "$SOAK_SERVER" "sudo -n journalctl -u $(printf %q "$UNIT") --since @$from --until @$to --no-pager -o cat 2>/dev/null | \
awk '/ ERROR /{e++} / WARN /{w++} END{printf \"journal_error_warn: %d %d\\n\", e, w}'" < /dev/null 2>/dev/null
        python3 -I -c "$(record_sums)" "$SOAK_RESULTS/.samples" "${cf[@]}" 2>&1
        ok=$(grep -c "^$nn change ok" "$SOAK_RESULTS/events" 2>/dev/null); bad=$(grep -c "^$nn change failed" "$SOAK_RESULTS/events" 2>/dev/null)
        echo "changes: ${ok:-0} ok, ${bad:-0} failed"
        ok=$(grep -c "^$nn member .*: ok" "$SOAK_RESULTS/events" 2>/dev/null); bad=$(grep -c "^$nn member .*: refused" "$SOAK_RESULTS/events" 2>/dev/null)
        echo "member: ${ok:-0} ok, ${bad:-0} refused"
        row_bytes "$logs" "${db:-}" "$(cat "$SOAK_RESULTS/.base" 2>/dev/null)"
    } > "$f" 2>&1
    rm -f "$SOAK_RESULTS/.samples" "${cf[@]}"
    if [ -n "$logs" ]; then
        printf 'logs: %s\n%s\n' "$logs" "$(printf '%s\n' "$counts" | grep '^ids: ')" > "$SOAK_RESULTS/.prev-logs"
        [ -s "$SOAK_RESULTS/.base" ] || [[ ! ${db:-x} =~ ^[0-9]+$ ]] || \
            printf '%s %s\n' "$(printf '%s' "$logs" | sed -n 's/.*TOTAL=\([0-9]*\).*/\1/p')" "$db" > "$SOAK_RESULTS/.base"
    fi
    say "record $(basename "$f") written"
}

# ---- the end: the load stopped (each client flushes its last minute and shreds its files), then the users deleted
stop_load() {
    local h
    say "stopping the load"
    for h in "${CLIENTS[@]}"; do
        remote "$h" "touch $RDIR/client.stop; for i in \$(seq 1 120); do pgrep -f '^python3 -I $RDIR/soak-client.py $RDIR/client.json' > /dev/null || break; sleep 1; done; \
pkill -f '^python3 -I $RDIR/soak-client.py $RDIR/client.json'; [ -f $RDIR/soak-client.py ] && python3 -I $RDIR/soak-client.py --clean $RDIR" < /dev/null
    done
    remote "$SOAK_SERVER" "touch $RDIR/sampler.stop; echo sampler stop asked" < /dev/null
}
remove_users() {  # prints what became of the users, for the end line
    if [ "${SOAK_KEEP_USERS:-0}" = 1 ]; then say "users kept (SOAK_KEEP_USERS=1)"; USERS_END="users kept"; return 0; fi
    if api clean "$PREFIX"; then USERS_END="users deleted"
    else USERS_END="users NOT deleted (the server helper failed or left some; its clean line says): run soak.sh clean when the cause is cleared"; fi
}
fail_end() { say "FAILED: $*"; stop_load; remove_users; say "SOAK_END failed; $USERS_END"; exit 1; }

guard() {  # stop reasons, checked each minute: the server's last sample and this host's memory
    local last avail zram
    last=$(remote "$SOAK_SERVER" "tail -n 1 $RDIR/samples" < /dev/null 2>/dev/null)
    [ -z "$last" ] || [[ $last == *" active=active health=healthy "* ]] || { echo "server not active and healthy: $last"; return; }
    read -r avail zram < <(host_mem)
    [ "$STOP_AVAIL" = 0 ] || [ "${avail:-0}" -ge "${STOP_AVAIL%.*}" ] || { echo "MemAvailable ${avail} kB under ${STOP_AVAIL}"; return; }
    [ "$STOP_ZRAM" = 0 ] || [ $(( ${zram:-0} - ZRAM0 )) -le "${STOP_ZRAM%.*}" ] || { echo "zram compressed TOTAL grew $(( zram - ZRAM0 )) kB"; return; }
}

every_s() { awk -v m="$1" 'BEGIN{printf "%d", m * 60}'; }

runner() {
    local start now n=0 last_record last_member last_change last_guard added=- idx=0 kl=() lo=() binds=() h i cfg share \
          reason tick=() avail stop_at rc need miss
    exec >> "$SOAK_RESULTS/soak.log" 2>&1
    say "runner pid $$; hours=$HOURS record_min=$RECORD_MIN logins_per_min=$LOGINS_PER_MIN binds_per_s=$BINDS_PER_S bind_clients=${BIND_CLIENTS[*]} pwchg_min=$PWCHG_MIN member_min=$MEMBER_MIN"
    echo $$ > "$SOAK_RESULTS/runner.pid"
    start=$(date +%s); stop_at=$(awk -v s="$start" -v h="$HOURS" 'BEGIN{printf "%d", s + h * 3600}')
    read -r avail ZRAM0 < <(host_mem); say "this host at the start: MemAvailable $avail kB, zram compressed TOTAL $ZRAM0 kB"
    for h in "$SOAK_SERVER" "${CLIENTS[@]}"; do
        remote "$h" "umask 077; mkdir -p $RDIR/pw && echo \"\$(hostname -s): folder ready\"" < /dev/null || { say "ssh to $h failed; nothing made"; exit 1; }
    done
    server_helper | remote "$SOAK_SERVER" "cat > $RDIR/soak-api.py" || { say "copy to the server failed; nothing made"; exit 1; }
    for h in "${CLIENTS[@]}"; do   # each client's tools, before anything is made; ldapsearch only where binds run
        need="getent kinit kdestroy ssh python3 shred"; [[ " ${BIND_CLIENTS[*]} " == *" $h "* ]] && need="$need ldapsearch"
        miss=$(remote "$h" "for t in $need; do command -v \$t > /dev/null || printf '%s ' \$t; done" < /dev/null)
        [ -z "$miss" ] || { say "$h lacks: $miss; nothing made, nothing cleaned; SOAK_END refused"; exit 1; }
    done
    api make "$PREFIX" "$SOAK_UID_BASE" "$SOAK_GID" "${SOAK_USER_OU:-}" "${SOAK_KL_GROUPS:-}" "${SOAK_LO_GROUPS:-}"; rc=$?
    # only 4 means something was made; any other failure (a refusal, a sign-in, ssh) made nothing and may mean another
    # soak's users: nothing is cleaned or stopped
    [ "$rc" = 4 ] && fail_end "users not all made"
    [ "$rc" = 0 ] || { say "users not made (rc $rc); nothing made, nothing cleaned; SOAK_END refused"; exit 1; }
    sampler | remote "$SOAK_SERVER" "cat > $RDIR/sampler.sh" || fail_end "copy to the server"
    for h in "${CLIENTS[@]}"; do client_load | remote "$h" "cat > $RDIR/soak-client.py" || fail_end "copy to $h"; done
    for i in $(seq 1 30); do kl+=("$(printf '%s-kl-%03d' "$PREFIX" "$i")"); done
    for i in $(seq 1 10); do lo+=("$(printf '%s-lo-%03d' "$PREFIX" "$i")"); done
    binds=("${kl[@]:0:29}" "${lo[@]}")   # H1: binds cycle kl-001..029 and lo-001..010; kl-030 is the change user
    for i in "${!CLIENTS[@]}"; do
        h=${CLIENTS[$i]}
        api lines "${kl[@]}" "${lo[@]}" | remote "$h" "umask 077; n=0; while IFS=\$'\\t' read -r u p; do printf '%s' \"\$p\" > $RDIR/pw/\$u; n=\$((n + 1)); done; \
echo \"\$(hostname -s): \$n password files\"" || fail_end "passwords to $h"
        share=0
        [[ " ${BIND_CLIENTS[*]} " == *" $h "* ]] && share=$(awk -v r="$BINDS_PER_S" -v n="${#BIND_CLIENTS[@]}" 'BEGIN{print r / n}')
        cfg=$(python3 -I -c 'import json, sys; a = sys.argv
print(json.dumps({"dir": a[1], "ca": a[2], "uri": a[3], "base": a[4], "user_dn": a[5], "deadline": int(a[6]),
    "logins_per_min": float(a[7]), "binds_per_s": float(a[8]), "change_user": a[9],
    "login_users": a[10].split(), "bind_users": a[11].split()}))' "$RDIR" "$SOAK_CA" "$SOAK_LDAP_URI" "$SOAK_BASE_DN" "$SOAK_USER_DN" \
            "$stop_at" "$LOGINS_PER_MIN" "$share" "$CHANGE_USER" "${kl[*]:$((i * 10)):10}" "${binds[*]}")
        printf '%s\n' "$cfg" | remote "$h" "cat > $RDIR/client.json; rm -f $RDIR/client.stop $RDIR/change.go; \
setsid nohup python3 -I $RDIR/soak-client.py $RDIR/client.json >> $RDIR/client.log 2>&1 < /dev/null & echo \"\$(hostname -s): load started\"" || fail_end "load on $h"
    done
    remote "$SOAK_SERVER" "sudo -n setsid nohup bash $RDIR/sampler.sh $RDIR $(printf %q "$CONTAINER") $(printf %q "$UNIT") $SAMPLE_S $(printf %q "$PORTS") $stop_at \
>> $RDIR/samples 2>/dev/null < /dev/null & echo sampler started" < /dev/null || fail_end "sampler"
    sleep "$(awk -v s="$SAMPLE_S" 'BEGIN{printf "%d", s * 2 + 1}')"
    record 0 "$start" "$(date +%s)" no
    # the memory floor needs the server process: a sampler that did not find it would leave every record without one
    grep -q '^mem_floor_kb: [0-9]' "$SOAK_RESULTS/hour-00.md" || fail_end "record 00 has no server RSS: the sampler did not find the server"
    last_record=$start last_member=$start last_change=$start last_guard=$start
    while :; do
        now=$(date +%s); reason=''
        [ -e "$SOAK_RESULTS/STOP" ] && reason="the stop file"
        [ -z "$reason" ] && [ "$now" -ge "$stop_at" ] && reason="the clock"
        if [ -z "$reason" ] && [ $((now - last_guard)) -ge 60 ]; then last_guard=$now; reason=$(guard); fi
        if [ -n "$reason" ]; then
            # the load stops first, so that the last record holds the clients' last minute
            say "end: $reason"; stop_load
            n=$((n + 1)); record "$n" "$last_record" "$(( $(date +%s) + 1 ))" yes
            remove_users; say "SOAK_END; $USERS_END"; return 0
        fi
        tick=()
        if [ "$PWCHG_MIN" != 0 ] && [ $((now - last_change)) -ge "$(every_s "$PWCHG_MIN")" ]; then
            last_change=$now; tick+=(change "$CHANGE_USER")
        fi
        if [ "$MEMBER_MIN" != 0 ] && [ $((now - last_member)) -ge "$(every_s "$MEMBER_MIN")" ]; then
            last_member=$now; tick+=(member "$added" "${lo[$((idx % 10))]}"); added=${lo[$((idx % 10))]}; idx=$((idx + 1))
        fi
        if [ "${#tick[@]}" -gt 0 ]; then
            # the change's new password goes by pipe to the first client, which logs in with it once
            api tick "$PREFIX" "${tick[@]}" 2> >(sed "s/^/$(printf %02d $((n + 1))) /" >> "$SOAK_RESULTS/events") | \
                remote "${CLIENTS[0]}" "umask 077; if IFS=\$'\\t' read -r u p; then printf '%s' \"\$p\" > $RDIR/pw/\$u && touch $RDIR/change.go; fi"
        fi
        if [ $((now - last_record)) -ge "$(every_s "$RECORD_MIN")" ]; then
            n=$((n + 1)); record "$n" "$last_record" "$now" no; last_record=$now
        fi
        sleep 5
    done
}

clean() {  # after a runner that died
    local p; p=$(cat "$SOAK_RESULTS/runner.pid" 2>/dev/null)
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null && die "runner $p is running; use stop"
    exec >> "$SOAK_RESULTS/soak.log" 2>&1
    say "clean asked"; stop_load; remove_users; say "clean done; $USERS_END"
}

plan() {
    local per_h tick_h
    tick_h=$(awk -v c="$PWCHG_MIN" -v m="$MEMBER_MIN" 'BEGIN{
        a = c > 0 ? 60 / c : 0; b = m > 0 ? 60 / m : 0
        both = (c > 0 && m > 0 && c == m) ? a : 0; printf "%.1f", a + b - both }')
    per_h=$(awk -v t="$tick_h" -v r="$RECORD_MIN" 'BEGIN{printf "%.1f", t + (r > 0 ? 60 / r : 0)}')
    say "DRY: nothing is sent. A run would:"
    echo "  1. make $RDIR on ${SOAK_SERVER:-<server>} and on ${CLIENTS[*]:-<no clients>}; copy soak-api.py and sampler.sh to the server, soak-client.py to each client"
    echo "  2. as $ADMIN_USER through ${SOAK_API:-<api>}: make $GROUP, $PREFIX-kl-001..030 (principals) and $PREFIX-lo-001..010,"
    echo "     uidnumbers $(( ${SOAK_UID_BASE:-0} + 1 ))-$(( ${SOAK_UID_BASE:-0} + 40 )), gid ${SOAK_GID:-?}, ou ${SOAK_USER_OU:-unset}, kl- groups: ${SOAK_KL_GROUPS:-none}, lo- groups: ${SOAK_LO_GROUPS:-none}"
    echo "  3. pipe each client the 40 passwords; start its load: $LOGINS_PER_MIN logins a minute; binds on ${BIND_CLIENTS[*]:-none}, $BINDS_PER_S a second in all"
    echo "  4. sample the server every $SAMPLE_S s: process RSS, open files, CPU from its own ticks, health, connections on $PORTS"
    echo "  5. every $PWCHG_MIN min: a new password for $CHANGE_USER set by $ADMIN_USER, piped to ${CLIENTS[0]:-<first client>}, one login with it"
    echo "  6. every $MEMBER_MIN min: the one added before leaves $GROUP and the next lo- user joins"
    echo "  7. every $RECORD_MIN min: hour-NN.md in ${SOAK_RESULTS:-<results>}: rows by kind, the admin's rows, grew by kind, db_bytes,"
    echo "     bytes_per_row, mem_floor_kb, samples, this host's memory, the journal's errors, each client's counts"
    echo "  8. end at $HOURS h, the stop file, or a guard (MemAvailable under $STOP_AVAIL kB, zram compressed TOTAL grown over $STOP_ZRAM kB from the start, server not healthy):"
    echo "     the load stopped (the clients shred their password files), the last record (partial: yes), the users deleted"
    echo "  admin sign-ins an hour: $per_h ($tick_h for the ticks, $(awk -v r="$RECORD_MIN" 'BEGIN{printf "%.1f", (r > 0 ? 60 / r : 0)}') for the records)"
}

case "$MODE" in
plan)
    settings || say "(the plan below is shown with the settings above missing or wrong)"
    plan ;;
go)
    settings || die "settings"
    [ ! -e "$SOAK_RESULTS" ] || [ -z "$(ls -A "$SOAK_RESULTS")" ] || die "$SOAK_RESULTS is not empty"
    mkdir -p "$SOAK_RESULTS" || die "cannot make $SOAK_RESULTS"
    plan > "$SOAK_RESULTS/plan.txt"
    setsid nohup bash "$SELF" run > /dev/null 2>&1 < /dev/null &
    say "detached: runner pid $!, log $SOAK_RESULTS/soak.log; stop with: gate/soak.sh stop" ;;
run)
    settings > /dev/null || die "settings"
    [ -s "$SOAK_RESULTS/plan.txt" ] || die "run is started by go"
    runner ;;
stop|status|clean)
    [ -n "${SOAK_RESULTS:-}" ] && [ -d "$SOAK_RESULTS" ] || die "SOAK_RESULTS is not a results directory"
    case "$MODE" in
    stop) touch "$SOAK_RESULTS/STOP"; say "stop file made; the runner writes its last record within a few seconds" ;;
    status)
        p=$(cat "$SOAK_RESULTS/runner.pid" 2>/dev/null)
        say "runner ${p:-none}: $([ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo running || echo "not running")"
        say "newest record: $(find "$SOAK_RESULTS" -name 'hour-*.md' | sort | tail -n 1)"
        say "stop file: $([ -e "$SOAK_RESULTS/STOP" ] && echo present || echo absent)"
        tail -n 3 "$SOAK_RESULTS/soak.log" 2>/dev/null ;;
    clean) settings > /dev/null || die "settings"; clean ;;
    esac ;;
*)  die "mode: plan | go | stop | status | clean" ;;
esac
