#!/usr/bin/env python3
"""A whole cohort on this machine, from an empty LEZ to secrets that it holds and one that it releases.

Each warden is a Logos Core daemon of its own (logosctl), with wardens_module, chat_module, lez_core and what those load.
Around them: LEZ's standalone sequencer, a delivery node that the others join and that stores messages, and a contact
registry for Logos Chat. Nothing leaves the machine.

    cohort.py --dir <new directory> --lez <LEZ v0.4.1, built> --logosctl <its path> --devnet <wardens-devnet's path> \\
        [--seats 16 --threshold 11 --secrets 64] [--lockbox <lockbox-demo's path>] \\
        [--auction <auction-deploy's path>] <module>.lgx...

With --lockbox, the secrets are not requested by a warden: they are the boxes of `lockbox`, an example application that
keeps its keys with Wardens, and lockbox-demo has them used. The wardens serve its program as any other.

With --guests N, N more accounts are funded, each with a wallet of its own, for apps such as Basecamp to join with. For
each, guest-<i>/ has the wallet, a delivery configuration and guest.json, which says what to give the app. With --keep,
everything stays up for them. With --auction, the program of `auction`, another example application, is there for them
too.

See ../README.md for how to build these.
"""
import argparse, json, os, re, secrets, signal, socket, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# The accounts that LEZ's local genesis funds have well-known keys. This is one.
PAYER = "7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain"
PAYER_SECRET = "10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d"
FUNDING_KEY = "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26"
# A delivery node passes messages on to some 12 others, and one that is left out counts as disconnected. Wardens know no
# other nodes than these, so each of these gets fewer.
WARDENS_PER_NODE = 8
NETWORK = {"logLevel": "ERROR", "clusterId": 198, "discv5Discovery": False, "nat": "none"}
# Seconds. A chat group takes two minutes to let someone in.
TIMES = {"turn": 20, "next": 6, "gather": 60, "deal": 300, "verify": 120, "again": 30, "checkIn": 120,
         "silence": 900, "group": 300, "settle": 30}
BOND = 3_000_000

start = time.monotonic()


def log(text):
    print(f"[{time.monotonic() - start:6.0f} s] {text}", flush=True)


def until(what, seconds, check, every=2.0):
    end = time.monotonic() + seconds
    while True:
        found = check()
        if found:
            return found
        if time.monotonic() > end:
            raise TimeoutError(f"{what}: not in {seconds} s")
        time.sleep(every)


class Registry(BaseHTTPRequestHandler):
    """Keeps what Logos Chat's accounts publish. Whoever reads it checks the signatures."""
    protocol_version = "HTTP/1.1"
    kept = {}

    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        path = self.path
        if path == "/v0/keypackage":
            sent = json.loads(body)
            path = f"{path}/{sent['device_id']}"
            body = json.dumps({"payload": sent["payload"], "signature": sent["signature"]}).encode()
        self.kept[path] = body
        self.reply(200)

    def do_GET(self):
        body = self.kept.get(self.path)
        self.reply(404) if body is None else self.reply(200, body)

    def log_message(self, *_):
        pass


class Daemon:
    """A Logos Core daemon with modules."""

    def __init__(self, args, name, env=None):
        self.ctl_path, self.packages = args.logosctl, args.packages
        self.name, self.dir = name, args.dir / name
        self.home = self.dir / "home"
        self.home.mkdir(parents=True)
        self.env = {**os.environ, "HOME": str(self.home), **(env or {})}

    def ctl(self, *words, timeout=180):
        command = [str(self.ctl_path), "--json", "--config-dir", str(self.dir / "core"), *map(str, words)]
        done = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=timeout)
        if done.returncode:
            raise RuntimeError(f"{self.name}: {' '.join(map(str, words))[:200]}: {(done.stdout + done.stderr)[-800:]}")
        return done.stdout

    def start(self, module, install=True):
        self.ctl("daemon", "start", "--detach")
        if install:
            self.ctl("install", *self.packages, "-y", timeout=600)
        self.ctl("module", "load", module, timeout=300)

    def stop(self):
        self.ctl("daemon", "stop")

    def call(self, module, method, *words, timeout=120):
        """What a method returns. JSON in a string is read."""
        out = json.loads(self.ctl("--timeout", timeout * 1000, "call", module, method, *words, timeout=timeout + 30))
        result = out.get("result", out)
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except ValueError:
                return result
        if isinstance(result, dict) and (result.get("ok") is False or result.get("success") is False):
            raise RuntimeError(f"{self.name}: {module}.{method}: {result}")
        return result

    def wardens(self, method, *words):
        return self.call("wardens_module", method, *words)["result"]


class Warden(Daemon):
    def __init__(self, args, index, account, wallet, node):
        self.index, self.account, self.wallet = index, account, wallet
        super().__init__(args, f"warden-{index}", {
            "LOGOS_CHAT_CONTACT_REGISTRY_URL": f"http://127.0.0.1:{args.port + 1}",
            "LOGOS_CHAT_DELIVERY_CONFIG_PATH": str(args.dir / f"warden-{index}" / "delivery.json"),
        })
        (self.dir / "delivery.json").write_text(json.dumps({"mode": "Core", "messagingOverrides": {
            **NETWORK, "numShardsInCluster": 8, "entryNodes": [node], "storenode": node}}))

    def up(self, install=True):
        self.start("wardens_module", install)
        opened = self.call("lez_core", "open", self.wallet / "wallet_config.json", self.wallet / "storage.json",
                           "str:", "true")
        assert opened == 0, f"{self.name}: lez_core does not open the wallet: {opened}"

    def ready(self):
        status = self.wardens("status")
        if status["error"]:
            self.trouble = status["error"]
        return status["node"] and status

    def cohort(self):
        node = self.wardens("status")["node"]
        return node["cohorts"][0] if node and node["cohorts"] else None

    def finish(self, number, seconds=600):
        def ended():
            job = self.wardens("job", number)
            return job["state"] != "waiting" and job
        job = until(f"{self.name}: job {number}", seconds, ended)
        if job["state"] == "failed":
            raise RuntimeError(f"{self.name}: {job['what']}: {job['error']}")
        return job["result"]


def hex_account(text):
    digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    value = 0
    for letter in text:
        value = value * 58 + digits.index(letter)
    return value.to_bytes(32, "big").hex()


class Lez:
    def __init__(self, args):
        self.args, self.dir = args, args.dir / "lez"
        self.bin = args.lez / "target/release"
        self.dir.mkdir()
        config = json.loads((args.lez / "lez/sequencer/service/networks/local.json").read_text())
        config.pop("gossip", None)
        config.update(block_create_timeout="1s", home=str(self.dir / "data"))
        (self.dir / "config.json").write_text(json.dumps(config))
        with open(self.dir / "setup.log", "w") as out:
            subprocess.run([self.bin / "sequencer_service", "setup", self.dir / "data", "--config",
                            self.dir / "config.json", "--funding-public-key", FUNDING_KEY, "--create-channel"],
                           stdout=out, stderr=out, check=True)
        self.log = open(self.dir / "sequencer.log", "w")
        self.process = subprocess.Popen(
            [self.bin / "sequencer_service", "start", self.dir / "data", "--rpc-listen-address",
             f"127.0.0.1:{args.port}", "--metrics-listen-address", f"127.0.0.1:{args.port + 3}"],
            stdout=self.log, stderr=self.log, env={**os.environ, "RUST_LOG": "warn"})

    def listens(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"the sequencer ended: see {self.dir}/sequencer.log")
        with socket.socket() as probe:
            return probe.connect_ex(("127.0.0.1", self.args.port)) == 0

    def wallet(self, name, keys):
        """A wallet with these keys. Returns its directory and accounts."""
        home = self.args.dir / "wallets" / name
        home.mkdir(parents=True, mode=0o700)
        config = json.loads((self.args.lez / "lez/wallet/configs/debug/wallet_config.json").read_text())
        config["sequencer"]["sequencer_addr"] = f"http://127.0.0.1:{self.args.port}"
        config.update(seq_poll_timeout="1s", seq_poll_max_retries=120, seq_tx_poll_max_blocks=120)
        (home / "wallet_config.json").write_text(json.dumps(config))
        env = {**os.environ, "LEE_WALLET_HOME_DIR": str(home), "LEE_WALLET_PASSWORD": ""}
        accounts = []
        for key in keys:
            done = subprocess.run([self.bin / "wallet", "account", "import", "public", "--secret", key], env=env,
                                  capture_output=True, text=True)
            found = re.search(r"Public/(\w+)", done.stdout + done.stderr)
            if done.returncode or not found:
                raise RuntimeError(f"wallet {name}: {done.stdout} {done.stderr}")
            accounts.append(found.group(1))
        return home, accounts


def connections(ports):
    """How many are connected to local ports."""
    lines = (line.split() for line in Path("/proc/net/tcp").read_text().splitlines()[1:])
    return sum(line[3] == "01" and int(line[1].split(":")[1], 16) in ports for line in lines)


def memory():
    """What all of this uses, in GB: each page once."""
    total = 0
    for process in Path("/proc").iterdir():
        try:
            if process.name.isdigit() and re.search(rb"logos|sequencer_service", (process / "cmdline").read_bytes()):
                total += int(re.search(r"Pss:\s+(\d+)", (process / "smaps_rollup").read_text()).group(1))
        except (OSError, AttributeError):
            pass
    return round(total / 1e6, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ["dir", "lez", "logosctl", "devnet"]:
        parser.add_argument(f"--{name}", type=lambda path: Path(path).resolve(), required=True)
    for name, default in [("seats", 16), ("threshold", 11), ("secrets", 64), ("port", 3100), ("at-once", 4)]:
        parser.add_argument(f"--{name}", type=int, default=default)
    parser.add_argument("--lockbox", type=lambda path: Path(path).resolve(), help="lockbox-demo's path")
    parser.add_argument("--auction", type=lambda path: Path(path).resolve(), help="auction-deploy's path")
    parser.add_argument("--keep", action="store_true", help="leave everything running at the end")
    parser.add_argument("--guests", type=int, default=0, help="funded accounts for apps to join with")
    parser.add_argument("packages", nargs="+", type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    args.dir.mkdir(parents=True)
    running, processes, daemons = [], [], []
    try:
        run(args, processes, daemons)
        log("all done")
        if args.keep:
            log("everything keeps running until this is interrupted")
            signal.pause()
    finally:
        with ThreadPoolExecutor(8) as pool:
            for stopping in [pool.submit(daemon.stop) for daemon in daemons]:
                if stopping.exception():
                    log(f"did not stop: {str(stopping.exception())[:200]}")
        for process in processes:
            process.terminate()


def run(args, processes, daemons):
    lez = Lez(args)
    processes.append(lez.process)
    keys = [secrets.token_hex(32) for _ in range(args.seats)]
    # The lockbox's users, and who deploys the auction, pay from an account of their own: the operator's is busy with
    # beacon values.
    users = [secrets.token_hex(32)] if args.lockbox or args.auction else []
    guests = [secrets.token_hex(32) for _ in range(args.guests)]
    until("the sequencer listens", 60, lez.listens, 0.3)
    operator, accounts = lez.wallet("operator", [PAYER_SECRET, *keys, *users, *guests])
    wallets = [lez.wallet(f"warden-{index}", [key])[0] for index, key in enumerate(keys)]
    log("LEZ is up")

    env = {**os.environ, "LEE_WALLET_HOME_DIR": str(operator), "LEE_WALLET_PASSWORD": ""}
    devnet_log = args.dir / "devnet.log"
    with open(devnet_log, "w") as out:
        processes.append(subprocess.Popen(
            [args.devnet, PAYER, str(args.seats), str(args.threshold), str(300_000_000_000), *accounts[1:]],
            env=env, stdout=out, stderr=out))
    registry = ThreadingHTTPServer(("127.0.0.1", args.port + 1), Registry)
    threading.Thread(target=registry.serve_forever, daemon=True).start()

    nodes = []
    for index in range((args.seats + WARDENS_PER_NODE - 1) // WARDENS_PER_NODE):
        node = Daemon(args, f"node-{index}")
        daemons.append(node)
        node.start("delivery_module")
        port = args.port + 10 + index
        config = {**NETWORK, "numShardsInNetwork": 8, "listenAddress": "127.0.0.1", "tcpPort": port,
                  "relay": True, "store": True, "filter": False, "lightpush": False, "staticnodes": nodes,
                  # All of them have one address, and a node would keep five.
                  "colocationLimit": 0,
                  "peerExchange": False, "storeMessageDbUrl": f"sqlite://{node.dir}/store.sqlite3"}
        node.call("delivery_module", "createNode", "str:" + json.dumps(config))
        node.call("delivery_module", "start")
        peer = node.call("delivery_module", "getNodeInfo", "PeerId")["value"]
        nodes.append(f"/ip4/127.0.0.1/tcp/{port}/p2p/{peer}")
    log("the delivery network and the contact registry are up")

    wardens = [Warden(args, i, hex_account(account), wallets[i], nodes[i % len(nodes)])
               for i, account in enumerate(accounts[1:args.seats + 1])]
    daemons.extend(wardens)
    with ThreadPoolExecutor(args.at_once) as pool:
        list(pool.map(Warden.up, wardens))
    log(f"{len(wardens)} wardens have their modules, in {memory()} GB")

    def deployed():
        if processes[1].poll() is not None:
            raise RuntimeError(f"wardens-devnet: {devnet_log.read_text()[-1500:]}")
        return re.search(r"devnet: (\w+)", devnet_log.read_text())
    program = until("the program is deployed", 600, deployed).group(1)
    log(f"the program is {program}")
    auction = deploy_auction(args, lez, users[0], program) if args.auction else None
    for index, key in enumerate(guests):
        guest(args, lez, index, key, accounts[len(accounts) - len(guests) + index], program, nodes[0], auction)

    def join(warden):
        warden.wardens("configure", "str:" + json.dumps(
            {"program": program, "account": warden.account, "times": TIMES}))
        until(f"{warden.name} is in the chat", 300, warden.ready)
    with ThreadPoolExecutor(args.at_once) as pool:
        list(pool.map(join, wardens))
    ports = range(args.port + 10, args.port + 10 + len(nodes))
    links = len(nodes) * (len(nodes) - 1) // 2
    until("every warden is connected", 120, lambda: connections(ports) >= args.seats + links)
    log("all wardens are in the chat")
    # One after another: each changes the pool that the next one's proof is about.
    for warden in wardens:
        warden.finish(warden.wardens("register_warden", f"str:{BOND}")["job"])
    log("all wardens are registered")

    first = wardens[0]
    recipient = first.wardens("status")["node"]["recipient_key"]
    until("the cohort has formed", 1800, lambda: any(
        (warden.cohort() or {}).get("phase") == "open" for warden in wardens[:3]), 5)
    log("the cohort has formed")

    app = None
    if args.lockbox:
        app = Lockbox(args, lez, users[0], program, recipient)
        processes.append(app.process)
        requested = app.boxes()
    else:
        jobs = [first.wardens("request_secret", "str:" + json.dumps(
            {"actions": ["release", "derive"], "recipient": recipient, "value": "1000",
             "context": number.to_bytes(32, "big").hex()}))["job"] for number in range(args.secrets)]
        requested = [first.finish(job, 1800)["id"] for job in jobs]
    asked = time.monotonic()
    log(f"{len(requested)} secrets are requested")

    said = {}

    def progress():
        for warden in wardens:
            status = warden.wardens("status")
            for event in status["events"] or []:
                key = (warden.index, event["at"], event["what"])
                if key not in said:
                    said[key] = True
                    log(f"{warden.name}: {event['what'][:300]}")
            if status["error"]:
                log(f"{warden.name}: error: {status['error'][:300]}")
        cohort = first.cohort()
        if cohort:
            log(f"in the group: {[(w.cohort() or {}).get('in_group') for w in wardens]}; active {cohort['active']}, "
                f"waiting {cohort['waiting']}, run {cohort['run']}")
        return cohort and cohort["active"] == args.secrets
    until("the secrets are active", 7200, progress, 20)
    found = [first.wardens("secret", f"str:{secret}")["state"] for secret in requested]
    assert all(state["state"] == "active" for state in found), found
    assert len({state["key"] for state in found}) == len(found), "each has a key of its own"
    runs = first.wardens("cohort", 0)["runs"]
    log(f"{len(found)} secrets are active, {time.monotonic() - asked:.0f} s after they were requested, in {runs} runs; "
        f"{memory()} GB")

    def holds(warden):
        return list((warden.dir / "core").rglob("batch-0-*"))
    until("every warden has its shares", 600, lambda: all(map(holds, wardens)), 5)
    log("every warden has its shares")

    last = wardens[-1]
    last.stop()
    last.up(install=False)
    until(f"{last.name} is back in the chat", 300, last.ready)
    log(f"{last.name} has restarted, and lost its groups")
    until("it is let back in", 1800, lambda: (last.cohort() or {}).get("in_group") == args.seats, 5)
    log(f"{last.name} was let back into the group")
    release(args, first, wardens[1], requested[0], app)


class Lockbox:
    """lockbox-demo, for the users of the example application."""
    def __init__(self, args, lez, key, program, recipient):
        self.args, self.log = args, args.dir / "lockbox.log"
        self.go = args.dir / "lockbox-go"
        home, [account] = lez.wallet("lockbox", [key])
        env = {**os.environ, "LEE_WALLET_HOME_DIR": str(home), "LEE_WALLET_PASSWORD": ""}
        with open(self.log, "w") as out:
            self.process = subprocess.Popen(
                [args.lockbox, account, program, recipient, str(args.secrets), self.go], env=env, stdout=out,
                stderr=out)

    def said(self, pattern):
        if self.process.poll() not in (None, 0):
            raise RuntimeError(f"lockbox-demo: {self.log.read_text()[-1500:]}")
        return re.findall(pattern, self.log.read_text(), re.M)

    def boxes(self):
        found = until("the boxes are open", 1800, lambda: (
            lambda boxes: len(boxes) == self.args.secrets and boxes)(self.said(r"^box \d+: (\w+)$")), 5)
        log(f"the lockbox has opened {len(found)} boxes, whose keys the wardens are to make")
        return found

    def use(self):
        """Has the boxes used. Returns the box that is released to the recipient."""
        self.go.touch()
        released = until("the lockbox has a box released", 3600, lambda: self.said(r"^released: (\w+)$"), 5)[0]
        for line in self.said(r"^box \d+ .*"):
            log(f"lockbox: {line}")
        return released

    def finish(self):
        until("the lockbox is done", 1800, lambda: self.said(r"^lockbox: done$"), 5)
        assert self.process.wait(60) == 0, self.log.read_text()[-1500:]
        log("the lockbox's owner has cancelled the last box")


def deploy_auction(args, lez, key, program):
    """Has auction-deploy put the auction program on LEZ. Returns its id."""
    home, [account] = lez.wallet("auction", [key])
    env = {**os.environ, "LEE_WALLET_HOME_DIR": str(home), "LEE_WALLET_PASSWORD": ""}
    done = subprocess.run([args.auction, account, program], env=env, capture_output=True, text=True, timeout=300)
    found = re.search(r"^auction: (\w+)$", done.stdout, re.M)
    if done.returncode or not found:
        raise RuntimeError(f"auction-deploy: {(done.stdout + done.stderr)[-1500:]}")
    log(f"the auction program is {found.group(1)}")
    return found.group(1)


def guest(args, lez, index, key, account, program, node, auction):
    """A funded account with a wallet of its own, and what an app needs to join this network with it."""
    home, _ = lez.wallet(f"guest-{index}", [key])
    folder = args.dir / f"guest-{index}"
    folder.mkdir()
    delivery = folder / "delivery.json"
    delivery.write_text(json.dumps({"mode": "Core", "messagingOverrides": {
        **NETWORK, "numShardsInCluster": 8, "entryNodes": [node], "storenode": node}}))
    found = {
        "wallet": {"config": str(home / "wallet_config.json"), "storage": str(home / "storage.json"), "password": ""},
        "configure": {"program": program, "account": hex_account(account), "times": TIMES},
        "env": {"LOGOS_CHAT_CONTACT_REGISTRY_URL": f"http://127.0.0.1:{args.port + 1}",
                "LOGOS_CHAT_DELIVERY_CONFIG_PATH": str(delivery)},
    }
    if auction:
        found["auction"] = {"program": auction, "account": hex_account(account)}
    (folder / "guest.json").write_text(json.dumps(found, indent=2))
    log(f"guest {index}: account {account}, in {folder}/guest.json")


def release(args, recipient, other, secret, app):
    """The first warden raises the events and is the recipient. Another makes the dossier, and a third audits with it.
    With the lockbox, the lockbox raises them."""
    asked = time.monotonic()
    dossier = args.dir / "dossier"
    saved = other.finish(other.wardens("save_dossier", f"str:{secret}", f"str:{dossier}")["job"])
    log(f"{other.name} made a dossier of {saved['bytes']} bytes")

    def audit(warden, path, expected, unknown):
        found = warden.finish(warden.wardens("audit", f"str:{secret}", f"str:{path}")["job"])
        left = [check["name"] for check in found["checks"] if check["finding"] != "passed"]
        assert found["finding"] == expected and left == unknown, json.dumps(found, indent=1)
        log(f"{warden.name} audits it: {found['finding']}, and cannot tell {left}")

    def raise_event(action, done, **more):
        sent = {"secret": secret, "action": action, **more}
        number = recipient.finish(recipient.wardens("raise_event", "str:" + json.dumps(sent))["job"])["number"]
        return until(f"event {number} is {'over' if done else 'served'}", 1800, lambda: (
            lambda found: (found["done"] or not done and len(found["parts"]) >= args.threshold) and found)(
                recipient.wardens("event", number)), 5)

    audit(other, dossier, "passed", ["opened"])
    if app:
        assert app.use() == secret
        number = recipient.wardens("secret", f"str:{secret}")["lastEvent"]
        served = until(f"event {number} is served", 1800, lambda: (
            lambda found: len(found["parts"]) >= args.threshold and found)(recipient.wardens("event", number)), 5)
        log(f"{len(served['parts'])} wardens gave their shares to the lockbox's recipient, "
            f"{time.monotonic() - asked:.0f} s after the audit")
    else:
        # Any point will do.
        derived = raise_event("derive", True, point=recipient.wardens("status")["node"]["share_key"])
        log(f"a derived value has its {len(derived['parts'])} parts")
        served = raise_event("release", False)
        log(f"{len(served['parts'])} wardens gave their shares, {time.monotonic() - asked:.0f} s after the audit")
    out = args.dir / "released-secret"
    opened = recipient.finish(recipient.wardens("open_release", f"str:{secret}", "str:", f"str:{out}")["job"])
    assert opened["opened"] and out.stat().st_size == 32 and out.stat().st_mode & 0o77 == 0, opened
    log("the recipient has opened the release, from what is on LEZ")
    until("the release is over", 1800, lambda: recipient.wardens("secret", f"str:{secret}")["state"]["state"] == "over", 5)
    audit(recipient, dossier, "passed", [])
    audit(other, "", "passed", ["opened"])
    if app:
        app.finish()


if __name__ == "__main__":
    sys.exit(main())
