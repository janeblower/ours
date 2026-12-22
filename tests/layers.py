#!/usr/bin/env python3
"""Check the layers: the libraries under libs/ depend on no workspace crate outside libs/, the
contract ours-api on libs/ and a few external crates, the kernel on ours-api, shared runtime services and libs/,
no module on the kernel, the modules are the crates under modules/ and are named ours-mod-*, and
the crates of the sing-box configuration model do not come back, and ours-config builds on ours-api. A module
depends on another module only through the list of allowed edges (the order between modules is
their `requires`, which the kernel checks), and no crate outside modules/ and app/ depends on a
module.
quinn is reached through ours-quic and rustls through the TLS crates.
The sans-IO codecs in ours-wire take no tokio, and destinations are read and written by ours-wire
and the contract's bridge to it, not by the modules or the shared crates.
That a module requires the modules its crate depends on is a test of the binary's module list.
A crate whose tests are one binary (`tests/main.rs`) declares every file of tests/ there or as a
target of its own: with `autotests = false` Cargo would skip a forgotten one silently."""
import json
import re
from pathlib import Path
import subprocess
import sys


# The only edges from a module to another module's crate, each with its reason. Modules otherwise
# take what a lower module offers from the services and extensions the kernel hands them. The list
# may only shrink: a new entry is the user's decision, recorded in the refactor's journal.
MODULE_EDGES = {
    ("ours-mod-clients", "ours-mod-wireguard"):
        "client configurations are read and written in the endpoint's wg-quick format and options:"
        " a shared configuration format, not a link at run time",
}


def check_module_edges(metadata, members, root):
    """A module depends on another module's crate only through MODULE_EDGES."""
    modules = root / "modules"
    edges = set()
    for package in metadata["packages"]:
        source = package["name"]
        if not members[source].is_relative_to(modules):
            continue
        for dependency in package["dependencies"]:
            target = dependency["name"]
            if dependency["kind"] == "dev" or target not in members:
                continue
            if members[target].is_relative_to(modules):
                edges.add((source, target))
    violations = [f"{source} -> {target} (a module depends on another module; not in MODULE_EDGES)"
                  for source, target in sorted(edges - MODULE_EDGES.keys())]
    violations += [f"{source} -> {target} is in MODULE_EDGES but is not an edge (remove it)"
                   for source, target in sorted(MODULE_EDGES.keys() - edges)]
    return violations


def check_outside_modules(metadata, members, root):
    """No crate outside modules/ and app/ depends on a module."""
    modules, app = root / "modules", root / "app"
    violations = []
    for package in metadata["packages"]:
        source = package["name"]
        if members[source].is_relative_to(modules) or members[source].is_relative_to(app):
            continue
        for dependency in package["dependencies"]:
            target = dependency["name"]
            if dependency["kind"] != "dev" and target in members and members[target].is_relative_to(modules):
                violations.append(f"{source} -> {target} (a crate outside modules/ and app/ depends on a module)")
    return sorted(set(violations))


# Shared crates that read the configuration; the list may only shrink.
CONFIG_READERS = {
    "ours-dns-types", "ours-http", "ours-http-config", "ours-proto", "ours-quic", "ours-route-api",
    "ours-tls-options",
}


def check_config_readers(metadata, members, root):
    violations = []
    readers = set()
    for package in metadata["packages"]:
        name = package["name"]
        location = members[name]
        if name in {"ours-kernel", "ours-native-config"} or location.is_relative_to(root / "modules") or location.is_relative_to(root / "app"):
            continue
        if any(d["name"] == "ours-config" and d["kind"] != "dev" for d in package["dependencies"]):
            readers.add(name)
            if name not in CONFIG_READERS:
                violations.append(f"{name} -> ours-config (not in CONFIG_READERS)")
    for name in sorted(CONFIG_READERS - readers):
        violations.append(f"{name} is in CONFIG_READERS but does not depend on ours-config (remove it)")
    return violations


# The binary's multiplexer features and the feature of the mux module each switches on.
MUX_FEATURES = {
    "mux-smux": "smux", "mux-yamux": "yamux", "mux-h2": "h2mux",
    "mux-xray": "cool", "mux-brutal": "brutal", "mux-padding": "padding",
}


def check_mux_features(metadata):
    """The binary switches on the multiplexers, one feature of the mux module per feature of its
    own; a protocol takes them through the contract and gates only its own code. The mux module
    takes ours-h2 only for h2mux."""
    packages = {package["name"]: package for package in metadata["packages"]}
    mux = packages["ours-mod-mux"]
    violations = []
    for package in metadata["packages"]:
        if package["name"] == "ours":
            continue
        for d in package["dependencies"]:
            if d["name"] == "ours-mod-mux" and d["kind"] is None:
                violations.append(f"{package['name']} -> ours-mod-mux: only the binary builds the multiplexers in")
    features = packages["ours"]["features"]
    for feature, own in MUX_FEATURES.items():
        members = set(features.get(feature, ()))
        for member in ("dep:ours-mod-mux", f"ours-mod-mux/{own}"):
            if member not in members:
                violations.append(f"binary feature {feature} does not enable {member}")
    h2 = [d for d in mux["dependencies"] if d["name"] == "ours-h2" and d["kind"] is None]
    if not h2 or not all(d["optional"] for d in h2):
        violations.append("ours-mod-mux -> ours-h2 is not optional (only the h2mux feature needs it)")
    for feature, members in mux["features"].items():
        if feature != "h2mux" and any(member in {"dep:ours-h2", "ours-h2"} for member in members):
            violations.append(f"ours-mod-mux feature {feature} enables ours-h2 (only h2mux does)")
    own = set(mux["features"]) - {"default"}
    if set(mux["features"].get("default", ())) != own:
        violations.append("ours-mod-mux default features are not all of its features")
    return violations


def check_cache_features(metadata):
    """The binary builds the cache file's storage in: its cache feature switches on the storage and
    the subscriptions saved beside it. A module takes the cache file through the contract."""
    packages = {package["name"]: package for package in metadata["packages"]}
    violations = []
    for package in metadata["packages"]:
        if package["name"] == "ours":
            continue
        for d in package["dependencies"]:
            if d["name"] == "ours-mod-cache" and d["kind"] is None:
                violations.append(f"{package['name']} -> ours-mod-cache: only the binary builds the cache file in")
        for feature, members in package["features"].items():
            if any(member.split("/")[0].rstrip("?") == "ours-mod-cache" for member in members):
                violations.append(f"{package['name']} feature {feature} enables a feature of ours-mod-cache"
                                  " (only the binary does)")
    members = set(packages["ours"]["features"].get("cache", ()))
    for member in ("ours-mod-cache/persistence", "ours-mod-subscriptions/cache"):
        if member not in members:
            violations.append(f"binary feature cache does not enable {member}")
    return violations


def check_transport_features(metadata):
    """The transport contract takes ours-quic only for its quic feature, and ours-proto takes the
    transport contract only for its h2 tunnel and the carrier of VLESS and Trojan, and ours-h2 only
    for the tunnel and the decoy: a protocol over a plain transport builds neither."""
    packages = {package["name"]: package for package in metadata["packages"]}
    violations = []
    for crate, dependency, gates in (
        ("ours-transport-api", "ours-quic", {"quic"}),
        ("ours-proto", "ours-transport-api", {"h2", "carrier"}),
        ("ours-proto", "ours-h2", {"h2", "decoy"}),
    ):
        package = packages[crate]
        named = " or ".join(sorted(gates))
        found = [d for d in package["dependencies"] if d["name"] == dependency and d["kind"] is None]
        if not found or not all(d["optional"] for d in found):
            violations.append(f"{crate} -> {dependency} is not optional (only the {named} feature needs it)")
        for feature, members in package["features"].items():
            if feature not in gates and any(member in {f"dep:{dependency}", dependency} for member in members):
                violations.append(f"{crate} feature {feature} enables {dependency} (only {named} does)")
    return violations


# The crates that may depend on QUIC and TLS directly; everything else names their types through
# them. quinn is the workspace's fork: tests, too, reach it through ours-quic. rustls is the
# TLS stack: only builds are held to it, tests build their own servers.
QUIC_CRATES = {"quinn", "quinn-proto", "h3-quinn"}
QUIC_OWNERS = {"ours-quic", "ours-quinn-ext"}
TLS_CRATES = {"rustls", "tokio-rustls"}
TLS_OWNERS = {"ours-tls13", "ours-mod-tls", "ours-quic"}

# Edges to those crates outside their owners, each with its reason and the features that enable it.
QUIC_EXCEPTIONS = {}


def check_quinn_behind_quic(metadata):
    """quinn, quinn-proto and h3-quinn only under ours-quic and ours-quinn-ext; rustls and
    tokio-rustls only under ours-tls13, ours-mod-tls and ours-quic."""
    violations, seen = [], set()
    for package in metadata["packages"]:
        source = package["name"]
        for dependency in package["dependencies"]:
            target = dependency["name"]
            if target in QUIC_CRATES and source not in QUIC_OWNERS:
                exception = QUIC_EXCEPTIONS.get((source, target))
                if exception is None:
                    violations.append(f"{source} -> {target} (quinn is reached through ours-quic)")
                    continue
                seen.add((source, target))
                gates = exception[0]
                if dependency["kind"] is not None or not dependency["optional"]:
                    violations.append(f"{source} -> {target} is not an optional normal dependency (only {' or '.join(sorted(gates))} needs it)")
                for feature, members in package["features"].items():
                    if feature not in gates and any(m in {f"dep:{target}", target} for m in members):
                        violations.append(f"{source} feature {feature} enables {target} (only {' or '.join(sorted(gates))} does)")
            if target in TLS_CRATES and source not in TLS_OWNERS and dependency["kind"] != "dev":
                violations.append(f"{source} -> {target} (rustls is reached through ours-tls13, ours-mod-tls or ours-quic)")
    for source, target in sorted(QUIC_EXCEPTIONS.keys() - seen):
        violations.append(f"{source} -> {target} is in QUIC_EXCEPTIONS but is not an edge (remove it)")
    return violations


# Functions that read or write a destination on their own: a module or a shared crate calls
# `ours_api::Destination` and `ours_wire::addr` instead and only words their errors.
ADDRESS_CODECS = {
    "read_address", "write_address", "read_destination", "write_destination", "read_socksaddr",
    "write_socksaddr", "socksaddr_len", "address_len", "destination_len", "decode_address",
    "host_port", "parse_host_port", "parse_address", "split_host_port", "parse_host",
}

# Functions of those names that are not a destination's codec, each with its reason.
ADDRESS_CODEC_EXCEPTIONS = {
    ("modules/config/subscriptions/src/url.rs", "split_host_port"):
        "net/url's authority of a share link, not a destination",
    ("modules/protocols/hysteria2/src/options.rs", "parse_host"):
        "net/url's check of the masquerade URL in the options",
}


def check_address_codecs(root):
    """No module or shared crate other than the contract has its own destination codec."""
    violations, seen = [], set()
    pattern = re.compile(r"\bfn\s+(" + "|".join(sorted(ADDRESS_CODECS)) + r")\b")
    for top in ("modules", "crates"):
        for source in sorted((root / top).rglob("*.rs")):
            path = source.relative_to(root).as_posix()
            if path.startswith("crates/api/") or "/target/" in path:
                continue
            for name in pattern.findall(source.read_text()):
                if (path, name) in ADDRESS_CODEC_EXCEPTIONS:
                    seen.add((path, name))
                else:
                    violations.append(f"{path} has `fn {name}` (destinations are read and written by ours-wire through ours_api::Destination)")
    for path, name in sorted(set(ADDRESS_CODEC_EXCEPTIONS) - seen):
        violations.append(f"stale address codec exception: {path} `fn {name}`")
    return violations


def check_wire_without_tokio(metadata):
    """The codecs in ours-wire are sans-IO: neither the crate nor a workspace crate under it,
    tests included, takes tokio."""
    packages = {package["name"]: package for package in metadata["packages"]}
    seen, todo = set(), ["ours-wire"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for dependency in packages[name]["dependencies"]:
            if dependency["name"] == "tokio":
                return [f"ours-wire takes tokio through {name} (the codecs are sans-IO)"]
            if dependency["name"] in packages and (name == "ours-wire" or dependency["kind"] != "dev"):
                todo.append(dependency["name"])
    return []


# The external crates every build has: the contract's own and those of the libraries under it.
API_EXTERNAL = {"arc-swap", "tokio", "tracing", "bytes", "libc", "rustix", "socket2"}


def check_api_externals(metadata, members):
    """The contract and the workspace crates it builds on take no external crate outside
    API_EXTERNAL; a proc-macro runs at build time and ends up in no build."""
    packages = {package["name"]: package for package in metadata["packages"]}
    violations, seen, todo = [], set(), ["ours-api"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if any("proc-macro" in target["kind"] for target in packages[name].get("targets", ())):
            continue
        for dependency in packages[name]["dependencies"]:
            if dependency["kind"] == "dev":
                continue
            if dependency["name"] in members:
                todo.append(dependency["name"])
            elif dependency["name"] not in API_EXTERNAL:
                violations.append(f"{name} -> {dependency['name']} (an external crate the contract"
                                  " brings into every build; not in API_EXTERNAL)")
    return sorted(set(violations))


def main():
    root = Path(__file__).resolve().parents[1]
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout)
    libs = root / "libs"
    members = {package["name"]: Path(package["manifest_path"]).parent for package in metadata["packages"]}
    violations = []
    for package in metadata["packages"]:
        if not members[package["name"]].is_relative_to(libs):
            continue
        for dependency in package["dependencies"]:
            location = members.get(dependency["name"])
            if location is not None and not location.is_relative_to(libs):
                kind = dependency["kind"] or "normal"
                violations.append(f"{package['name']} -> {dependency['name']} ({kind})")
    kernel_allowed = {"ours-api", "ours-config", "ours-runtime"}
    runtime_allowed = {"ours-api"}
    api_implementation = {"ours-net-info", "ours-sniff", "ours-tls13"}
    app = root / "app"
    modules = root / "modules"
    for name, location in members.items():
        if location.is_relative_to(modules) != name.startswith("ours-mod-"):
            violations.append(f"{name} at {location.relative_to(root)} (modules are the ours-mod-* crates under modules/)")
    for package in metadata["packages"]:
        for dependency in package["dependencies"]:
            if dependency["kind"] == "dev":
                continue
            location = members.get(dependency["name"])
            if location is None:
                continue
            if package["name"] == "ours-api" and not location.is_relative_to(libs):
                violations.append(f"ours-api -> {dependency['name']} (the contract depends on a module)")
            if package["name"] == "ours-api" and dependency["name"] in api_implementation:
                violations.append(f"ours-api -> {dependency['name']} (runtime implementation in the contract)")
            allowed = kernel_allowed if package["name"] == "ours-kernel" else runtime_allowed
            if package["name"] in {"ours-kernel", "ours-runtime"} and not location.is_relative_to(libs) and dependency["name"] not in allowed:
                violations.append(f"{package['name']} -> {dependency['name']} (depends on a module or auxiliary crate)")
            if dependency["name"] == "ours-kernel" and not members[package["name"]].is_relative_to(app):
                violations.append(f"{package['name']} -> ours-kernel (a module depends on the kernel)")
    violations += check_api_externals(metadata, members)
    violations += check_outside_modules(metadata, members, root)
    violations += check_module_edges(metadata, members, root)
    contract = members["ours-api"] / "src"
    if (contract / "metrics.rs").exists() or "mod metrics" in (contract / "lib.rs").read_text():
        violations.append("ours-api has a metrics module (the counters live in libs/metrics)")
    for source, pattern in (("route.rs", r"\bfn\s+(walk|step)\b"),
                            ("rules.rs", r"\b(struct|enum)\s+(Written|Detached)\b")):
        found = re.search(pattern, (contract / source).read_text())
        if found:
            violations.append(f"ours-api {source} has `{found.group(0)}` (the rule walk and written conditions live in crates/route-api)")
    if (contract / "options").exists() or re.search(r"\bstruct\s+\w+Options\b", (contract / "options.rs").read_text()):
        violations.append("ours-api has an option struct (the structs live in crates/config)")
    if re.search(r"^pub (fn|const) ", (contract / "config.rs").read_text(), re.M):
        violations.append("ours-api config.rs has a parsing helper (the helpers live in crates/config)")
    for source in sorted((members["ours-config"] / "src").rglob("*.rs")):
        if re.search(r"^\s*pub\s+use\s+ours_api\b", source.read_text(), re.M):
            violations.append(f"{source.relative_to(root)} re-exports ours_api (consumers name the contract's types themselves)")
    # The sing-box model and its converter are gone: nothing brings them back as a crate.
    if "ours-singbox-convert" in members:
        violations.append("ours-singbox-convert (the sing-box configuration model is not a crate any more)")
    # The configuration is parsed above the contract: ours-config builds on ours-api and libs/, never the other way.
    for package in metadata["packages"]:
        for dependency in package["dependencies"]:
            location = members.get(dependency["name"])
            if package["name"] == "ours-api" and dependency["name"] == "ours-config":
                violations.append("ours-api -> ours-config (the contract is ordered before the configuration)")
            if package["name"] == "ours-config" and location is not None and dependency["name"] != "ours-api" and not location.is_relative_to(libs):
                violations.append(f"ours-config -> {dependency['name']} (the configuration depends on the contract and libs/ only)")
    violations += check_config_readers(metadata, members, root)
    violations += check_mux_features(metadata)
    violations += check_cache_features(metadata)
    violations += check_transport_features(metadata)
    violations += check_wire_without_tokio(metadata)
    violations += check_quinn_behind_quic(metadata)
    violations += check_address_codecs(root)
    violations += check_test_files(metadata)
    for violation in violations:
        print(f"layer violation: {violation}", file=sys.stderr)
    return 1 if violations else 0


def check_test_files(metadata):
    violations = []
    for package in metadata["packages"]:
        targets = {Path(t["src_path"]) for t in package["targets"] if "test" in t["kind"]}
        main = Path(package["manifest_path"]).parent / "tests" / "main.rs"
        if main not in targets:
            continue
        declared = set(re.findall(r"^mod (\w+);", main.read_text(), re.M))
        for path in sorted(main.parent.glob("*.rs")):
            if path not in targets and path.stem not in declared:
                violations.append(f"{package['name']}: tests/{path.name} is in no test target (a `mod` line in tests/main.rs)")
    return violations


if __name__ == "__main__":
    sys.exit(main())
