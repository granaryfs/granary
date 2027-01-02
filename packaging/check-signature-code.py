#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check which GranaryFS functions of a built program can reach signature code that they must not use.

  python3 -I packaging/check-signature-code.py PROGRAM... -- COMMAND...

COMMAND is the build that made the programs. It runs once more with two more
linker options, which keep the linker's references and its map of the program.
The program of that second link must load the same code and data. Afterwards the
released programs are back in their place.

From each signature function, the check follows the references backwards and
stops at the first GranaryFS function on each path. ALLOWED and KNOWN below hold
the callers. Any other caller fails, and so does an entry without a caller.
Ed25519 and RSA always need an entry. ECDSA, ML-DSA and the code that all
algorithms share need one only if a path reaches them without rustls,
rustls-webpki or rcgen.

References from data count as much as calls. A trait object names its functions
in a table, and rustls names its algorithms in lists, so a path may lead through
data that has no name. Two kinds of references are left out. The unwinder's
tables name nearly every function. A jump table names places inside the function
that reads it. A table that names the start of a function counts.

A function that the compiler inlined counts as a part of its caller, so a listed
caller also covers the functions inside it.

The check cannot see a curve or a parameter set. Below rustls, rustls-webpki and
rcgen, P-256 and P-521 look like P-384, and ML-DSA-44 and ML-DSA-65 look like
ML-DSA-87. It also misses a new algorithm constant inside an allowed caller. It
knows four functions of AWS-LC that sign and verify, and does not look further
into that C code, whose shared tables name every algorithm. If a GranaryFS
function calls through a pointer or a trait object that it was given, the caller
is the function that named the target, not the one that calls it. Signature code
that SIGNATURE_CODE does not name stays unseen.
"""

from bisect import bisect_right
from collections import defaultdict
from filecmp import cmp
from itertools import pairwise
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

# The signature code of aws-lc-rs and the functions that accept or make keys of
# several types. A wrapper can be inlined into its caller, so most rows name a
# whole module. Below them, every algorithm signs and verifies through the same
# four functions of aws_lc_rs::evp_pkey. They can be inlined too, and then only
# their calls of AWS-LC are left.
SIGNATURE_CODE = re.compile(r"""[<&]*(?:
    aws_lc_rs::(?:ec|ed25519|pqdsa|rsa)::
    | aws_lc_rs::signature::parse_public_key$
    | aws_lc_rs::ptr::ManagedPointer>::(?:sign|sign_digest|verify|verify_digest_sig)$
    | aws_lc_\w+_EVP_(?:DigestSign|DigestVerify|PKEY_sign|PKEY_verify)$
    | rcgen::key_pair::KeyPair>::(?:from_|generate)
    | rustls::crypto::aws_lc_rs::(?:default_provider$|SUPPORTED_SIG_ALGS$|sign::(?:any_|Ed25519|Rsa))
    | rustls::crypto::ring::(?:default_provider$|SUPPORTED_SIG_ALGS$|sign::)
    | (?:ring::(?:ec|ed25519|rsa|signature)|webpki::ring_algs)::
)""", re.VERBOSE)
# ECDSA and ML-DSA use the same functions for every curve and size, and all
# algorithms share the functions below them. The allowed P-384 and ML-DSA-87
# reach them through these crates. So only a caller that gets there without them
# counts.
SHARED_CODE = re.compile(r"[<&]*(?:aws_lc_rs::(?:ec|pqdsa|ptr)::|aws_lc_\w+_EVP_)")
TLS_CRATES = {"rcgen", "rustls", "webpki"}

CHECK = "<aws_lc_rs::ed25519::EdDSAParameters as aws_lc_rs::signature::VerificationAlgorithm>::verify_sig"
CHECK_DIGEST = "<aws_lc_rs::ed25519::EdDSAParameters as aws_lc_rs::signature::VerificationAlgorithm>::verify_digest_sig"
KEY = "<aws_lc_rs::ed25519::Ed25519KeyPair>::"
LOOPBACK_KEY = "<aws_lc_rs::pqdsa::key_pair::PqdsaKeyPair>::"
SIGN = "<aws_lc_rs::ptr::ManagedPointer>::sign"
SEED = "<aws_lc_rs::ed25519::Seed as aws_lc_rs::encoding::AsBigEndian>::as_be_bytes"
ANY_KEY = "aws_lc_rs::signature::parse_public_key"
PROVIDER = "rustls::crypto::aws_lc_rs::default_provider"
# An allowed caller is a function, or a module that ends in ::, then the crate
# that all its paths must go through and the signature functions that it may
# reach. One of them can be inlined on one machine and not on another, so only an
# entry that reaches none of them is unused.
# The first use is object_store. It offers an RSA signer behind a trait object,
# so each program that makes an object_store client names the signer. Only its
# Google Cloud client signs with it, and this build leaves that client out. The
# callers that build the client also reach the TLS provider of reqwest.
STORE_SIGNER = (
    "<aws_lc_rs::rsa::key::KeyPair>::from_der",
    "<aws_lc_rs::rsa::key::KeyPair>::from_pkcs8",
    "<aws_lc_rs::rsa::key::KeyPair>::public_modulus_len",
    "<aws_lc_rs::rsa::key::KeyPair>::sign",
    "<aws_lc_rs::rsa::signature::RsaSignatureEncoding as aws_lc_rs::rsa::signature::RsaEncoding>::encoding",
)
STORE_CLIENT = (*STORE_SIGNER, PROVIDER)
# gran calls these two methods of its store with a deadline, so the function is the one that waits for them.
STORE_TIMEOUT = ("<tokio::time::timeout::Timeout<<granary_store::backend::GranaryStore<object_store::aws::AmazonS3>"
                 " as granary_core::rootstore::RootStore>::{}> as core::future::future::Future>::poll")
STORE_MODULES = (
    ("granary_store::backend::", "object_store", STORE_SIGNER),
    ("granary_store::http_client::", "", (PROVIDER,)),
)
# The second use is the Ed25519 check of a Nix narinfo signature.
NARINFO_CHECK = (
    ("<granary_artifact_distribution::nix_release::narinfo::NarInfo>::has_trusted_signature", "", (CHECK, CHECK_DIGEST)),
)
ALLOWED = {
    "gran": (
        *STORE_MODULES,
        (STORE_TIMEOUT.format("max_seq"), "object_store", STORE_SIGNER),
        (STORE_TIMEOUT.format("write_hint"), "object_store", STORE_SIGNER),
        ("granary_client::route::open_publish_route_with_client_credential", "object_store", STORE_CLIENT),
    ),
    "granary-server": (
        *STORE_MODULES,
        ("granary_server::authority::content::store::fetch", "object_store", STORE_SIGNER),
        ("granary_server::authority::content::store::scan_pages", "object_store", STORE_SIGNER),
        ("granary_server::config::store_from_env", "object_store", STORE_CLIENT),
        ("granary_server::config::store_from_with", "object_store", STORE_CLIENT),
        # The third use is the ML-DSA-87 key of loopback_identity, inlined into its caller.
        ("granary_server::command_line", "",
         (f"{LOOPBACK_KEY}generate", f"{LOOPBACK_KEY}sign", f"{LOOPBACK_KEY}to_pkcs8v1")),
    ),
    "granary-artifact-nix-check": NARINFO_CHECK,
    "granary-artifact-nix-release": NARINFO_CHECK,
}
# The callers of today that must go: caller, signature function and the issue
# that removes the use. Remove an entry together with its use. Add none.
KNOWN = {
    "gran": {
        ("<granary_net::credential::ClientCertifiedKey>::from_pem", PROVIDER): "#684",
        ("granary_net::crypto_provider", PROVIDER): "#684",
        ("granary_net::tls::client_tls_config", PROVIDER): "#684",
        ("granary_net::tls::server_tls_config", PROVIDER): "#684",
        ("granary_net::connection_card::check_publisher_key", ANY_KEY): "#682",
        ("granary_net::connection_card::check_publisher_key", CHECK): "#682",
        ("granary_net::connection_card::check_publisher_key", CHECK_DIGEST): "#682",
        ("<granary_store::crypto::SigningKey>::from_seed", f"{KEY}from_seed_unchecked"): "#682",
        ("<granary_store::crypto::SigningKey>::from_seed_and_public_key", f"{KEY}from_seed_and_public_key"): "#682",
        ("<granary_store::crypto::SigningKey>::generate", f"{KEY}generate"): "#682",
        ("<granary_store::crypto::SigningKey>::generate", f"{KEY}seed"): "#682",
        ("<granary_store::crypto::SigningKey>::generate", SEED): "#682",
        ("<granary_store::crypto::SigningKey>::sign", SIGN): "#682",
        ("granary_store::crypto::root_check::check_head", CHECK): "#682",
        ("granary_store::crypto::root_check::check_signatures", CHECK): "#682",
        ("granary_store::crypto::root_check::verify_root_signers", CHECK): "#682",
        ("granary_store::crypto::verify", CHECK): "#682",
    },
    "granary-server": {
        ("granary_net::tls::server_tls_config", PROVIDER): "#684",
        ("granary_net::connection_card::check_publisher_key", ANY_KEY): "#682",
        ("granary_net::connection_card::check_publisher_key", CHECK): "#682",
        ("granary_net::connection_card::check_publisher_key", CHECK_DIGEST): "#682",
        ("<granary_store::crypto::SigningKey>::generate", f"{KEY}generate"): "#682",
        ("<granary_store::crypto::SigningKey>::generate", f"{KEY}seed"): "#682",
        ("<granary_store::crypto::SigningKey>::generate", SEED): "#682",
        ("<granary_store::crypto::SigningKey>::sign", SIGN): "#682",
        ("granary_store::crypto::root_check::check_head", CHECK): "#682",
        ("granary_store::crypto::root_check::check_signatures", CHECK): "#682",
        ("granary_store::crypto::root_check::verify_root_signers", CHECK): "#682",
    },
}
NO_CALLER = "no GranaryFS function"

MAP_ENTRY = re.compile(r" (?P<name>\.\S+)?\s+0x(?P<start>[0-9a-f]+)\s+0x(?P<size>[0-9a-f]+) (?P<file>\S.*)")
# The linker stores equal strings and constants once. The map still gives the sizes from before that, so these
# sections seem to cover the next ones. They hold no references.
MERGED = re.compile(r"\.rodata(?:\..*)?\.(?:str|cst)\d+(?:\.\d+)?")
# A tag such as [VARIANT_PCS] or [<other>: 80] can follow the visibility.
SYMBOL = re.compile(
    r"\s*\d+: ([0-9a-f]+)\s+\S+ (FUNC|IFUNC|OBJECT|NOTYPE|TLS|SECTION|FILE)\s+\S+\s+\S+\s+(?:\[[^]]*\]\s+)*"
    r"(\d+|UND|ABS)(?: (\S*)(?: \(\d+\))?)?\s*")
NO_SYMBOL = re.compile(r"\s*|Symbol table '.*' contains \d+ entr(?:y|ies):|\s+Num:\s+Value\s.*")
REFERENCE = re.compile(r"([0-9a-f]{16})  [0-9a-f]{16} (R_\w+) +([0-9a-f]{16}) (\S+) ([+-]) ([0-9a-f]+)\s*$")
CODE = (".text", ".init", ".fini")
CANCELS = (signal.SIGTERM, signal.SIGHUP)
NO_REFERENCE = re.compile(r"\s*$|\s+Offset\s|[0-9a-f]{16}  [0-9a-f]{16} R_\w+_NONE\s")


def run_tool(*command, **options):
    """Return the output of a binutils command."""
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, errors="backslashreplace",
                          env={**os.environ, "LC_ALL": "C"}, **options).stdout


def full_name(symbol):
    """Return a demangled name without crate hashes and closures."""
    return re.sub(r"\[[0-9a-f]+\]|::\{[^{}]*\}", "", symbol).replace("->", "")


def plain_name(symbol):
    """Return a demangled name without crate hashes, closures and generic arguments.

    The type at the start keeps its arguments if only they name a GranaryFS crate.
    """
    name = full_name(symbol)
    # Only a leading <Type>, <Type as Trait> or <<Type as Trait>::Type> stays, without its own arguments.
    kept, depth, allowed, leading = [], 0, len(re.match("<*", name)[0]), 0
    for index, char in enumerate(name):
        depth += char == "<"
        if depth <= allowed:
            kept.append(char)
        if char == ">":
            depth -= 1
            if allowed and not depth:
                leading, leading_kept = index + 1, len(kept)
            allowed = min(allowed, depth)
    if leading and is_granaryfs(name[:leading]) and not is_granaryfs("".join(kept)):
        kept[:leading_kept] = name[:leading]
    return re.sub(r"(::)+", "::", "".join(kept)).rstrip(":")


def crates_of(name):
    """Return the crates of a plain name, which for a trait method are those of its type and of the trait."""
    return re.findall(r"(?:^[<&*(]*| as )(?:(?:mut|dyn|const) )*(\w+)::", name)


def is_granaryfs(name):
    """Check whether a name mentions gran or a granary_* crate."""
    return re.search(r"(?:^|[^\w:])(?:gran|granary_\w+)::", name) is not None


class References:
    """The sections that the linker kept in a program, their names and the references between them."""

    def __init__(self, program, link_map):
        self.sections = self.read_map(link_map)
        self.starts = [start for start, _ in self.sections]
        self.names = self.read_names(program)
        self.sources = self.read_references(program)
        if not any(map(is_granaryfs, (name for names in self.names.values() for name in names))):
            raise ValueError(f"{program.name} names no GranaryFS function")

    @staticmethod
    def read_map(link_map):
        """Return the sorted addresses and ends of the input sections in the linker's map."""
        _, found, text = link_map.read_text(errors="backslashreplace").partition("\nLinker script and memory map\n")
        if not found:
            raise ValueError(f"{link_map.name} is not a linker map")
        sections = set()
        # The linker puts the address of a section with a long name on the next line.
        for entry in MAP_ENTRY.finditer(re.sub(r"^( \.\S+)\n +", r"\1 ", text, flags=re.MULTILINE)):
            start, size = int(entry["start"], 16), int(entry["size"], 16)
            # These sections take no address space, so their addresses belong to other sections too.
            if entry["name"] and start and size and not (
                    entry["name"].startswith((".tbss", ".debug", ".comment")) or MERGED.fullmatch(entry["name"])):
                sections.add((start, start + size))
        sections = sorted(sections)
        for (_, end), (start, _) in pairwise(sections):
            if start < end:
                raise ValueError(f"{link_map.name} has two sections at {start:#x}")
        return sections

    def section_at(self, address):
        """Return the index of the section that holds an address, or None."""
        index = bisect_right(self.starts, address) - 1
        return index if index >= 0 and address < self.sections[index][1] else None

    def read_names(self, program):
        """Return every plain name of each section, since several names can share an address."""
        symbols = []
        for line in run_tool("readelf", "--symbols", "--wide", program).splitlines():
            symbol = SYMBOL.fullmatch(line)
            if symbol is None:
                if NO_SYMBOL.fullmatch(line):
                    continue
                raise ValueError(f"{program.name} has a symbol that this script cannot read: {line.strip()}")
            address, kind, section, name = symbol.groups()
            # On arm64, symbols such as $x only mark where code or data starts, so they are no names.
            if kind in ("FUNC", "IFUNC", "OBJECT", "NOTYPE") and section.isdigit() and name and not re.match(
                    r"\$[dx](\.|$)", name):
                symbols.append((address, name))
        plain = run_tool("c++filt", input="".join(f"{symbol}\n" for _, symbol in symbols)).splitlines()
        if len(plain) != len(symbols):
            raise ValueError(f"c++filt returned {len(plain)} names for {len(symbols)} symbols")
        names = defaultdict(set)
        self.with_our_types = set()
        for (address, _), symbol in zip(symbols, plain):
            name, section = plain_name(symbol), self.section_at(int(address, 16))
            if section is not None:
                names[section].add(name)
                if is_granaryfs(full_name(symbol)):
                    self.with_our_types.add(section)
            elif is_granaryfs(name) or SIGNATURE_CODE.match(name):
                raise ValueError(f"the map of {program.name} has no section for {name}")
        self.named = {int(address, 16) for address, _ in symbols}
        return names

    def read_references(self, program):
        """Return the sections that refer to each section."""
        sources = defaultdict(set)
        function_tables = set()
        in_code = None
        from_code = from_data = False
        for line in run_tool("readelf", "--relocs", "--wide", program).splitlines():
            if line.startswith("Relocation section"):
                table = line.split("'")[1]
                in_code = None if re.match(r"\.rela\.(dyn|plt|eh_frame|gcc_except_table|debug)", table) else (
                    table.removeprefix(".rela") in CODE)
                continue
            if in_code is None or NO_REFERENCE.match(line):
                continue
            reference = REFERENCE.match(line)
            if reference is None:
                raise ValueError(f"{program.name} has a reference that this script cannot read: {line.strip()}")
            address, kind, value, symbol, sign, addend = reference.groups()
            target, place = int(value, 16), int(address, 16)
            if not target:
                continue
            source = self.section_at(place)
            if source is None:
                raise ValueError(f"the map of {program.name} has no section at {address}")
            # A symbol with a dot is an output section, so the addend selects the place in it.
            by_section = symbol.startswith(".")
            if by_section:
                target += int(sign + addend, 16)
            targets = {target}
            relative = kind in ("R_X86_64_PC32", "R_X86_64_PLT32", "R_AARCH64_PREL32", "R_AARCH64_PLT32")
            if relative and table == ".rela.rodata":
                # A table of functions names their starts, and a jump table names places inside one. An entry
                # counts from the start of its table, and then its addend also holds its own place there, or
                # from itself. The compiler gives each table a section. Some entries of a jump table would name
                # a start by chance if they counted from themselves, but never the first one. So the first entry
                # must come before the others in the output of readelf, and GNU ld writes them in that order.
                start = self.starts[source]
                if place == start and target in self.named:
                    function_tables.add(source)
                from_start = target - place + start
                if by_section and symbol not in CODE:
                    targets = {target, from_start}  # Data can have no name, and no jump table points to it.
                elif by_section:
                    targets = ({target, from_start} if source in function_tables else {from_start}) & self.named
            elif relative and by_section and kind.startswith("R_X86_64"):
                # x86-64 counts from the end of the instruction, which is the end of the four address
                # bytes unless a constant follows, as in a comparison. Such an instruction only reads or
                # writes data there. It cannot call a function or load its address, so it hides no path.
                targets = {target + 4}
            for target in map(self.section_at, targets):
                if target is not None and target != source:
                    sources[target].add(source)
                    from_code = from_code or in_code
                    from_data = from_data or not in_code
        for part, found in (("code", from_code), ("data", from_data)):
            if not found:
                raise ValueError(f"{program.name} has no references from {part}, "
                                 "so link it with a linker that keeps them")
        return sources

    def callers(self, function, signature_functions, avoid):
        """Return the first GranaryFS functions on the paths to a signature function.

        A path ends at another signature function, which has callers of its own.
        A path that starts without a GranaryFS function, such as in .init_array,
        has the caller NO_CALLER. Leave out the paths through the crates in avoid,
        but not those through a generic function of such a crate with a GranaryFS
        type, since our code can be inlined there. The result is empty if only the
        crates in avoid reach the function, or if it is only in a cycle that
        nothing enters.
        """
        found, seen, pending = set(), {function}, [function]
        while pending:
            sources = self.sources.get(pending.pop())
            if not sources:
                found.add(NO_CALLER)
                continue
            for source in sources - seen:
                seen.add(source)
                own = {name for name in self.names[source] if is_granaryfs(name)}
                if source in signature_functions:
                    continue
                if own:
                    found |= own
                elif source in self.with_our_types or not self.names[source] or any(
                        avoid.isdisjoint(crates_of(name)) for name in self.names[source]):
                    pending.append(source)
        return found

    def uses(self, crates):
        """Map each caller and signature function to the crates that all their paths go through."""
        functions = {section: {name for name in names if SIGNATURE_CODE.match(name) and " as core::" not in name}
                     for section, names in self.names.items()}
        functions = {section: names for section, names in functions.items() if names}
        uses = {}
        for section, names in functions.items():
            shared = all(map(SHARED_CODE.match, names))
            avoid = TLS_CRATES if shared else set()
            callers = self.callers(section, functions, avoid)
            direct = {crate: self.callers(section, functions, avoid | {crate}) for crate in crates}
            for caller in callers:
                through = {crate for crate in crates if caller not in direct[crate]}
                for name in names:
                    # Several sections can have the same plain name, and one path around a crate is enough.
                    uses[caller, name] = through & uses.get((caller, name), through)
        return uses


def find_problems(program, uses, allowed, known):
    """Return a line for each use without an entry and for each entry without a use."""
    unused, known = list(allowed), dict(known)
    problems = []
    for (caller, function), through in sorted(uses.items()):
        rows = [row for row in allowed
                if (caller.lstrip("<").startswith(row[0]) if row[0].endswith("::") else caller == row[0])
                and (not row[1] or row[1] in through) and function in row[2]]
        unused = [row for row in unused if row not in rows]
        if not rows and known.pop((caller, function), None) is None:
            problems.append(f"{program}: {caller} reaches {function}, which GranaryFS code must not use")
    problems += [f"{program}: {caller} no longer reaches {function}, so remove this entry of {issue} from KNOWN, "
                 "or correct it if a name changed" for (caller, function), issue in known.items()]
    problems += [f"{program}: nothing matches the allowed caller {row[0]}, so remove it from ALLOWED, "
                 "or correct it if a name changed" for row in unused]
    return problems


def check_same_contents(program, second, scratch):
    """Refuse a second link that loads other code or data than the program.

    The image leaves out the address where the program starts and the size of its
    zeroed memory.
    """
    images = scratch / "first-image", scratch / "second-image"
    for path, image in zip((program, second), images):
        # Only the build ID also depends on the references.
        run_tool("objcopy", "--output-target=binary", "--remove-section=.note.gnu.build-id", path, image)
    if not cmp(*images, shallow=False):
        raise ValueError(f"the second link of {program.name} has other code or data than the program")


def link_again(programs, command, scratch):
    """Run the build again and return each program's second link and its map, with the released programs put back."""
    compiler = shutil.which("cc")
    if compiler is None:
        raise ValueError("cc is not installed")
    maps, tools = scratch / "maps", scratch / "bin"
    maps.mkdir()
    tools.mkdir()
    # rustc finds its linker as cc in PATH, so cargo sees no changed option and keeps the other crates.
    linker = tools / "cc"
    linker.write_text('#!/bin/sh\nexec "$SIGNATURE_CODE_CC" "$@" -Xlinker --emit-relocs -Xlinker "-Map=$SIGNATURE_CODE_MAPS/"\n')
    linker.chmod(0o755)
    # cargo links again when its own copy in deps is missing.
    kept = {path: scratch / f"kept-{path.name}" for program in programs for path in (
        *(program.parent / "deps").glob(f"{program.name.replace('-', '_')}-{'[0-9a-f]' * 16}"), program)}
    try:
        for path, place in kept.items():
            shutil.move(path, place)
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL, env={
            **os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "SIGNATURE_CODE_CC": compiler, "SIGNATURE_CODE_MAPS": str(maps)})
        links = []
        for program in programs:
            name = re.escape(program.name.replace("-", "_"))
            found = [path for path in maps.iterdir() if re.fullmatch(rf"{name}(-[0-9a-f]{{16}})?\.map", path.name)]
            if len(found) != 1:
                raise ValueError(f"the second build linked {program.name} {len(found)} times, expected once")
            links.append((Path(shutil.move(program, scratch / program.name)), found[0]))
        return links
    finally:
        # Another cancel would end this loop, and then the scratch folder goes with the programs still in it.
        for cancel in CANCELS:
            signal.signal(cancel, signal.SIG_IGN)
        for path, place in kept.items():
            if place.exists():
                shutil.move(place, path)


def main(arguments):
    """Check the programs and print every problem."""
    separator = arguments.index("--") if "--" in arguments else 0
    if not 0 < separator < len(arguments) - 1:
        print("Usage: python3 -I packaging/check-signature-code.py PROGRAM... -- COMMAND...", file=sys.stderr)
        return 2
    programs, command = [Path(path).absolute() for path in arguments[:separator]], arguments[separator + 1:]
    problems = []
    # A cancelled build must also put the released programs back. Under nohup, a closed terminal cancels nothing.
    for cancel in CANCELS:
        if signal.getsignal(cancel) != signal.SIG_IGN:
            signal.signal(cancel, signal.default_int_handler)
    try:
        for program in programs:
            if not program.is_file():
                raise ValueError(f"{program} is missing, so build it first")
        # The kept programs move back with a rename, so stay on their file system.
        with tempfile.TemporaryDirectory(prefix=".signature-code.", dir=programs[0].parent) as directory:
            scratch = Path(directory)
            for program, (second, link_map) in zip(programs, link_again(programs, command, scratch)):
                check_same_contents(program, second, scratch)
                allowed, known = ALLOWED.get(program.name, ()), KNOWN.get(program.name, {})
                uses = References(second, link_map).uses({row[1] for row in allowed} - {""})
                found = find_problems(program.name, uses, allowed, known)
                if not found:
                    print(f"Signature code in {program.name}: {len(uses) - len(known)} allowed uses, {len(known)} to remove")
                problems += found
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Could not check the signature code: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
