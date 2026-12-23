# Nix content address fixtures

Every file except this one is the unmodified output of the qualified client,
`nix (Nix) 2.34.6`, on Ubuntu x86_64 with a local root store, captured on
2026-12-17. The paths cover each content-address method and hash type the
client prints, plus one input-addressed path:

| path | how it was made | `--json-format 2` `ca` |
| --- | --- | --- |
| `n3jb07cbmhrk5bvb96i1vn28cp9l25sz-fod-hello` | fixed-output derivation, `builtin:fetchurl` of `https://cache.nixos.org/nix-cache-info`, flat sha256 | `{"method":"flat"}` |
| `8nmfz2pirapl5nhg0yscsr399v4m861k-flat.txt` | `nix store add --mode flat` | `{"method":"flat"}` sha256 |
| `j1m07ihjx8gpv08cf0szbk9crdsh4rrx-f-md5.txt` | `nix store add --mode flat --hash-algo md5` | `{"method":"flat"}` md5 |
| `gvjbm97rps59ycjgw23vqlbj1hvi9d32-f-sha1.txt` | `nix store add --mode flat --hash-algo sha1` | `{"method":"flat"}` sha1 |
| `7da7iz50m7pzd9qzv2zspi7yv7vy39bz-f-sha512.txt` | `nix store add --mode flat --hash-algo sha512` | `{"method":"flat"}` sha512 |
| `8aihjbwjmzhb13h0j927ib65y26axbvy-tree` | `nix store add` of a directory | `{"method":"nar"}` |
| `lvj39rpw7zvs3pvrhg9zc6rcyhriy7yh-ca-text` | `builtins.toFile` | `{"method":"text"}` |
| `75fmqhzjxihay1iwn57i9fd0x6hca8kn-ca-ref` | `builtins.toFile` referring to `ca-text` | `{"method":"text"}` |
| `0y221n4x5cwrig34sq4i40n3lls0m2ac-attr-2.5.2` | substituted from `cache.nixos.org` with the client | `null` |
| `0y32v4zmbvxqnxc5n85rm4ckaf6wpqld-g.txt` | `nix store add --mode git --hash-algo sha1`, `git-hashing` enabled | `{"method":"git"}` |

The fixed-output derivation, realised with `nix-build`:

```nix
derivation {
  name = "fod-hello";
  system = builtins.currentSystem;
  builder = "builtin:fetchurl";
  url = "https://cache.nixos.org/nix-cache-info";
  urls = [ "https://cache.nixos.org/nix-cache-info" ];
  outputHashMode = "flat";
  outputHashAlgo = "sha256";
  outputHash = "15sqg1j6gq6081nk0v5c6npadlswb9238l336wb2g9bmmrry779c";
  executable = false;
  unpack = false;
  preferLocalBuild = true;
}
```

```sh
nix path-info --json --json-format 2 <the nine paths above, sorted> > path-info-v2.json
nix path-info --json --json-format 1 <the same paths> > path-info-v1.json
nix copy --to 'file:///tmp/cache?compression=none' <the eight content-addressed paths>
cp /tmp/cache/*.narinfo .
nix path-info --extra-experimental-features git-hashing --json --json-format 2 \
  /nix/store/0y32v4zmbvxqnxc5n85rm4ckaf6wpqld-g.txt > git-hashing.path-info-v2.json
```

The format-1 file shows the same addresses as strings, the form the narinfo
`CA:` lines use. The parser reads only format 2; the file is kept as the
evidence that both forms name one address. The `git` method has no narinfo
form the release check can compare, so the parser refuses it.

| file | sha256 |
| --- | --- |
| `path-info-v2.json` | `273ed4563dbc501b7b7aedac522280c4f41f3e7e8b856bafe50fe562b8959c33` |
| `path-info-v1.json` | `2a2fb0d5885d76b8879b39ddb609f8b623d06315970bb4b419c8832a0c4d1db9` |
| `git-hashing.path-info-v2.json` | `4fe6cfdc115ad531bfff66546baaed36a287de4e9c1fb8a9ea51dcff07547d6c` |
| `75fmqhzjxihay1iwn57i9fd0x6hca8kn.narinfo` | `d080fd81e59d016a3592d8438ed037682f81525350d81d8df1fd83d00c12d31e` |
| `7da7iz50m7pzd9qzv2zspi7yv7vy39bz.narinfo` | `f932ee5f5689548214415b07935e680e7c0a0da7bd12d866d139be3c602d0cf8` |
| `8aihjbwjmzhb13h0j927ib65y26axbvy.narinfo` | `99f77945f58b6c2c2c306570ad8745b9d79f437f814a9ac0538a08bc6d2c2911` |
| `8nmfz2pirapl5nhg0yscsr399v4m861k.narinfo` | `2b5f2d1c55c97e5303b6a6c49000f7d62de2419cbc0f74e6c8f24eba4ad0749b` |
| `gvjbm97rps59ycjgw23vqlbj1hvi9d32.narinfo` | `0aa480882576a77b44c74274c06bdb410ec357cd389056aab73cde14ce30c661` |
| `j1m07ihjx8gpv08cf0szbk9crdsh4rrx.narinfo` | `bde5b5ae08de845c4a6f8fa73b7f262fade268fe217b6a0d051367c590835c99` |
| `lvj39rpw7zvs3pvrhg9zc6rcyhriy7yh.narinfo` | `ba998137eae89244f27c9640b7992427c77ea3306f556bfe24d2c8d85923e1de` |
| `n3jb07cbmhrk5bvb96i1vn28cp9l25sz.narinfo` | `4d316f39c5beb027268ad518ac64534a4df4d87af52452964c6b86ec930378e6` |
