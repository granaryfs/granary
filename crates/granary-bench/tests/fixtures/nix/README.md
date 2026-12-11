# Nix path-info fixtures

Both files are the unmodified standard output of the qualified client,
`nix (Nix) 2.34.6`, for the closure of GNU hello 2.12.3 from nixpkgs
revision `9215894a320ddc5c43b6bae70a5aee66b7fe061a`
(`https://releases.nixos.org/nixpkgs/nixpkgs-27.05pre1138872.9215894a320d/nixexprs.tar.zst`,
narHash `sha256-/x8d4PRON8Hla+QqnVZEWD9ltn1/F8QF506et/fsdSc=`), substituted
from `cache.nixos.org` on Ubuntu 24.04 x86_64.

```sh
nix build --no-link --print-out-paths "<pinned nixpkgs>#hello"
nix path-info --json --json-format 2 --recursive /nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3 > hello-2.12.3.path-info-v2.json
nix path-info --json --json-format 1 --recursive /nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3 > hello-2.12.3.path-info-v1.json
```

| file | sha256 |
| --- | --- |
| `hello-2.12.3.path-info-v2.json` | `32fe8a512f3db23eb08526b4f6b701aea3152de2551d8d2285424410df5ba15c` |
| `hello-2.12.3.path-info-v1.json` | `5e2dea8e6d29cd5294fb85ffc03464a9cc637373da944172955ac3716bc224a1` |

`registrationTime` is the time the paths were registered on that host. The
planner ignores it, the signatures and the deriver. The format-1 file is kept
to show the planner refuses the other schema.
