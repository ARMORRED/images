# manifest.json for one image tier.
#
# facts: values known at evaluation time, written as JSON as they are.
# rootPaths: store paths of the image contents. The components are the names
# and versions of their runtime closure, read from the store path names.
{ pkgs }:
{ facts, rootPaths }:
let
  factsFile = pkgs.writeText "manifest-facts.json" (builtins.toJSON facts);
  closure = pkgs.closureInfo { inherit rootPaths; };
in
pkgs.runCommand "manifest.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
  echo "[*] Reading components from the closure"
  # Store names are <hash>-<name>-<version>. The version starts at the first
  # dash followed by a digit; names without one have a null version.
  sed 's#^/nix/store/[^-]*-##' ${closure}/store-paths \
    | jq -R -s -c '
        split("\n")
        | map(select(length > 0) | capture("^(?<name>.*?)(-(?<version>[0-9].*))?$"))
        | sort_by(.name)' > components.json

  jq -s '.[0] + { components: .[1] }' ${factsFile} components.json > $out
  echo "[+] Wrote manifest with $(jq '.components | length' $out) components"
''
