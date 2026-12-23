# Flake outputs of one version line.
#
# For every tier t listed in version.tiers:
#   packages.<t>           image archive (uncompressed docker-archive)
#   packages.<t>-closure   root tree of the image; its closure is the runtime closure
#   packages.<t>-manifest  manifest.json
#   checks.<t>             archive smoke test
# and devShells.default.
#
# version: parsed version.json. package: tier -> main derivation, with
# passthru.features, passthru.hardening and passthru.nixPatches. image: tier ->
# package of that tier -> { contents, extraCommands, config }. devPackages: tools of
# the development shell.
{
  pkgs,
  system,
  version,
  package,
  image,
  devPackages,
  nixpkgsRev ? null,
  toolkitRev ? null,
}:
let
  inherit (pkgs) lib;
  mkImage = import ./image.nix { inherit pkgs; };
  mkManifest = import ./manifest.nix { inherit pkgs; };
  mkNixosTests = import ./nixos-tests.nix { inherit pkgs; };

  tierOutputs = tier:
    let
      main = package tier;
      img = image tier main;
      tag = "${version.version}-${tier}";
      root = pkgs.buildEnv {
        name = "${version.product}-${tag}-closure";
        paths = img.contents;
      };
      archive = mkImage {
        name = version.product;
        inherit tag root;
        inherit (img) config extraCommands;
      };
      manifest = mkManifest {
        facts = {
          inherit (version) product line tiers;
          inherit tier;
          inherit (version) version source status;
          nixpkgs = nixpkgsRev;
          toolkit = toolkitRev;
          image = {
            inherit (img.config) User Entrypoint Cmd;
            exposedPorts = lib.attrNames (img.config.ExposedPorts or { });
          };
          features = main.passthru.features;
          hardening = main.passthru.hardening;
          patches = version.patches;
          nixPatches = main.passthru.nixPatches;
        };
        rootPaths = img.contents;
      };
      smoke = pkgs.runCommand "${version.product}-${tag}-smoke" { nativeBuildInputs = [ pkgs.jq ]; } ''
        echo "[*] Checking image archive ${tag}"
        tar -xOf ${archive} manifest.json | jq -e '.[0].RepoTags == ["${version.product}:${tag}"]' > /dev/null
        config=$(tar -xOf ${archive} manifest.json | jq -r '.[0].Config')
        tar -xOf ${archive} "$config" \
          | jq -e '(.config.User // "") | . != "" and . != "0" and . != "root"' > /dev/null
        echo "[+] Image archive has the expected tag and a non-root user"
        touch $out
      '';
    in {
      inherit archive manifest smoke;
      closure = root;
    };

  outputs = lib.genAttrs version.tiers tierOutputs;
in {
  packages.${system} = lib.foldl' (acc: tier: acc // {
    ${tier} = outputs.${tier}.archive;
    "${tier}-closure" = outputs.${tier}.closure;
    "${tier}-manifest" = outputs.${tier}.manifest;
  }) { } version.tiers;

  checks.${system} = lib.mapAttrs (_: o: o.smoke) outputs;

  # legacyPackages: nix flake check does not evaluate the VM tests.
  legacyPackages.${system}.nixosTests = lib.genAttrs version.tiers (tier:
    mkNixosTests {
      inherit (version) product;
      package = package tier;
      names = version.nixosTests.${tier} or [ ];
    });

  devShells.${system}.default = pkgs.mkShell { packages = devPackages; };
}
