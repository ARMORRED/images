{
  description = "postgresql 18 images: hardened and locked tiers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    toolkit.url = "github:ARMORRED/images?dir=lib";
  };

  outputs = { nixpkgs, toolkit, ... }:
    let
      system = "x86_64-linux";
      version = builtins.fromJSON (builtins.readFile ./version.json);

      pkgs = import nixpkgs {
        inherit system;
        overlays = [ (import ./overrides.nix) ];
      };

      hardening = toolkit.lib.hardening { inherit pkgs; };

      patchFiles =
        map (p: ./patches + "/${builtins.baseNameOf p.file}") version.patches;

      tiers = import ./tiers.nix;

      package = tier:
        pkgs.callPackage ./package ({
          inherit hardening;
          inherit (hardening) stdenv hardenDep;
          inherit (version) version;
          src = pkgs.fetchurl { inherit (version.source) url hash; };
          extraPatches = patchFiles;
        } // tiers.${tier});

      python = pkgs.python3.withPackages (ps: [ ps.pytest ps.podman ]);
    in toolkit.lib.mkOutputs {
      inherit pkgs system version package;
      image = tier: package:
        import ./image.nix {
          inherit pkgs package tier;
          inherit (version) version;
        };
      devPackages =
        [ pkgs.jq pkgs.skopeo pkgs.openssl pkgs.postgresql pkgs.zstd python ];
      nixpkgsRev = nixpkgs.rev or null;
      toolkitRev = toolkit.rev or null;
    };
}
