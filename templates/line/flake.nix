{
  description = "__PRODUCT__ __LINE__ images: hardened and locked tiers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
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

      patchFiles = map (p: ./patches + "/${builtins.baseNameOf p.file}") version.patches;

      package = pkgs.callPackage ./package {
        inherit (hardening) stdenv hardenDep withHardening withPerl;
        inherit (version) version;
        src = pkgs.fetchurl { inherit (version.source) url hash; };
        extraPatches = patchFiles;
      };
    in
    toolkit.lib.mkOutputs {
      inherit pkgs system version package;
      image = tier: import ./image.nix {
        inherit pkgs tier;
        nginx = package;
        inherit (version) version;
      };
      devPackages = [ pkgs.jq pkgs.skopeo ];
      nixpkgsRev = nixpkgs.rev or null;
      toolkitRev = toolkit.rev or null;
    };
}
