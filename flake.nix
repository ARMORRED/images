{
  description = "Armorred images: security-hardened OCI images built with Nix";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.go-task
          pkgs.jq
          pkgs.skopeo
          pkgs.cosign
          pkgs.uv
          pkgs.nixfmt
        ];
      };
    };
}
