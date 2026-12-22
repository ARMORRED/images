{
  description = "Armorred image toolkit: hardening profile, image archive, manifest and flake outputs for version lines";

  # Functions of a nixpkgs instance. A version line calls them with its own
  # pkgs, so this flake has no inputs and pins nothing.
  outputs = _: {
    lib = {
      hardening = import ./hardening.nix;
      image = import ./image.nix;
      manifest = import ./manifest.nix;
      mkOutputs = import ./outputs.nix;
    };
  };
}
