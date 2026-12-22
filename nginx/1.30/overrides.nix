# Overlay applied to this line's nixpkgs before the package is built.
# Dependency pins and patches for this line go here.
final: prev: {
  # The OpenSSL nginx links, from the upstream release archive, with the nixpkgs
  # patches. It has its own name: replacing `openssl` recurses through fetchurl
  # and rebuilds every package of the build tools.
  # Remove it, and the openssl argument in flake.nix, when the pinned nixpkgs has
  # openssl 3.5.10 or newer.
  opensslNginx = prev.openssl.overrideAttrs (_: {
    version = "3.5.10";
    src = final.fetchurl {
      url =
        "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz";
      # The SHA-256 published with the release: 809c73022dfbda5d...3c456ca03.
      hash = "sha256-gJxzAi372l3HxsaQjLg41Zy7rOYcAvTmtcvws8RWygM=";
    };
  });
}
