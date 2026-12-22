# Overlay applied to this line's nixpkgs before the package is built.
final: prev: {
  # OpenSSL of the image, built from the upstream release: nixpkgs has 3.5.9, and 3.5.10
  # fixes 14 CVEs. It has a name of its own because replacing openssl would also rebuild
  # the compilers and tools that use it. Remove it, and take openssl in
  # package/dependencies.nix, when nixpkgs has 3.5.10 or newer.
  imageOpenssl = prev.openssl.overrideAttrs (finalAttrs: _: {
    version = "3.5.10";
    src = final.fetchurl {
      url =
        "https://github.com/openssl/openssl/releases/download/openssl-${finalAttrs.version}/openssl-${finalAttrs.version}.tar.gz";
      hash = "sha256-gJxzAi372l3HxsaQjLg41Zy7rOYcAvTmtcvws8RWygM=";
    };
  });
}
