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

  # Kerberos of the image, built from the upstream release: nixpkgs has 1.22.3, and 1.22.5
  # fixes 8 CVEs. Replacing libkrb5 would also rebuild the tools that use it. Remove it, and
  # take libkrb5 in package/dependencies.nix, when nixpkgs has 1.22.5 or newer.
  imageKrb5 = prev.libkrb5.overrideAttrs (finalAttrs: _: {
    version = "1.22.5";
    src = final.fetchurl {
      url =
        "https://kerberos.org/dist/krb5/1.22/krb5-${finalAttrs.version}.tar.gz";
      hash = "sha256-tGqZpeVuqPAn6TFd0KFJ83tyJX1Wxh1BXWKT1DZ09D0=";
    };
    # The release holds the patch of nixpkgs.
    patches = [ ];
  });
}
