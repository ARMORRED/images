# Memcached, built from the upstream release archive.
{ lib, stdenv, pkg-config, cyrus_sasl, libevent, openssl

# The shared profile, and its function that rebuilds a dependency; see lib/hardening.nix.
, hardening, hardenDep

, withSasl ? true, withExtstore ? true, withProxy ? true

, version, src, extraPatches ? [ ] }:

let
  features = {
    tls = true;
    sasl = withSasl;
    sasl-pwdb = withSasl;
    extstore = withExtstore;
    proxy = withProxy;
  };

  featureNames = enabled: lib.attrNames (lib.filterAttrs (_: on: on == enabled) features);

in stdenv.mkDerivation (finalAttrs: {
  pname = "memcached";
  inherit version src;

  patches = extraPatches;

  # The bundled Lua and mcmc name gcc in their makefiles; the profile's compiler is CC.
  postPatch = ''
    sed -i -E 's/^CC *= *gcc/CC = '"$CC"'/' vendor/lua/src/Makefile vendor/mcmc/Makefile
  '';

  nativeBuildInputs = [ pkg-config ];

  buildInputs = [ (hardenDep libevent) (hardenDep openssl) ]
    # cyrus-sasl does not compile with Clang: it keeps the default compiler.
    ++ lib.optional withSasl cyrus_sasl;

  configureFlags = lib.mapAttrsToList (name: on: lib.enableFeature on name) features;

  hardeningEnable = hardening.enable;
  env.NIX_CFLAGS_COMPILE = toString hardening.cflags;

  enableParallelBuilding = true;

  # Facts the image manifest reports (see lib/manifest.nix).
  passthru = {
    features = {
      enabled = featureNames true;
      disabled = featureNames false;
    };
    hardening = {
      compiler = stdenv.cc.name;
      inherit (finalAttrs) hardeningEnable;
      compileFlags = hardening.cflags;
    };
    nixPatches = [ ];
  };

  meta = {
    description = "Distributed memory object caching system";
    homepage = "https://memcached.org";
    license = lib.licenses.bsd3;
    platforms = lib.platforms.linux;
    mainProgram = "memcached";
  };
})
