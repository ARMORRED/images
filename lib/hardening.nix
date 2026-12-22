# Hardening profile shared by every product: compilers and flags, nothing specific to one.
#
# The package and each dependency it links are rebuilt with the LLVM stdenv. A recipe
# adds what only its own build system can take, such as the sanitizer flags of nginx.
{ pkgs }:
let
  inherit (pkgs) lib;
  stdenv = pkgs.llvmPackages.stdenv;

  # The dependency stdenv adds Intel CET instrumentation (IBT landing pads and
  # shadow stack compatibility) to every object of the dependency.
  depStdenv = pkgs.stdenvAdapters.withCFlags [ "-fcf-protection=full" ] stdenv;

  # Rebuilds a package with the dependency stdenv. Values without an override
  # attribute are returned unchanged.
  hardenDep = pkg: if pkg ? override then pkg.override { stdenv = depStdenv; } else pkg;
in {
  inherit stdenv hardenDep;

  # hardeningEnable of the package. From nixpkgs 25.11 the compilers build position
  # independent executables by default and the pie flag does not exist.
  enable = lib.optional (lib.versionOlder lib.trivial.release "25.11") "pie"
    ++ [ "fortify3" "stackprotector" "format" "relro" "bindnow" ];

  # Compiler flags of every object file of the package.
  cflags = [
    "-fstack-clash-protection"
    "-fcf-protection=full"
    "-fno-delete-null-pointer-checks"
    "-fno-strict-overflow"
    "-fno-strict-aliasing"
  ];
}
