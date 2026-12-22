# Hardening profile shared by every tier of every version line.
#
# The package and each dependency it links are rebuilt with the LLVM stdenv,
# which enables CFI and SafeStack (flags in package/default.nix). The Perl
# module stays off because its linker rejects LTO bitcode.
{ pkgs }:
let
  stdenv = pkgs.llvmPackages.stdenv;

  # The dependency stdenv adds Intel CET instrumentation (IBT landing pads and
  # shadow stack compatibility) to every object of the dependency.
  depStdenv = pkgs.stdenvAdapters.withCFlags [ "-fcf-protection=full" ] stdenv;

  # Rebuilds a package with the dependency stdenv. Values without an override
  # attribute are returned unchanged.
  hardenDep = pkg: if pkg ? override then pkg.override { stdenv = depStdenv; } else pkg;
in {
  inherit stdenv hardenDep;
  withHardening = true;
  withPerl = false;
}
