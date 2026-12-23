# NixOS VM tests of nixpkgs, run against the package of a tier. The tests are those
# of the pinned nixpkgs, unchanged.
#
# product: nginx or postgresql. package: the main derivation of a tier. names: tests
# as nixpkgs names them. The result maps a test name to its derivation; a nixpkgs
# name that holds several tests gives each one under its own name.
{ pkgs }:
{ product, package, names }:
let
  inherit (pkgs) lib;

  products = {
    nginx = name:
      pkgs.nixosTests.nginx.callTest (_: package) "armorred"
      pkgs.nixosTests.nginx.tests.${name};

    # The NixOS module reads attributes that only the packages of nixpkgs have. They
    # are added to the attribute set; the derivation under test stays the same.
    # psqlSchema names the data directory, withoutJIT is what the module runs when
    # enableJIT is off, and withPackages adds extensions, of which the tests ask
    # none.
    postgresql = name:
      let
        module = package // {
          psqlSchema = lib.versions.major package.version;
          withoutJIT = module;
          installedExtensions = [ ];
          withPackages = extensions: assert extensions { } == [ ]; module;
        };
      in pkgs.nixosTests.postgresql.${name}.passthru.override module;
  };

  testsOf = name:
    let result = products.${product} name;
    in if lib.isDerivation result then {
      ${name} = result;
    } else
      lib.filterAttrs (_: lib.isDerivation) result;
in lib.mergeAttrsList (map testsOf names)
