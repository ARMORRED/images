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

  # The NixOS module includes the FastCGI and uwsgi parameter files of the package
  # in every configuration. A build without these modules knows no such directive:
  # the module gets a tree of links to the package with those two files empty. The
  # binary under test stays the same. The module also asks for the package with its
  # list of extra modules; the tests add none.
  nginxModulePackage = let
    tree = pkgs.runCommand "${package.pname}-${package.version}-nixos-test" { } ''
      cp -rs ${package} $out
      chmod -R u+w $out
      for f in fastcgi.conf uwsgi_params; do
        rm $out/conf/$f
        touch $out/conf/$f
      done
    '';
    module = tree // {
      inherit (package) pname version modules;
      override = args: assert args.modules == [ ]; module;
    };
  in if lib.elem "http_fastcgi_module" package.features.disabled then
    module
  else
    package;

  products = {
    nginx = name:
      pkgs.nixosTests.nginx.callTest (_: nginxModulePackage) "armorred"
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
