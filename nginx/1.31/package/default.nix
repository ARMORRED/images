{ lib, stdenv, fetchpatch, openssl, zlib-ng, pcre2, libxml2, libxslt, nginx-doc
, nixosTests, installShellFiles, replaceVars, removeReferencesTo, gd, geoip
, perl

# The shared profile, and its function that rebuilds a dependency; see lib/hardening.nix.
, hardening, hardenDep

, withDebug ? false, withGeoIP ? false, withImageFilter ? false, withKTLS ? true
, withStream ? true, withMail ? true, withPerl ? false, withSlice ? true
, withXslt ? true, withDav ? true, withControlApi ? true, withHardening ? true
, modules ? [ ]

, pname ? "nginx", version, nginxVersion ? version
  # Source tarball, a fetchurl derivation of the upstream archive.
, src, configureFlags ? [ ], nativeBuildInputs ? [ ], buildInputs ? [ ]
, extraPatches ? [ ], fixPatch ? p: p, postPatch ? "", preConfigure ? ""
, preInstall ? "", postInstall ? "", meta ? null, passthru ? { tests = { }; } }:

let

  moduleNames = map (mod:
    mod.name or (throw "The nginx module with source ${
        toString mod.src
      } does not have a `name` attribute. This prevents duplicate module detection and is no longer supported."))
    modules;

  mapModules = attrPath:
    lib.flip lib.concatMap modules (mod:
      let supports = mod.supports or (_: true);
      in if supports nginxVersion then
        mod.${attrPath} or [ ]
      else
        throw "Module at ${
          toString mod.src
        } does not support nginx version ${nginxVersion}!");

  # Build combined compiler and linker options for nginx's configure
  # (nginx only accepts one --with-cc-opt and --with-ld-opt)
  ccOptFlags = lib.concatStringsSep " "
    (lib.optionals stdenv.cc.isClang [ "-Wno-unused-command-line-argument" ]
      ++ lib.optionals (withHardening && stdenv.cc.isClang) [
        "-fsanitize=safe-stack"
        "-flto"
        "-fvisibility=hidden"
        "-fsanitize=cfi"
      ]);

  # LD flags for preConfigure (must pass nginx's configure test)
  ldOptFlags = lib.concatStringsSep " "
    (lib.optionals (withHardening && stdenv.cc.isClang)
      [ "-fsanitize=safe-stack" ]);

  # LD flags for postConfigure (CFI/LTO can't pass configure's test)
  ldOptFlagsPost = lib.concatStringsSep " "
    (lib.optionals (withHardening && stdenv.cc.isClang) [
      "-flto"
      "-fsanitize=cfi"
      # The build log names each linked object without IBT/SHSTK markers.
      "-Wl,-z,cet-report=warning"
    ]);

  # Sanitizers of the Clang hardened build, as the manifest reports them.
  # -fsanitize=cfi turns on every CFI scheme; nginx is C, so cfi-icall (the
  # function type check on each indirect call) is the only scheme that emits
  # checks. A violation traps (SIGILL), with no runtime and no recovery. The
  # checks cover indirect calls made by nginx code, which LTO links into one
  # unit; the shared libraries are not instrumented and no cross-DSO CFI is
  # used.
  sanitizers = lib.optionalAttrs (withHardening && stdenv.cc.isClang) {
    flags = [ "safe-stack" "cfi" ];
    checking = [ "safe-stack" "cfi-icall" ];
    cfiOnViolation = "trap";
    cfiCrossDso = false;
    cfiIgnorelist = [ ];
  };

  # Compiler flags added to every object file when hardening is on
  hardeningCflags = lib.optionals withHardening hardening.cflags;

  # Configure flags that switch an optional module on or off
  optionalModuleFlags = [
    "--with-debug"
    "--with-http_perl_module"
    "--with-mail"
    "--with-http_geoip_module"
    "--with-http_image_filter_module"
    "--with-http_slice_module"
    "--with-stream"
    "--with-http_xslt_module"
    "--with-http_dav_module"
    "--with-control-api"
  ];

in assert lib.assertMsg (lib.unique moduleNames == moduleNames)
  "nginx: duplicate modules: ${
    lib.concatStringsSep ", " moduleNames
  }. A common cause for this is that services.nginx.additionalModules adds a module which the nixos module itself already adds.";

stdenv.mkDerivation (finalAttrs: {
  inherit pname version nginxVersion src;

  outputs = [ "out" "doc" ];

  nativeBuildInputs = [ installShellFiles removeReferencesTo ]
    ++ nativeBuildInputs;

  buildInputs = [
    (hardenDep openssl)
    (hardenDep zlib-ng)
    (hardenDep pcre2)
    (hardenDep perl)
  ] ++ lib.optionals withXslt [ (hardenDep libxml2) (hardenDep libxslt) ]
    ++ buildInputs ++ mapModules "inputs"
    ++ lib.optional withGeoIP (hardenDep geoip)
    ++ lib.optional withImageFilter (hardenDep gd);

  configureFlags = [
    "--sbin-path=bin/nginx"
    "--with-http_ssl_module"
    "--with-http_v2_module"
    "--with-http_v3_module"
    "--with-compat"
    "--with-http_json_module"
    "--with-http_realip_module"
    "--with-http_addition_module"
    "--with-http_sub_module"
    "--with-http_flv_module"
    "--with-http_mp4_module"
    "--with-http_gunzip_module"
    "--with-http_gzip_static_module"
    "--with-http_auth_request_module"
    "--with-http_random_index_module"
    "--with-http_secure_link_module"
    "--with-http_degradation_module"
    "--with-http_stub_status_module"
    "--with-threads"
    "--with-pcre-jit"
    # Default log and pid paths that work on a read-only root as a non-root
    # user: logs go to the container's stdout and stderr, the pid file to /tmp.
    "--http-log-path=/dev/stdout"
    "--error-log-path=stderr"
    "--pid-path=/tmp/nginx.pid"
    "--http-client-body-temp-path=/tmp/nginx_client_body"
    "--http-proxy-temp-path=/tmp/nginx_proxy"
    "--http-fastcgi-temp-path=/tmp/nginx_fastcgi"
    "--http-uwsgi-temp-path=/tmp/nginx_uwsgi"
    "--http-scgi-temp-path=/tmp/nginx_scgi"
  ] ++ lib.optionals withDebug [ "--with-debug" ]
    ++ lib.optional withXslt "--with-http_xslt_module"
    ++ lib.optional withDav "--with-http_dav_module"
    ++ lib.optional withControlApi "--with-control-api"
    ++ lib.optionals withKTLS [ "--with-openssl-opt=enable-ktls" ]
    ++ lib.optionals withStream [
      "--with-stream"
      "--with-stream_realip_module"
      "--with-stream_ssl_module"
      "--with-stream_ssl_preread_module"
    ] ++ lib.optionals withMail [ "--with-mail" "--with-mail_ssl_module" ]
    ++ lib.optionals withPerl [
      "--with-http_perl_module"
      "--with-perl=${perl}/bin/perl"
      "--with-perl_modules_path=lib/perl5"
    ] ++ lib.optional withImageFilter "--with-http_image_filter_module"
    ++ lib.optional withSlice "--with-http_slice_module"
    ++ lib.optionals withGeoIP ([ "--with-http_geoip_module" ]
      ++ lib.optional withStream "--with-stream_geoip_module")
    ++ lib.optional (with stdenv.hostPlatform; isLinux || isFreeBSD)
    "--with-file-aio" ++ configureFlags
    ++ map (mod: "--add-module=${mod.src}") modules;

  env.NIX_CFLAGS_COMPILE = toString
    (lib.optional withXslt "-I${libxml2.dev}/include/libxml2" ++ [
      "-Wno-error=implicit-fallthrough"
      (
        # zlib-ng patch needs this
        if stdenv.cc.isGNU then
          "-Wno-error=discarded-qualifiers"
        else
          "-Wno-error=incompatible-pointer-types-discards-qualifiers")
    ]
    # Note: Clang -Wno-unused-command-line-argument is passed via --with-cc-opt
      ++ lib.optionals
      (stdenv.cc.isGNU && lib.versionAtLeast stdenv.cc.version "11") [
        # fix build vts module on gcc11
        "-Wno-error=stringop-overread"
      ] ++ lib.optionals stdenv.hostPlatform.isDarwin [
        "-Wno-error=deprecated-declarations"
        "-Wno-error=gnu-folding-constant"
        "-Wno-error=unused-but-set-variable"
      ] ++ lib.optionals stdenv.hostPlatform.isMusl [
        # fix sys/cdefs.h is deprecated
        "-Wno-error=cpp"
      ]
      # Note: fortify, stackprotector, format flags are handled by hardeningEnable
      ++ hardeningCflags
      # Note: Clang CFI and SafeStack flags are passed via --with-cc-opt in configureFlags
      # because nginx's configure generates Makefiles that don't inherit NIX_CFLAGS_COMPILE
    );

  configurePlatforms = [ ];

  # Disable _multioutConfig hook which adds --bindir=$out/bin into configureFlags,
  # which breaks build, since nginx does not actually use autoconf.
  preConfigure = ''
    setOutputFlags=
  ''
    # Inject Clang hardening flags by patching auto/cc/conf before configure runs
    # Must insert BEFORE the lines that merge NGX_CC_OPT/NGX_LD_OPT into CFLAGS
    + lib.optionalString (ccOptFlags != "") ''
      sed -i 's|^CFLAGS="\$CFLAGS \$NGX_CC_OPT"|NGX_CC_OPT="$NGX_CC_OPT ${ccOptFlags}"\n&|' auto/cc/conf
    '' + lib.optionalString (ldOptFlags != "") ''
      sed -i 's|^NGX_TEST_LD_OPT="\$NGX_LD_OPT"|NGX_LD_OPT="$NGX_LD_OPT ${ldOptFlags}"\n&|' auto/cc/conf
    '' + preConfigure
    + lib.concatMapStringsSep "\n" (mod: mod.preConfigure or "") modules;

  patches = map fixPatch ([
    (replaceVars ../patches/nix-etag-1.15.4.patch {
      nixStoreDir = builtins.storeDir;
      nixStoreDirLen = toString (builtins.stringLength builtins.storeDir);
    })
    ../patches/nix-skip-check-logs-path.patch
    # Calls the next body filter through a function of the exact
    # ngx_output_chain_filter_pt type, so the CFI indirect call check passes.
    ../patches/nginx-cfi-copy-filter.patch
  ] ++ lib.optionals (lib.elem pname [ "nginx" "nginxQuic" "tengine" ]) [
    # https://github.com/NixOS/nixpkgs/issues/357522
    # https://github.com/zlib-ng/patches/blob/5a036c0a00120c75ee573b27f4f44ade80d82ff2/nginx/README.md
    ../patches/nginx-zlib-ng.patch
  ] ++ lib.optionals (stdenv.hostPlatform != stdenv.buildPlatform) [
    (fetchpatch {
      url =
        "https://raw.githubusercontent.com/openwrt/packages/c057dfb09c7027287c7862afab965a4cd95293a3/net/nginx/patches/102-sizeof_test_fix.patch";
      sha256 = "0i2k30ac8d7inj9l6bl0684kjglam2f68z8lf3xggcc2i5wzhh8a";
    })
    (fetchpatch {
      url =
        "https://raw.githubusercontent.com/openwrt/packages/c057dfb09c7027287c7862afab965a4cd95293a3/net/nginx/patches/101-feature_test_fix.patch";
      sha256 = "0v6890a85aqmw60pgj3mm7g8nkaphgq65dj4v9c6h58wdsrc6f0y";
    })
    (fetchpatch {
      url =
        "https://raw.githubusercontent.com/openwrt/packages/c057dfb09c7027287c7862afab965a4cd95293a3/net/nginx/patches/103-sys_nerr.patch";
      sha256 = "0s497x6mkz947aw29wdy073k8dyjq8j99lax1a1mzpikzr4rxlmd";
    })
  ] ++ mapModules "patches") ++ extraPatches;

  inherit postPatch;

  hardeningEnable = lib.optionals withHardening hardening.enable;

  # Inject CFI/LTO LD flags into Makefile after configure completes
  # (CFI can't pass nginx's configure linker test because it requires LTO bitcode)
  postConfigure = lib.optionalString (ldOptFlagsPost != "") ''
    echo "Injecting CFI/LTO flags into Makefile LINK variable..."
    # Add LTO/CFI flags to the LINK line in the generated Makefile
    sed -i 's|^LINK =\t\(.*\)|LINK =\t\1 ${ldOptFlagsPost}|' objs/Makefile
    # Verify the change
    grep "^LINK" objs/Makefile || true
  '';

  enableParallelBuilding = true;

  preInstall = ''
    mkdir -p $doc
    cp -r ${nginx-doc}/* $doc

    # TODO: make it unconditional when `openresty` and `nginx` are not
    # sharing this code.
    if [[ -e man/nginx.8 ]]; then
      installManPage man/nginx.8
    fi
  '' + preInstall;

  disallowedReferences = map (m: m.src) modules;

  postInstall = let
    noSourceRefs = lib.concatMapStrings (m: ''
      remove-references-to -t ${m.src} $out/bin/nginx
    '') modules;
  in noSourceRefs + postInstall;

  passthru = {
    inherit modules;
    tests = {
      inherit (nixosTests)
        nginx nginx-auth nginx-etag nginx-etag-compression nginx-globalredirect
        nginx-http3 nginx-proxyprotocol nginx-pubhtml nginx-sso
        nginx-status-page nginx-unix-socket;
      variants = lib.recurseIntoAttrs nixosTests.nginx-variants;
      acme-integration = nixosTests.acme;
    } // passthru.tests;

    # Facts the image manifest reports (see lib/manifest.nix).
    features = {
      enabled = map (lib.removePrefix "--with-")
        (lib.filter (f: lib.hasPrefix "--with-" f && !lib.hasInfix "=" f)
          finalAttrs.configureFlags);
      disabled = map (lib.removePrefix "--with-")
        (lib.filter (f: !(lib.elem f finalAttrs.configureFlags))
          optionalModuleFlags);
      # Dynamic modules the upstream image ships and this package does not build.
      upstreamMissing = [ "acme" "geoip" "image_filter" "njs" ];
    };
    hardening = {
      compiler = stdenv.cc.name;
      hardeningEnable = finalAttrs.hardeningEnable;
      compileFlags = hardeningCflags;
      ccOpt = ccOptFlags;
      ldOpt = ldOptFlags;
      ldOptPostConfigure = ldOptFlagsPost;
      inherit sanitizers;
    };
    # Build-integration patches; none of them fixes a CVE.
    nixPatches = [
      "nix-etag-1.15.4.patch"
      "nix-skip-check-logs-path.patch"
      "nginx-cfi-copy-filter.patch"
      "nginx-zlib-ng.patch"
    ];
  };

  meta = if meta != null then
    meta
  else
    with lib; {
      description = "Reverse proxy and lightweight webserver";
      mainProgram = "nginx";
      homepage = "http://nginx.org";
      license = [ licenses.bsd2 ] ++ concatMap (m: m.meta.license) modules;
      platforms = platforms.all;
      maintainers = with maintainers;
        [ fpletz raitobezarius ] ++ teams.helsinki-systems.members
        ++ teams.stridtech.members;
    };
})
