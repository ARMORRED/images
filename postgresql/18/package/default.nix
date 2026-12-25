# PostgreSQL server, clients and contrib modules, built from the upstream release archive.
{ lib, stdenv, callPackage, runCommand, llvmPackages, bison, flex, perl
, pkg-config, patchelf, removeReferencesTo, tzdata,

# These libraries keep the default compiler.
libselinux, libuuid, linux-pam, numactl, systemdLibs,

# The shared profile, and its function that rebuilds a dependency; see lib/hardening.nix.
hardening, hardenDep,

withJit ? true, withGssapi ? true, withLdap ? true, withPam ? true
, withSystemd ? true, withSelinux ? true, withNuma ? true, withIoUring ? true
, withXml ? true, withServerFiles ? true, withOpenAccessRules ? true
, withExternalLibraries ? true
, withTrustedExtensions ? true, withRemoteExtensions ? true,

version, src, extraPatches ? [ ], }:

let
  deps = callPackage ./dependencies.nix { inherit hardenDep; };

  required = { inherit (deps) openssl icu lz4 zstd; };

  # Optional features and the library each one links. flag is the configure option,
  # when it has another name.
  optional = {
    jit = {
      on = withJit;
      flag = "llvm";
      input = llvmPackages.llvm;
    };
    gssapi = {
      on = withGssapi;
      input = deps.libkrb5;
    };
    ldap = {
      on = withLdap;
      input = deps.openldap;
    };
    pam = {
      on = withPam;
      input = linux-pam;
    };
    systemd = {
      on = withSystemd;
      input = systemdLibs;
    };
    selinux = {
      on = withSelinux;
      input = libselinux;
    };
    numa = {
      on = withNuma;
      flag = "libnuma";
      input = numactl;
    };
    io_uring = {
      on = withIoUring;
      flag = "liburing";
      input = deps.liburing;
    };
    libxml = {
      on = withXml;
      input = deps.libxml2;
    };
    libxslt = {
      on = withXml;
      input = deps.libxslt;
    };
  };

  isOn = _: feature: feature.on;
  isOff = _: feature: !feature.on;

  # What the upstream image configures and no tier has: message translations (the image
  # has no locale that selects them), DTrace probes, and the libpq OAuth client flow
  # (libcurl), whose module the upstream image does not ship either.
  leftOut = [ "nls" "dtrace" "libcurl" ];

  # Parts of the server that no configure option selects.
  builtIn = {
    server-files-from-sql = withServerFiles;
    open-access-rules = withOpenAccessRules;
    external-libraries = withExternalLibraries;
    trusted-extensions = withTrustedExtensions;
    remote-extensions = withRemoteExtensions;
  };

  # Extensions that reach other servers or files, and the sample trigger refint.
  remoteExtensions = [ "dblink" "file_fdw" "postgres_fdw" "refint" ];

  # Modules that run a command or write files where a setting says.
  serverFileModules = [ "basebackup_to_shell" "basic_archive" ];

  buildInputs = lib.attrValues required ++ [ deps.zlib deps.readline libuuid ]
    ++ lib.mapAttrsToList (_: feature: feature.input)
    (lib.filterAttrs isOn optional);

  # Headers and build tools of the libraries: nothing in the image refers to them.
  devInputs =
    map (input: input.dev) (lib.filter (input: input ? dev) buildInputs)
    ++ [ stdenv.cc stdenv.cc.libc.dev ];

  # The shared library alone: the llvm package also holds every static library.
  llvmRuntime = runCommand "llvm-runtime-${llvmPackages.llvm.version}" { } ''
    mkdir -p $out/lib
    cp -d ${llvmPackages.llvm.lib}/lib/libLLVM*.so* $out/lib/
  '';

  # SafeStack keeps return addresses on a stack apart from the buffers. Every object of
  # PostgreSQL is instrumented, except the LLVM bitcode that JIT inlines; the libraries
  # it links are not.
  # CFI is not used: its check of indirect calls stops the server at the first call into a
  # loaded module (dfmgr.c, fmgr.c), and initdb already loads one.
  sanitizers = [ "safe-stack" ];
  sanitizerFlags = map (name: "-fsanitize=${name}") sanitizers;

in stdenv.mkDerivation (finalAttrs: {
  pname = "postgresql";
  inherit version src buildInputs;

  patches = extraPatches;

  strictDeps = true;

  nativeBuildInputs = [ bison flex perl pkg-config patchelf removeReferencesTo ]
    ++ lib.optional withJit llvmPackages.llvm.dev;

  # The socket directory is the one of the upstream image.
  postPatch = ''
    substituteInPlace src/include/pg_config_manual.h --replace-fail \
      '#define DEFAULT_PGSOCKET_DIR  "/tmp"' \
      '#define DEFAULT_PGSOCKET_DIR  "/var/run/postgresql"'
  '';

  configureFlags = [
    "--sysconfdir=/etc/postgresql-common"
    "--datadir=${placeholder "out"}/share/postgresql"
    "--with-system-tzdata=${tzdata}/share/zoneinfo"
    "--with-uuid=e2fs"
  ] ++ map (name: "--with-${name}") (lib.attrNames required)
    ++ lib.mapAttrsToList
    (name: feature: lib.withFeature feature.on (feature.flag or name)) optional;

  hardeningEnable = hardening.enable;
  env = {
    NIX_CFLAGS_COMPILE = toString hardening.cflags;
    CFLAGS = toString ([ "-O2" ] ++ sanitizerFlags);
    CXXFLAGS = toString ([ "-O2" ] ++ sanitizerFlags);
  };

  # The server records its configure options; this one holds the paths of build inputs.
  postConfigure = ''
    sed -i "s|'PKG_CONFIG_PATH=[^']*'||" src/include/pg_config.h
  '';

  enableParallelBuilding = true;
  buildFlags = [ "world-bin" ];
  installTargets = [ "install-world-bin" ];

  # The regression suites of the server and of the contrib modules.
  doCheck = true;
  checkPhase = ''
    runHook preCheck
    make check MAX_CONNECTIONS=20 || { cat src/test/regress/regression.diffs; exit 1; }
    make -C contrib check || { cat contrib/*/regression.diffs; exit 1; }
    runHook postCheck
  '';

  # The regression suites load a library of the build directory and use files of the
  # server, so these restrictions are applied after them; the install step compiles the
  # changed files again.
  postCheck = lib.optionalString (!withExternalLibraries) ''
    patch -p1 < ${./library-directory.patch}
  '' + lib.optionalString (!withServerFiles) ''
    patch -p1 < ${./no-server-files.patch}
  '' + lib.optionalString (!withOpenAccessRules) ''
    patch -p1 < ${./password-rules.patch}
  '';

  postInstall = ''
    # Development files: headers, static libraries, extension build system, ecpg.
    rm -r $out/include $out/lib/pgxs $out/lib/pkgconfig $out/lib/*.a
    rm $out/bin/ecpg $out/bin/pg_config $out/lib/libecpg* $out/lib/libpgtypes*

    substituteInPlace $out/share/postgresql/postgresql.conf.sample --replace-fail \
      "#listen_addresses = 'localhost'" "listen_addresses = '*'"
  '' + lib.optionalString withJit ''
    patchelf --set-rpath \
      "$(patchelf --print-rpath $out/lib/llvmjit.so | sed 's|${llvmPackages.llvm.lib}|${llvmRuntime}|g')" \
      $out/lib/llvmjit.so
  '' + lib.optionalString (!withRemoteExtensions) ''
    for name in ${toString remoteExtensions}; do
      rm $out/lib/$name.so $out/share/postgresql/extension/$name.control \
        $out/share/postgresql/extension/$name--*.sql
    done
  '' + lib.optionalString (!withServerFiles) ''
    for name in ${toString serverFileModules}; do
      rm $out/lib/$name.so
    done
  '' + lib.optionalString (!withTrustedExtensions) ''
    # plpgsql is installed in every new database.
    find $out/share/postgresql/extension -name '*.control' ! -name plpgsql.control \
      -exec sed -i 's/^trusted = true$/trusted = false/' {} +
  '';

  # The programs record their compiler options, and the bitcode the paths of headers.
  postFixup = ''
    find $out -type f -exec remove-references-to \
      ${lib.concatMapStringsSep " " (input: "-t ${input}") devInputs} {} +
  '';

  disallowedRequisites = devInputs;

  # Facts the image manifest reports (see lib/manifest.nix).
  passthru = {
    features = {
      enabled = lib.attrNames required
        ++ lib.attrNames (lib.filterAttrs isOn optional)
        ++ lib.attrNames (lib.filterAttrs (_: on: on) builtIn);
      disabled = lib.attrNames (lib.filterAttrs isOff optional)
        ++ lib.attrNames (lib.filterAttrs (_: on: !on) builtIn) ++ leftOut;
    };
    hardening = {
      compiler = stdenv.cc.name;
      inherit (finalAttrs) hardeningEnable;
      compileFlags = hardening.cflags ++ sanitizerFlags;
      sanitizers = {
        flags = sanitizers;
        checking = sanitizers;
      };
    };
    # Source change made in postPatch; it does not fix a CVE.
    nixPatches = [ "default-socket-directory" ]
      ++ lib.optional (!withExternalLibraries) "library-directory.patch"
      ++ lib.optional (!withServerFiles) "no-server-files.patch"
      ++ lib.optional (!withOpenAccessRules) "password-rules.patch";
  };

  meta = {
    description = "Object-relational database system";
    homepage = "https://www.postgresql.org";
    license = lib.licenses.postgresql;
    platforms = lib.platforms.linux;
    mainProgram = "postgres";
  };
})
