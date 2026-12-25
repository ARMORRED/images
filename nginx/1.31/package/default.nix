{ lib, stdenv, fetchpatch, openssl, zlib-ng, pcre2, libxml2, libxslt, nginx-doc
, nixosTests, installShellFiles, replaceVars, removeReferencesTo, gd, geoip
, perl, stdenvAdapters

# The shared profile, and its function that rebuilds a dependency; see lib/hardening.nix.
, hardening, hardenDep, libxcrypt

# Surface switches, all on for the upstream feature set; see tiers.nix.
, withHttp3 ? true, withMediaModules ? true, withRewriteModules ? true
, withBackendProtocols ? true, withIndexing ? true, withStatus ? true
, withClientModules ? true, withPlugins ? true, withPcreJit ? true
  # Password hashes and a root start that upstream takes.
, withWeakPasswords ? true, withRootStart ? true
  # Templates and scripts that the entrypoint of the upstream image applies.
, withEntrypoint ? true
  # Stricter defaults for directives a configuration does not set.
, withStrictDefaults ? false
  # SafeStack and zeroed stack variables in nginx and in the libraries it links.
, withDeepHardening ? false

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

  deepCflags = [ "-ftrivial-auto-var-init=zero" ];

  # A library nginx links. With deep hardening its stack buffers live on the
  # unsafe stack too; the SafeStack runtime comes from the nginx executable.
  safeStackLib = flags: pkg:
    pkg.override {
      stdenv = stdenvAdapters.withCFlags
        ([ "-fcf-protection=full" "-fsanitize=safe-stack" ] ++ deepCflags
          ++ flags) stdenv;
    };
  hardenLib = pkg:
    if withDeepHardening then safeStackLib [ ] pkg else hardenDep pkg;

  # OpenSSL links its libraries with -z,defs, which refuses the runtime's
  # symbols: they are left for the executable to resolve.
  opensslLib = if withDeepHardening then
    safeStackLib [ "-Wl,-z,undefs" "-Wno-unused-command-line-argument" ] openssl
  else
    hardenDep openssl;

  pcre2Lib = (hardenLib pcre2).overrideAttrs (old:
    lib.optionalAttrs (!withPcreJit) {
      configureFlags = old.configureFlags ++ [ "--disable-jit" ];
    });

  # Modules nginx builds unless told otherwise, by the switch that keeps them.
  defaultModules = [
    {
      keep = withBackendProtocols;
      names = [ "fastcgi" "uwsgi" "scgi" "grpc" "memcached" ];
    }
    {
      keep = withRewriteModules;
      names = [ "ssi" "mirror" ];
    }
    {
      keep = withIndexing;
      names = [ "autoindex" ];
    }
    {
      keep = withClientModules;
      names = [ "userid" "browser" "empty_gif" ];
    }
  ];
  removedModules =
    lib.concatMap (m: lib.optionals (!m.keep) m.names) defaultModules;

  # Sets `new` for `old` on the line after `marker`; fails when it is not there.
  replaceAfter = file: marker: old: new: ''
    sed -i '\#${marker}#{n;s#${old}#${new}#}' ${file}
    grep -A1 -- '${marker}' ${file} | grep -qF -- '${new}'
  '';
  httpCore = "src/http/ngx_http_core_module.c";
  proxy = "src/http/modules/ngx_http_proxy_module.c";
  strictCiphers = "ECDHE+AESGCM:ECDHE+CHACHA20";

  # ngx_open_glob passes glob() no error function, and an error function misses
  # literal names behind a wildcard: a directory the process cannot read is left
  # out of an include and its rules with it. The directory hooks of glob() see
  # every access, so such a directory fails the include. Absent paths do not.
  includeDirectoryPatch = ''
    substituteInPlace src/os/unix/ngx_files.c --replace-fail \
      'ngx_int_t
    ngx_open_glob(ngx_glob_t *gl)' \
      'static ngx_err_t  ngx_glob_err;


    static void
    ngx_glob_fail(const char *path)
    {
        ngx_err_t  err;

        err = ngx_errno;

        if (err != NGX_ENOENT && err != NGX_ENOTDIR) {
            ngx_glob_err = err;
            ngx_log_error(NGX_LOG_EMERG, ngx_cycle->log, err,
                          "cannot read \"%s\"", path);
        }

        ngx_set_errno(err);
    }


    static void *
    ngx_glob_opendir(const char *path)
    {
        DIR  *dir;

        dir = opendir(path);

        if (dir == NULL || access(path, X_OK) == -1) {
            ngx_glob_fail(path);
        }

        return dir;
    }


    static struct dirent *
    ngx_glob_readdir(void *dir)
    {
        return readdir(dir);
    }


    static void
    ngx_glob_closedir(void *dir)
    {
        (void) closedir(dir);
    }


    static int
    ngx_glob_stat(const char *path, struct stat *sb)
    {
        int  n;

        n = stat(path, sb);

        if (n == -1) {
            ngx_glob_fail(path);
        }

        return n;
    }


    static int
    ngx_glob_lstat(const char *path, struct stat *sb)
    {
        int  n;

        n = lstat(path, sb);

        if (n == -1) {
            ngx_glob_fail(path);
        }

        return n;
    }


    ngx_int_t
    ngx_open_glob(ngx_glob_t *gl)'
    substituteInPlace src/os/unix/ngx_files.c --replace-fail \
      'n = glob((char *) gl->pattern, 0, NULL, &gl->pglob);' \
      'ngx_glob_err = 0;

        gl->pglob.gl_opendir = ngx_glob_opendir;
        gl->pglob.gl_readdir = ngx_glob_readdir;
        gl->pglob.gl_closedir = ngx_glob_closedir;
        gl->pglob.gl_stat = ngx_glob_stat;
        gl->pglob.gl_lstat = ngx_glob_lstat;

        n = glob((char *) gl->pattern, GLOB_ALTDIRFUNC, NULL, &gl->pglob);

        if (ngx_glob_err) {
            globfree(&gl->pglob);
            ngx_set_errno(ngx_glob_err);
            return NGX_ERROR;
        }'
  '';

  # No configuration has to ask for the version to stay out of responses.
  serverTokensPatch =
    replaceAfter httpCore "prev->server_tokens," "NGX_HTTP_SERVER_TOKENS_ON"
    "NGX_HTTP_SERVER_TOKENS_OFF";

  strictDefaultsPatch = ''
    substituteInPlace src/event/ngx_event_openssl.h --replace-fail \
      '(NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3)' '(NGX_SSL_TLSv1_3)'
    substituteInPlace src/http/modules/ngx_http_ssl_module.c \
      --replace-fail '"HIGH:!aNULL:!MD5"' '"${strictCiphers}"' \
      --replace-fail 'prev->session_tickets, 1)' 'prev->session_tickets, 0)'
    substituteInPlace ${httpCore} \
      --replace-fail 'prev->client_header_timeout, 60000)' 'prev->client_header_timeout, 10000)' \
      --replace-fail 'prev->client_body_timeout, 60000)' 'prev->client_body_timeout, 10000)' \
      --replace-fail 'prev->send_timeout, 60000)' 'prev->send_timeout, 10000)'
  ''
    + replaceAfter httpCore "prev->disable_symlinks," "NGX_DISABLE_SYMLINKS_OFF"
    "NGX_DISABLE_SYMLINKS_ON"
    + replaceAfter proxy "prev->ssl_ciphers," ''"DEFAULT"''
    ''"${strictCiphers}"'' + ''
      substituteInPlace ${httpCore} --replace-fail \
        'prev->reset_timedout_connection, 0)' 'prev->reset_timedout_connection, 1)'
      substituteInPlace ${proxy} \
        --replace-fail 'prev->upstream.ssl_server_name, 0)' 'prev->upstream.ssl_server_name, 1)' \
        --replace-fail 'prev->upstream.ssl_verify, 0)' 'prev->upstream.ssl_verify, 1)' \
        --replace-fail 'prev->ssl_trusted_certificate, "")' \
          'prev->ssl_trusted_certificate, "/etc/ssl/certs/ca-certificates.crt")'
    '';

  # auth_basic takes bcrypt, yescrypt and SHA-512 crypt entries only; any other
  # entry refuses the login.
  strongPasswordsPatch = ''
    substituteInPlace src/http/modules/ngx_http_auth_basic_module.c --replace-fail \
      'rc = ngx_crypt(r->pool, r->headers_in.passwd.data, passwd->data,' \
      'if (ngx_strncmp(passwd->data, "$2a$", 4) != 0
        && ngx_strncmp(passwd->data, "$2b$", 4) != 0
        && ngx_strncmp(passwd->data, "$2y$", 4) != 0
        && ngx_strncmp(passwd->data, "$y$", 3) != 0
        && ngx_strncmp(passwd->data, "$6$", 3) != 0)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "user \"%V\": password hash format is not allowed, "
                      "use bcrypt, yescrypt or SHA-512 crypt",
                      &r->headers_in.user);
        return ngx_http_auth_basic_set_realm(r, realm);
    }

    rc = ngx_crypt(r->pool, r->headers_in.passwd.data, passwd->data,'
  '';

  # Without an entrypoint a mounted template or script has no effect, and with it
  # the access rules it holds: the server does not start. A directory that
  # cannot be read counts as one with content.
  noEntrypointPatch = ''
    substituteInPlace src/core/nginx.c --replace-fail \
      'int ngx_cdecl
    main(int argc, char *const *argv)' \
      'static ngx_int_t
    ngx_no_entrypoint_input(const char *path)
    {
        DIR            *dir;
        struct dirent  *entry;

        dir = opendir(path);

        if (dir == NULL) {
            if (ngx_errno == NGX_ENOENT) {
                return NGX_OK;
            }

            ngx_log_stderr(ngx_errno, "refusing to start: %s cannot be read", path);
            return NGX_ERROR;
        }

        for ( ;; ) {
            ngx_set_errno(0);
            entry = readdir(dir);

            if (entry == NULL) {
                break;
            }

            if (ngx_strcmp(entry->d_name, ".") != 0
                && ngx_strcmp(entry->d_name, "..") != 0)
            {
                ngx_log_stderr(0, "refusing to start: %s is not empty, and this "
                               "image applies no templates or entrypoint scripts: "
                               "mount the finished configuration", path);
                closedir(dir);
                return NGX_ERROR;
            }
        }

        if (ngx_errno) {
            ngx_log_stderr(ngx_errno, "refusing to start: %s cannot be read", path);
            closedir(dir);
            return NGX_ERROR;
        }

        closedir(dir);
        return NGX_OK;
    }


    int ngx_cdecl
    main(int argc, char *const *argv)'
    substituteInPlace src/core/nginx.c --replace-fail \
      '/* TODO */ ngx_max_sockets = -1;' \
      'if (getenv("NGINX_ENVSUBST_TEMPLATE_DIR") != NULL
            && getenv("NGINX_ENVSUBST_TEMPLATE_DIR")[0] != 0)
        {
            ngx_log_stderr(0, "refusing to start: NGINX_ENVSUBST_TEMPLATE_DIR is "
                           "set, and this image applies no templates: mount the "
                           "finished configuration");
            return 1;
        }

        if (ngx_no_entrypoint_input("/etc/nginx/templates") != NGX_OK
            || ngx_no_entrypoint_input("/docker-entrypoint.d") != NGX_OK)
        {
            return 1;
        }

        /* TODO */ ngx_max_sockets = -1;'
  '';

  # A prefix location without a trailing slash whose alias ends in one, or in
  # `/.`, serves the parent of the aliased directory: /x../ for `location /x`.
  # A literal alias is refused at load. The value of a variable is known per
  # request: then a URI that leaves the location's directory is refused.
  aliasTraversalPatch = ''
    substituteInPlace src/http/ngx_http_core_module.c --replace-fail \
      'clcf->alias = alias ? clcf->name.len : 0;' \
      'if (alias && !clcf->exact_match && clcf->regex == NULL
            && clcf->name.len && clcf->name.data[clcf->name.len - 1] != '"'"'/'"'"'
            && value[1].len
            && (value[1].data[value[1].len - 1] == '"'"'/'"'"'
                || (value[1].len > 1 && value[1].data[value[1].len - 1] == '"'"'.'"'"'
                    && value[1].data[value[1].len - 2] == '"'"'/'"'"')))
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "location \"%V\" has no trailing slash and its "
                               "alias ends in a slash: end both with a slash",
                               &clcf->name);
            return NGX_CONF_ERROR;
        }

        clcf->alias = alias ? clcf->name.len : 0;'
    substituteInPlace src/http/ngx_http_core_module.c --replace-fail \
      '*root_length = path->len - reserved;' \
      '*root_length = path->len - reserved;

            if (alias && alias != NGX_MAX_SIZE_T_VALUE && r->uri.len > alias
                && r->uri.data[alias - 1] != '"'"'/'"'"' && r->uri.data[alias] != '"'"'/'"'"'
                && ((*root_length
                     && path->data[*root_length - 1] == '"'"'/'"'"')
                    || (*root_length > 1
                        && path->data[*root_length - 1] == '"'"'.'"'"'
                        && path->data[*root_length - 2] == '"'"'/'"'"')))
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "request refused: the location has no trailing "
                              "slash and its alias ends in a slash");
                return NULL;
            }'
  '';

  # Build combined compiler and linker options for nginx's configure
  # (nginx only accepts one --with-cc-opt and --with-ld-opt)
  ccOptFlags = lib.concatStringsSep " "
    (lib.optionals stdenv.cc.isClang [ "-Wno-unused-command-line-argument" ]
      ++ lib.optionals (withHardening && stdenv.cc.isClang) [
        "-fsanitize=safe-stack"
        "-flto"
        "-fvisibility=hidden"
        "-fsanitize=cfi"
      ] ++ lib.optionals withDeepHardening deepCflags);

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
  hardeningCflags = lib.optionals withHardening hardening.cflags
    ++ lib.optionals withDeepHardening deepCflags;

  # Configure flags that switch an optional module on or off
  optionalModuleFlags = [
    "--with-debug"
    "--with-http_v3_module"
    "--with-http_flv_module"
    "--with-http_mp4_module"
    "--with-http_gunzip_module"
    "--with-http_addition_module"
    "--with-http_sub_module"
    "--with-http_random_index_module"
    "--with-http_stub_status_module"
    "--with-http_perl_module"
    "--with-mail"
    "--with-http_geoip_module"
    "--with-http_image_filter_module"
    "--with-http_slice_module"
    "--with-stream"
    "--with-http_xslt_module"
    "--with-http_dav_module"
    "--with-control-api"
    "--with-http_json_module"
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
    opensslLib
    (hardenLib zlib-ng)
    pcre2Lib
    (hardenDep (if withWeakPasswords then
      libxcrypt.override { enableHashes = "all"; }
    else
      libxcrypt))
  ] ++ lib.optional withPerl (hardenDep perl) ++ lib.optionals withXslt [
    (hardenDep libxml2)
    (hardenDep (libxslt.override { libxml2 = hardenDep libxml2; }))
  ] ++ buildInputs ++ mapModules "inputs"
    ++ lib.optional withGeoIP (hardenDep geoip)
    ++ lib.optional withImageFilter (hardenDep gd);

  configureFlags = [
    "--sbin-path=bin/nginx"
    "--with-http_ssl_module"
    "--with-http_v2_module"
    "--with-compat"
    "--with-http_realip_module"
    "--with-http_gzip_static_module"
    "--with-http_auth_request_module"
    "--with-http_secure_link_module"
    "--with-http_degradation_module"
    "--with-threads"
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
  ] ++ lib.optionals withDebug [
    "--with-debug"
  ]
  # Started as root, the workers change to nobody:nobody.
    ++ lib.optional withRootStart "--group=nobody"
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
    ++ lib.optional (withSlice && withRewriteModules) "--with-http_slice_module"
    ++ lib.optional withHttp3 "--with-http_v3_module"
    ++ lib.optionals withMediaModules [
      "--with-http_flv_module"
      "--with-http_mp4_module"
      "--with-http_gunzip_module"
    ] ++ lib.optionals withRewriteModules [
      "--with-http_addition_module"
      "--with-http_sub_module"
    ] ++ lib.optional withIndexing "--with-http_random_index_module"
    ++ lib.optional withStatus "--with-http_stub_status_module"
    ++ lib.optional withClientModules "--with-http_json_module"
    ++ lib.optional withPcreJit "--with-pcre-jit"
    ++ map (m: "--without-http_${m}_module") removedModules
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
      ++ hardeningCflags ++ lib.optional (!withPlugins) "-DOPENSSL_NO_ENGINE"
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

  postPatch = includeDirectoryPatch + serverTokensPatch
    + lib.optionalString withStrictDefaults strictDefaultsPatch
    + lib.optionalString (!withWeakPasswords) strongPasswordsPatch
    + lib.optionalString (!withEntrypoint) noEntrypointPatch
    + lib.optionalString withStrictDefaults aliasTraversalPatch + postPatch;

  hardeningEnable = lib.optionals withHardening hardening.enable;

  # Inject CFI/LTO LD flags into Makefile after configure completes
  # (CFI can't pass nginx's configure linker test because it requires LTO bitcode)
  # The binary reads the upstream image's configuration path; make install
  # still writes the stock files under $out.
  postConfigure = ''
    sed -i \
      -e 's|^#define NGX_CONF_PREFIX .*|#define NGX_CONF_PREFIX  "/etc/nginx/"|' \
      -e 's|^#define NGX_CONF_PATH .*|#define NGX_CONF_PATH  "/etc/nginx/nginx.conf"|' \
      objs/ngx_auto_config.h
    grep -qF '"/etc/nginx/nginx.conf"' objs/ngx_auto_config.h
  '' + lib.optionalString (!withPlugins) ''
    # load_module answers "not supported".
    sed -i '/^#define NGX_HAVE_DLOPEN /d' objs/ngx_auto_config.h
    ! grep -q NGX_HAVE_DLOPEN objs/ngx_auto_config.h
  '' + lib.optionalString (ldOptFlagsPost != "") ''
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
    pcre2 = pcre2Lib;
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
      disabled = let
        names = map (lib.removePrefix "--with-")
          (lib.filter (f: !(lib.elem f finalAttrs.configureFlags))
            optionalModuleFlags) ++ map (m: "http_${m}_module") removedModules
          ++ lib.optional (!withPcreJit) "pcre-jit"
          ++ lib.optional (!withPlugins) "load_module"
          ++ lib.optional (!withWeakPasswords) "weak-password-hashes";
      in assert lib.assertMsg (lib.unique names == names)
        "nginx: features.disabled holds a name twice";
      names;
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
      librarySafeStack = withDeepHardening;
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
