# Image contents, user and runtime configuration of each tier.
{ pkgs, nginx, tier, version }:
let
  inherit (pkgs) lib;
  hardened = tier == "hardened";

  securityHeaders = indent:
    lib.concatMapStrings (h: ''
      ${indent}add_header ${h} always;
    '') [
      "X-Content-Type-Options nosniff"
      "X-Frame-Options DENY"
      ''X-XSS-Protection "1; mode=block"''
    ];

  # hardened sends the headers from the default server alone, so a mounted
  # server block answers as it does with upstream. locked sends them from every
  # server block that sets no header of its own.
  nginxConf = pkgs.replaceVars ./config/nginx.conf {
    httpHeaders = lib.optionalString (!hardened) ''

      ${securityHeaders "    "}'';
    # Stream templates of the entrypoint are rendered into this directory.
    stream = lib.optionalString hardened ''

      stream {
          include /etc/nginx/stream-conf.d/*.conf;
      }
    '';
    tempPaths = lib.optionalString hardened ''
      ${"    "}fastcgi_temp_path /tmp/fastcgi;
          uwsgi_temp_path /tmp/uwsgi;
          scgi_temp_path /tmp/scgi;
    '';
  };
  defaultConf = pkgs.replaceVars ./config/default.conf {
    serverHeaders = lib.optionalString hardened ''

      ${securityHeaders "    "}'';
  };

  # The parameter files upstream configurations include.
  includes = [ "mime.types" ] ++ lib.optionals hardened [
    "fastcgi.conf"
    "fastcgi_params"
    "scgi_params"
    "uwsgi_params"
  ];

  filesystem = pkgs.runCommand "nginx-filesystem" { } ''
    install -Dm644 ${nginxConf} $out/etc/nginx/nginx.conf
    install -Dm644 ${defaultConf} $out/etc/nginx/conf.d/default.conf
    for f in ${toString includes}; do
      install -m644 ${nginx}/conf/$f $out/etc/nginx/$f
    done
    install -Dm644 ${./config/index.html} $out/usr/share/nginx/html/index.html
    ${lib.optionalString hardened
    "install -m644 ${./config/50x.html} $out/usr/share/nginx/html/50x.html"}
  '';

  # The entrypoint of the upstream image and the scripts that work without
  # writing into the image (BSD-2-Clause, nginx/docker-nginx).
  upstreamScript = name: hash:
    pkgs.fetchurl {
      url =
        "https://raw.githubusercontent.com/nginx/docker-nginx/1.31.11/entrypoint/${name}";
      inherit hash;
    };
  entrypoint = pkgs.runCommand "nginx-docker-entrypoint" { } ''
    install -Dm755 ${
      upstreamScript "docker-entrypoint.sh"
      "sha256-M3L9kBYtow0J9iwkXpxr/WIPsLtbSKtUsW6ATCueiq4="
    } $out/docker-entrypoint.sh
    substituteInPlace $out/docker-entrypoint.sh --replace-fail /usr/bin/find find
    # A script that cannot be found or run stops the container, for the same
    # reason as a template below.
    sed -i '/if find "\/docker-entrypoint.d\/"/i\    find /docker-entrypoint.d/ -follow >/dev/null || { echo >\&2 "$0: ERROR: cannot read all of /docker-entrypoint.d/"; exit 1; }\n    closed=$(find /docker-entrypoint.d/ -follow -type f \\( -name "*.sh" -o -name "*.envsh" \\) -perm /111 ! \\( -readable -executable \\) -print)\n    [ -z "$closed" ] || { echo >\&2 "$0: ERROR: cannot run $closed"; exit 1; }' $out/docker-entrypoint.sh
    test "$(grep -c 'exit 1' $out/docker-entrypoint.sh)" = 2
    install -Dm755 ${
      upstreamScript "15-local-resolvers.envsh"
      "sha256-MpoeicyJhZkziHT2eeInEcTC1p9l+Ytkpy2LcI5p7kQ="
    } $out/docker-entrypoint.d/15-local-resolvers.envsh
    templates=$out/docker-entrypoint.d/20-envsubst-on-templates.sh
    install -Dm755 ${
      upstreamScript "20-envsubst-on-templates.sh"
      "sha256-ANbRRCQ0LWo0OfTXrxkL/DO5b0AiGUaxdKbHOF7juYw="
    } $templates
    # A template that cannot be rendered stops the container: serving on without
    # it would drop the access rules it holds.
    sed -i '/is not writable"$/{n;s/return 0/exit 1/}' $templates
    sed -i '/\[ -d "\$template_dir" \] || return 0/a\  find "$template_dir" -follow >/dev/null || exit 1' $templates
    sed -i '/can not modify/s/exit 0; }/exit 1; }/' $templates
    # A template directory the user names is there to be read.
    sed -i '/\[ -d "\$template_dir" \] || return 0/i\  if [ -n "''${NGINX_ENVSUBST_TEMPLATE_DIR:-}" ] \&\& [ ! -d "$template_dir" ]; then echo >\&2 "$ME: ERROR: NGINX_ENVSUBST_TEMPLATE_DIR=$template_dir is not a readable directory"; exit 1; fi' $templates
    sed -i '/local template_dir=/a\  while [ "$template_dir" != / ] \&\& [ "''${template_dir%/}" != "$template_dir" ]; do template_dir=''${template_dir%/}; done' $templates
    test "$(grep -c 'template_dir%/' $templates)" = 1
    test "$(grep -c 'exit 1' $templates)" = 5
    listen=$out/docker-entrypoint.d/10-listen-on-ipv6.sh
    install -m755 ${./config/10-listen-on-ipv6.sh} $listen
    substituteInPlace $listen --replace-fail @defaultConfSha256@ \
      "$(sha256sum ${defaultConf} | cut -d' ' -f1)"
  '';

  # envsubst alone, under the name of its package for the vulnerability scan.
  envsubst = pkgs.runCommand "gettext-${pkgs.gettext.version}" {
    nativeBuildInputs = [ pkgs.removeReferencesTo ];
  } ''
    install -Dm755 ${pkgs.gettext}/bin/envsubst $out/bin/envsubst
    remove-references-to -t ${pkgs.gettext} $out/bin/envsubst
  '';

  awk = pkgs.runCommand "awk" { } ''
    mkdir -p $out/bin
    ln -s ${pkgs.mawk}/bin/mawk $out/bin/awk
  '';

  # The programs of the hardened tier: a shell for debugging and the tools the
  # entrypoint scripts call. The locked tier has nginx alone.
  coreutils = pkgs.coreutils.override { gmpSupport = false; };
  tools = [
    entrypoint
    coreutils
    pkgs.bashInteractive
    awk
    pkgs.gnused
    (pkgs.findutils.override { inherit coreutils; })
    (pkgs.gnugrep.override { inherit (nginx) pcre2; })
    envsubst
  ];
in {
  contents = [ nginx filesystem pkgs.cacert ] ++ lib.optionals hardened tools;

  extraCommands = ''
    mkdir -p tmp
    chmod 1777 tmp

    # Links are made here: the image copy would follow them.
    for d in etc/ssl/certs var var/log var/log/nginx var/www run; do
      mkdir -p $d
      chmod u+w $d
    done
    # The bundle is a link into its package: the image holds the package it comes from.
    ln -sf ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-bundle.crt
    ln -sf ca-bundle.crt etc/ssl/certs/ca-certificates.crt
    ln -s /dev/stdout var/log/nginx/access.log
    ln -s /dev/stderr var/log/nginx/error.log
    ln -s /usr/share/nginx/html var/www/html
    # A mounted upstream nginx.conf names this pid file.
    ln -s /tmp/nginx.pid run/nginx.pid
    chmod 555 etc/ssl/certs var var/log var/log/nginx var/www run
    ${lib.optionalString hardened ''
      # As in the upstream image: caches and logs under /var are writable, and
      # the nginx user a mounted nginx.conf names exists.
      chmod u+w var
      mkdir -p var/cache/nginx
      chmod 1777 var/cache/nginx var/log/nginx
      chmod 555 var
      chmod u+w etc/passwd etc/group
      echo 'nginx:x:101:101:nginx:/var/empty:/sbin/nologin' >>etc/passwd
      echo 'nginx:x:101:' >>etc/group
      chmod 444 etc/passwd etc/group
    ''}
  '';

  config = {
    ExposedPorts = { "8080/tcp" = { }; };
    User = "65534";
    WorkingDir = "/var/www/html";
    Env = [ "PATH=/bin" "NGINX_VERSION=${version}" ];
    StopSignal = "SIGQUIT";
    Labels = {
      "org.opencontainers.image.title" = "nginx";
      "org.opencontainers.image.version" = version;
      "org.opencontainers.image.description" =
        "Hardened Nginx ${version} (${tier} tier)";
      "org.armorred.tier" = tier;
      "org.armorred.base" = "scratch";
    };
  } // (if hardened then {
    Entrypoint = [ "/docker-entrypoint.sh" ];
    Cmd = [ "nginx" "-g" "daemon off;" ];
  } else {
    Entrypoint = [ "${nginx}/bin/nginx" ];
    Cmd = [ "-g" "daemon off;" ];
  });
}
